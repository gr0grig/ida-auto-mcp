# Regression index for the 1.0 report

Last updated: 2026-12-27

This is a test index for [Tool Federation v1.28](.ssot/contracts/tool_contract.md#regression-guards-in-128). Numbers follow the original 53 entries in document order, including unnumbered headings. Related entries can share a regression. The links point to test modules. Each label is a pytest function name. Parameterized cases count separately.

## Reproduction scope

- Use disposable copies of the original report fixtures, available backups or purpose-built databases. Keep the fixture directory and the backup directory outside the repository. Set `IDA_MCP_CASES` and `IDA_MCP_BACKUPS` to those directories. Each process needs a private registry and temporary directory. See the [test rules](../AGENTS.md#4-test-databases).
- Run the offline tests without IDA settings. For live checks use IDA Library, except for the GUI-to-library handoff and explicit GUI checks. Use [the isolated runner](../scripts/ida_gui_tests.py) for those checks. The [observer](../tests/gui_observer.py) verifies the desktop inside IDA and reports dialogs. Snapshot checks use separate disposable idat copies.
- Entries 5 and 15 were observations or confirmations. Entries 12 and 44 have no surviving failing snapshot. Their tests exercise equivalent failure conditions. They cannot establish why the deleted files failed. Entry 28 has a saved damaged state but no recording of the exact edits. Its tests reconstruct the intact objects and exercise destructive and non-destructive edits.
- Entries 32 and 43 concern intermittent client startup failures. The tests cover repeated real handshakes and injected transport failures. They cannot identify a past client exit without a trace.
- For the prior complete 3,904-function comparison and the independent idat control, see [the 1.27 run](recovery-10.md#ida-95-checks-for-127). The checks below target the report. They do not repeat unrelated whole-database sweeps.

## Coverage by report number

| Entries | What the regression checks | Tests |
| --- | --- | --- |
| 1 | Keep named arguments when placeholders are submitted | [`test_1_argument_placeholders`](../tests/test_report_sources.py) |
| 2 | Keep valid edits when a hidden local cannot be renamed | [`test_2_hidden_mixed`](../tests/test_report_sources.py) |
| 3, 9 | Expose review options during startup without polling IDA | [`test_catalogue_and_startup_do_not_contact_ida`](../tests/test_review_10.py) |
| 4 | Scan the reported large function under an explicit budget | [`test_original_large_scan_budget`](../tests/test_review_10_cases.py) |
| 5 | Observation about old confirmations. Distinguish stale evidence from current evidence | [`test_11_legacy_stable_after_cosmetic_edit`](../tests/test_099_cases.py), [`test_12_legacy_evidence_extension`](../tests/test_099_cases.py) |
| 6, 11 | Compare successive scans and restart on an unchanged copy | [`test_dynamic_callbacks_before_and_after_review`](../tests/test_review_10_cases.py), [`test_6_11_compare_after_restart_without_client_digest`](../tests/test_audit_123.py), [`test_stability_on_saved_copy`](../tests/test_review_10_cases.py) |
| 7, 53 | Check argument names, arrays, nested declarations and pointer depth on disk | [`test_7_aggregator_vtable`](../tests/test_report_sources.py), [`test_this_13_members`](../tests/test_review_10_cases.py), [`test_7_53_qualified_callbacks`](../tests/test_audit_127.py), [`test_7_30_53_callback_variants`](../tests/test_audit_128.py) |
| 8, 25, 31 | Accept constructors, destructors, qualified and unnamed function signatures | [`test_8_ctor_and_dtor`](../tests/test_report_sources.py), [`test_25_node_file`](../tests/test_report_sources.py), [`test_anonymous_and_qualified`](../tests/test_review_10_cases.py) |
| 10 | Distinguish a busy worker from an unknown identity | [`test_busy_scan_from_second_client`](../tests/test_review_10_cases.py) |
| 12, 44 | Check recreated snapshots for decompiler drift, failed second open and missing root on shutdown | [`test_idat_detects_decompiler_drift_with_unchanged_root`](../tests/test_review_10_live.py), [`test_12_second_idat_failure_does_not_replace_backup`](../tests/test_review_10_live.py), [`test_44_missing_root_on_owned_close`](../tests/test_audit_123.py) |
| 13 | Change argument types without undoing their names | [`test_13_restore_old_prototype`](../tests/test_report_sources.py) |
| 14 | Match rules and worker versions | [`test_scan_coverage_and_timeouts`](../tests/test_review_10_live.py) |
| 15 | Prior confirmation of long reviews and backup checks | [`test_09_large_review_timeout`](../tests/test_099_cases.py), [`test_idat_digest`](../tests/test_review_10_cases.py) |
| 16 | Check the destination of three-operand IMUL | [`test_three_operand_and_typed_callees`](../tests/test_review_10_cases.py) |
| 17 | Verify digest and segment metadata on independent opens | [`test_idat_digest`](../tests/test_review_10_cases.py) |
| 18 | Preserve the review across GUI and IDA Library | [`test_18_reviews_gui_to_idalib`](../tests/test_review_followup.py) |
| 19 | Exhaust selection pages and reject altered or cross-copy continuations | [`test_19`](../tests/test_audit_123.py), [`test_19_out_of_range_cursors`](../tests/test_audit_127.py), [`test_19_summary_rejects_mixed_pages`](../tests/test_audit_128.py), [`test_16_cumulative_summary`](../tests/test_recovery_gaps.py) |
| 20, 37 | Identify the exact edit responsible for an atomic rollback | [`test_20_db_handler_batch`](../tests/test_report_sources.py), [`test_37_graph_rollback`](../tests/test_report_sources.py) |
| 21, 51 | Respect direct callee prototypes and observed register use | [`test_typed_calls_do_not_read_second_register`](../tests/test_review_10_cases.py), [`test_interprocedural_unused_arguments`](../tests/test_review_10_cases.py) |
| 22, 39 | Reject unsupported file arguments before execution | [`test_disabled_and_unknown_file_arguments`](../tests/test_review_10.py) |
| 23 | Retain a global name after applying a type | [`test_user_named_global`](../tests/test_review_10_cases.py) |
| 24 | Verify stored argument changes and conflicting aliases | [`test_24_argument_batch_aliases`](../tests/test_audit_123.py), [`test_24_local_conflicting_bindings`](../tests/test_audit_127.py) |
| 26 | Distinguish cursor advances and verified pointer roles from conflicts | [`test_store_after_cursor_advance`](../tests/test_review_10_cases.py), [`test_reviewed_pointer_roles`](../tests/test_review_10_cases.py), [`test_aligned_allocation`](../tests/test_review_followup.py) |
| 27 | Handle existing qualified forwards and block rollback | [`test_existing_forward_block`](../tests/test_review_10_cases.py) |
| 28 | Check all 42 split objects, timeout reporting and same-call declaration loss | [`test_prevent_fragmentation`](../tests/test_review_10_cases.py), [`test_28_timeout`](../tests/test_review_10_cases.py), [`test_28_transient_scalar`](../tests/test_audit_127.py), [`test_28_create_and_clear_in_one_call`](../tests/test_audit_128.py) |
| 29, 38 | Exercise method loops and user-defined names in saved visitors | [`test_29_visitor_counter`](../tests/test_report_sources.py), [`test_38_empty_visitor_loop`](../tests/test_report_sources.py), [`test_29_38_visitor_loop_has_no_hidden_binding`](../tests/test_audit_128.py) |
| 30 | Resolve a template type in a member and a template-named table | [`test_template_member`](../tests/test_review_10_cases.py), [`test_7_30_53_callback_variants`](../tests/test_audit_128.py) |
| 32, 43 | Check repeated SDK handshakes and pre-dispatch retry | [`test_32_sixty_stock_sdk_sessions`](../tests/test_audit_123.py), [`test_cli_only_retries_isolated_initialize`](../tests/test_stdio_startup.py) |
| 33 | Distinguish a missing dependency from a reserved parameter | [`test_33_missing_dependency`](../tests/test_report_sources.py), [`test_33_missing_callback_pointee_with_this`](../tests/test_audit_128.py) |
| 34 | Resume a context after a registry read failure | [`test_context_after_failed_read`](../tests/test_review_followup.py) |
| 35, 40 | Exercise dir and the prebound re module | [`test_context_cache_and_snapshot`](../tests/test_review_10_live.py) |
| 36 | Check the exact requested name and observed name | [`test_index2`](../tests/test_review_10_cases.py) |
| 41 | Split a record after field-wise stores | [`test_fieldwise_lifetime`](../tests/test_review_10_cases.py) |
| 42 | Promote a named register local to an argument | [`test_register_locals_become_arguments`](../tests/test_review_10_cases.py) |
| 45, 48 | Merge plain and packed records and check the next frame member | [`test_merge_frame_delta`](../tests/test_review_10_cases.py), [`test_merge_packed_frame_delta`](../tests/test_review_10_cases.py), [`test_48_second_header`](../tests/test_report_sources.py) |
| 46, 47 | Verify frame rollback, observed width and shifted definitions | [`test_narrow_stack_scalar`](../tests/test_review_10_cases.py), [`test_moved_stack_definition`](../tests/test_review_10_cases.py), [`test_widened_stack_array_rollback`](../tests/test_review_10_cases.py) |
| 49 | Explain the default flags preview | [`test_flag_preview`](../tests/test_review_10_cases.py) |
| 50 | Distinguish derived and stored local names | [`test_derived_local_names`](../tests/test_review_10_cases.py) |
| 52 | Check thunk timeout, late commit and follow-up responsiveness | [`test_protected_thunk_batch`](../tests/test_review_10_cases.py), [`test_52_late_commit`](../tests/test_audit_123.py), [`test_52_late_native_return`](../tests/test_review_followup.py) |

## Additional checks in 1.29

The [1.29 contract](.ssot/contracts/tool_contract.md#regression-guards-in-129) extends the checks above. The original table retains its 1.28 selection.

- **9** — [Bulk byte writes](../tests/test_audit_129.py) exercise `find_regex` before and after `server_health`. [Lazy cache tests](../tests/test_lazy_cache_init.py) check query reuse and counter changes. [Shared client tests](../tests/test_shared.py) exercise reuse across sessions.
- **12 and 44** — [Short payloads](../tests/test_audit_129.py) retain the original header of a database cut to 1 MiB. [Identity checks](../tests/test_binary_identity.py) cover compressed and other-version exclusions. [Opening tests](../tests/test_review_10_cases.py) cover a truncated section, repeated idat opens, two startup failures and an isolated diagnostic.
- **28** — [Record substitutions](../tests/test_audit_129.py) replace the same 24-byte RTTI entry with 24-byte and 8-byte UDTs. Separate checks cover an explicit restoration and a physical layout change with no explicit type information.
- **39 and 48** — [File arguments](../tests/test_review_10.py) include a valid output directory alongside the unknown parameter. [The second packed header](../tests/test_report_sources.py) must survive saving and reopening with the exact frame member name, offset, width and type.
