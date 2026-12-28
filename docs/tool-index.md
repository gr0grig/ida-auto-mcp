# Tool index by task

Last updated: 2026-12-29

[Documentation index](README.md) · [Examples and parameters](tools.md) · [Recovery workflows](recovery-workflows.md)

The [server](../src/ida_auto_mcp/server.py) advertises **169 bundled tools** without IDA Library and **173** when it detects the library. These totals include the same 147 [worker tools](../src/ida_auto_mcp/ida_tool_schemas.json). A connected plugin can add extensions. Use MCP `tools/list` for the actual schemas and available options.

## Central server

| Task | Tools |
| --- | --- |
| [Central updates](updates.md#central-server) | `server_status`, `server_update` |
| Sessions and readiness | `list_instances`, `instance_register`, `gui_open`, `gui_reopen`, `idb_verify`, `analysis_wait` |
| [Read reuse](imprint.md) | `cache_control`, `cache_read` |
| [Session logging](tools.md#session-logging) | `debug_logs` |
| Instructions and output | `get_instructions`, `refresh_tools`, `list_cached_outputs`, `get_cached_output`, `decompile_to_file` |
| Build comparison and transfer | `compare_binaries`, `index_functions`, `index_status`, `similar_functions`, `compare_functions`, `transfer_functions` |
| IDA Library only | `idalib_open`, `idalib_list`, `idalib_status`, `idalib_close` |

The central server handles these requests. Some still require one or more live workers. For example, `compare_binaries` takes `instance_id_a` and `instance_id_b`. The four [IDA Library commands](installation.md#headless-setup) appear together when the server detects the native library.

## IDA workers

[IMPRINT](imprint.md) adds `knowledge_store`, `knowledge_index`, `knowledge_lookup`, `knowledge_restore`, `knowledge_apply`, `knowledge_control` and `knowledge_stats`. Use `function_observation` for one ordinary read with local evidence.

| Task | Tools |
| --- | --- |
| Session and database | `server_health`, `server_warmup`, `plugin_update`, `refresh_caches`, `ida_settings`, `operation_status`, `cancel_operation`, `instance_dialogs`, `idb_save`, `ida_close` |
| Analysis state and Python | `analysis_status`, `analysis_step`, `analysis_snapshot`, `py_context`, `py_eval` |
| Input and file layout | `survey_binary`, `binary_fingerprint`, `segments`, `imports`, `imports_query`, `pe_metadata`, `embedded_images`, `parser_tables` |
| Functions and globals | `list_funcs`, `lookup_funcs`, `func_query`, `func_profile`, `select_functions`, `classify_functions`, `list_globals`, `get_global_value`, `data_items` |
| Code and control flow | `decompile`, `disasm`, `basic_blocks`, `callees`, `callgraph`, `call_arguments`, `analyze_function`, `analyze_batch`, `analyze_component` |
| References and data flow | `xref_query`, `xrefs_from`, `xrefs_to`, `xrefs_to_field`, `field_accesses`, `trace_data_flow`, `register_evidence` |
| Search and reads | `find`, `find_bytes`, `find_regex`, `insn_query`, `get_bytes`, `get_int`, `get_string`, `int_convert`, `find_tables`, `read_table`, `read_struct`, `search_structs` |
| Coverage and review | `decomp_scan`, `recovery_stats`, `review_finding`, `review_batch`, `review_drafts`, `repair_status`, `diff_before_after` |
| Names and annotations | `apply_annotations`, `undo_annotations`, `rename`, `name_library`, `set_func_flags`, `set_comments`, `append_comments` |
| Types and prototypes | `declare_type`, `set_type`, `infer_types`, `propagate_types`, `apply_header`, `apply_import_prototypes`, `apply_call_types`, `remove_unused_arguments`, `narrow_parameter` |
| Records and constants | `build_struct`, `infer_record`, `define_records`, `rename_field`, `union_selection`, `enum_upsert`, `apply_constants`, `constant_stores` |
| C++ and dispatch | `cpp_evidence`, `cpp_metadata`, `derive_vtable`, `audit_vtables`, `resolve_virtual_call`, `table_convention` |
| Locals and stack | `list_locals`, `saved_local_names`, `local_usage`, `auto_rename_locals`, `stack_frame`, `declare_stack`, `delete_stack`, `split_stack_local`, `split_register_local`, `merge_stack_locals`, `reconstruct_stack_store`, `separate_stores`, `repair_pointer_index` |
| Instructions and data | `define_code`, `define_func`, `edit_func`, `undefine`, `patch`, `patch_asm`, `put_int`, `operand_offset`, `join_string_items`, `set_instruction_intrinsic`, `set_pseudocode_constant` |
| Switches | `set_switch`, `preview_switch_enum`, `apply_switch_enum` |
| Export and matching | `export_funcs`, `func_features`, `func_tokens`, `transfer_features`, `transfer_annotations`, `transfer_instruction_window` |

Every worker call takes an explicit `instance_id`. Tools are discoverable before a worker connects. Execution depends on the selected database, available decompiler and worker settings. In particular, `instance_dialogs` and `ida_close` require a GUI, and a managed headless worker disables `py_eval` by default.

See [Tool Federation v1.65](.ssot/contracts/tool_contract.md), [Routing v2.3](.ssot/contracts/routing_contract.md) and the [worker test cases](tool-test-coverage.csv). The CSV combines the earlier 126-tool regression with the [separate update tests](updates.md#verification-on-windows) for `plugin_update`. See [the 0.99 incident regressions](recovery-099.md) for recent additions.
