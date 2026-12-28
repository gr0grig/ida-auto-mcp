# Product Requirements Document (PRD)

Last updated: 2026-12-28
Status: Active
Change class: B (scope/architecture)

## 1. Product Goal
`ida-auto-mcp` provides an analysis environment that safely routes to multiple IDA instances through a single MCP endpoint.

## 2. Core Requirements
- [Central updates](../updates.md#central-server) apply compatible local releases between requests without replacing the IDA session manager. See [Tool Federation v1.65](contracts/tool_contract.md#central-runtime-updates) and [shared-client tests](../../tests/test_central_live.py).
- [0.99 recovery fixes](../recovery-099.md) cover explicit worker budgets, legacy review visibility, compact outcomes, large local batches and verified GUI reopen. See [public synthetic tests](../../tests/test_099_workflows.py) and [opt-in reproductions](../../tests/test_099_cases.py).
- [GitHub updates](../updates.md) support explicit installation from the [GUI menu](../../src/ida_auto_mcp/plugin/update_menu.py) and a silent [MCP command](../../src/ida_auto_mcp/ida_mcp/api_core.py). [Live replacement](../../src/ida_auto_mcp/hot_reload.py) targets the selected worker and keeps the open database, listener and Python contexts. [Recovery tests](../../tests/test_plugin_update_live.py) check failed imports, session isolation and saved-state reopening.
- [Original recovery scenarios](../original-scenarios.md) cover callback tables, data layouts, transfer after closing the source database, lifetime splits and call-site fixes. See the [tools](../../src/ida_auto_mcp/ida_mcp/api_scenarios.py), [Hex-Rays callbacks](../../src/ida_auto_mcp/ida_mcp/ctree_repairs.py) and [headless cases](../../tests/test_original_cases.py).
- [Extended recovery](../recovery-workflows.md#extended-recovery) includes resumable Python batches, sequential metadata transfer, typed receiver checks and reviewed stack-store notes. See [evidence](../../src/ida_auto_mcp/ida_mcp/recovery_extended.py), [workflow tools](../../src/ida_auto_mcp/ida_mcp/api_workflow.py) and [headless checks](../../tests/test_recovery_extended_gui.py).
- [Recovery audit](../remaining-recovery-work.md) tracks 23 regressions across IDA 9.0 through 9.5, including cumulative scans, cross-page ambiguity, snapshot samples and [persistent repair diagnostics](../../src/ida_auto_mcp/ida_mcp/ctree_repairs.py).
- [Local naming evidence](../../src/ida_auto_mcp/ida_mcp/api_bulk.py) covers local_evidence. See Tool Federation v1.60 and [live tests](../../tests/test_bulk_evidence_live.py).
- [Database metadata differences](../../src/ida_auto_mcp/ida_mcp/api_bulk.py) covers metadata_snapshot. See Tool Federation v1.60 and [live tests](../../tests/test_bulk_evidence_live.py).
- [Function ownership and referenced globals](../../src/ida_auto_mcp/ida_mcp/api_bulk.py) covers function_scope and global_audit. See Tool Federation v1.60 and [live tests](../../tests/test_bulk_evidence_live.py).
- [Stack member consistency](../../src/ida_auto_mcp/ida_mcp/api_bulk.py) covers stack_field_audit. See Tool Federation v1.60 and [live tests](../../tests/test_bulk_evidence_live.py).
- [Numbered type catalog](../../src/ida_auto_mcp/ida_mcp/api_bulk.py) covers type_catalog. See Tool Federation v1.60 and [live tests](../../tests/test_bulk_evidence_live.py).
- [Selective paired batch reads](../../src/ida_auto_mcp/ida_mcp/api_analysis.py) covers analyze_batch. See Tool Federation v1.60 and [live tests](../../tests/test_bulk_evidence_live.py).
- [Paired pseudocode diagnostics](../../src/ida_auto_mcp/ida_mcp/api_pseudocode.py) check fresh trees, text, warnings, colored spans and overlapping locals. See Tool Federation v1.60 and [live regression tests](../../tests/test_pseudocode_check_live.py).
- [Name inventory](../../src/ida_auto_mcp/ida_mcp/api_name_audit.py) covers function and library overlap, records and fields. See Tool Federation v1.60 and [live tests](../../tests/test_name_audit_live.py).
- [Lossless compact tables](contracts/tool_contract.md#compact-response-tables) reduce Python and scan output. See the [encoder](../../src/ida_auto_mcp/compact_output.py) and [live comparisons](../../tests/test_compact_live.py).
- [Function pages](../tools.md#continuing-a-function-scan) reuse verified findings within a worker. [Frame repair](../../src/ida_auto_mcp/ida_mcp/api_stack.py) is a separate guarded edit. See [Tool Federation v1.60](contracts/tool_contract.md) and [headless tests](../../tests/test_recovery_performance.py).
- [Strict snapshots](contracts/tool_contract.md#strict-snapshot-preparation) report source failures separately from reopened-copy failures. See [Tool Federation v1.60](contracts/tool_contract.md) and [source fingerprints](../../src/ida_auto_mcp/snapshot_sample.py).
- [Compact Python output](contracts/tool_contract.md#compact-python-output) supports native JSON and comparison of repeated read results. See Tool Federation v1.60 and [implementation](../../src/ida_auto_mcp/ida_mcp/api_python.py).
- [Recovery diagnostics](contracts/tool_contract.md#diagnostics-for-recovery-operations) cover repeated call nodes, page continuation and successful verification retries. See Tool Federation v1.60 and [headless tests](../../tests/test_log_scenarios_live.py).
- [Central diagnostics](../tools.md#session-logging) persist global and per-database settings across restarts and isolate concurrent session logs. The [HTTP listener](../../src/ida_auto_mcp/ida_mcp/zeromcp/mcp.py) also covers older routers and direct tool requests on registered workers. See [Tool Federation v1.60](contracts/tool_contract.md#session-logging) and the [logging service](../../src/ida_auto_mcp/tools/debug_logs.py).
- [Shared local sessions](../cli.md#shared-local-host) let independent stdio clients reuse one server and isolate cancellation by connection.
- [Worker compatibility](contracts/tool_contract.md#worker-sdk-selection) follows Tool Federation v1.60. [SDK adapters](../../src/ida_auto_mcp/ida_sdk.py) isolate kernel differences for the same MCP callers. [Live fixtures](../../tests/test_coverage_gui.py) verify selection and type readback.
- [Recovery evidence](../recovery-workflows.md#structure-and-table-evidence) covers fixed accesses, boundary checks, register arguments, virtual tables and MSVC metadata. [Coverage tools](../../src/ida_auto_mcp/ida_mcp/api_coverage.py), [MSVC plans](../../src/ida_auto_mcp/ida_mcp/cpp_metadata.py) and [scale regressions](../../tests/test_recovery_scale.py) document the tested limits.
- [Recovery workflows](../recovery-workflows.md) support sequential IDB handoff, scoped audit evidence, guarded type and frame edits, and session recovery. See [workflow tools](../../src/ida_auto_mcp/ida_mcp/api_workflow.py), [format readers](../../src/ida_auto_mcp/ida_mcp/api_formats.py) and [fixture tests](../../tests/test_workflow_gui.py).
- [Recovery tools](../tools.md#recovery-tools) cover page statistics, guided edits, operation control, GUI opening and packed IDB verification. See [server](../../src/ida_auto_mcp/server.py), [IDA edits](../../src/ida_auto_mcp/ida_mcp/api_recovery.py) and [GUI tests](../../tests/test_recovery_tools_gui.py).
- Explicit per-instance routing: every IDA tool call requires `instance_id`.
- Reviewed annotation transfer matches functions across related same-architecture builds and supports manual inspection of matching fragments before editing. It can transfer prototypes, named type definitions and bound global or local metadata. See [usage and validation](../tools.md#cross-build-function-transfer) and [implementation](../../src/ida_auto_mcp/tools/build_match.py).
- Multi-instance operation: supports concurrent analysis of multiple binaries.
- Selected workers expose database display settings and session-scoped decompiler limits through [ida_settings](../tools.md#instance-settings).
- Loaded-input identity verification follows [Routing Contract v2.7](contracts/routing_contract.md#loaded-input-identity), implemented by `src/ida_auto_mcp/router.py` and `src/ida_auto_mcp/identity.py`.
- End-to-end cooperative request cancellation follows [Routing Contract v2.7](contracts/routing_contract.md#request-cancellation), implemented by `src/ida_auto_mcp/server.py`, `src/ida_auto_mcp/router.py`, and `src/ida_auto_mcp/ida_mcp/sync.py`.
- Tool surface stability: maintains tool visibility via static + dynamic schema federation.
- The [central server](../../src/ida_auto_mcp/server.py) makes the full recovery guide available through [paged tool calls and a resource](../tools.md#management-tools) when a client truncates startup instructions.
- C++ evidence queries expose compiler metadata, the provenance of each finding, and paged function observations. On Windows PE x86/x64, [coroutine queries](../../src/ida_auto_mcp/ida_mcp/cpp_coroutine_pe.py) reconcile PDB types with native header stores and report possible owners of a folded helper. On x86-64 ELF, coroutine queries link the named factory, resume and destroy functions and compare those entries with a mapped frame header. Owner references identify named LLVM cleanup and await-suspend helpers. For static libc++ builds, [allocator evidence](../../src/ida_auto_mcp/ida_mcp/cpp_libcpp_new.py) links a bounded retry loop and its failure type to the factory. For stripped x86-64 ELF, recorded guard-byte accesses, pthread calls and diagnostics identify local-static guards. Exception header fields and the unwind handoff identify primary throws in the tested static libc++abi ELF and LLVM-MinGW PE builds. PE callers can also load an external type descriptor through an import slot. Such events expose the slot address and its source module. Android NDK r30 static library fingerprints identify local-static guard operations, destructor registration and primary throws. A bounded Thumb call-site reader handles referenced code without an IDA function entry. In stripped NVIDIA ELF files the [instruction reader](../../src/ida_auto_mcp/ida_mcp/cpp_coroutine_spill.py) checks the saved allocation, factory returns and frame fields used by both helpers. Exact queries with `include_candidates` also report groups in stripped binaries when frame allocation, completion and destruction agree. On TenDRA i386 ELF, validated RTTI supplies base access, method adjustments and member-pointer encodings. Named runtime calls can also expose a throw, catch or cast type. On little- and big-endian SuperH, the reader follows GNU 2 RTTI initializers and traces register-indirect method calls, callback fields and receiver thunks in GNU Itanium ABI binaries. AIX XCOFF32/64 method slots expose the relocated entry and TOC anchor. On PA-RISC ELF32, evidence connects a tagged procedure label to its code entry and global pointer, including through an IPLT relocation. On Windows IA-64, method slots expose the descriptor, executable entry and module global pointer. Instruction evidence identifies receiver adjustments and indirect descriptor calls. On x86-64 ELF, a fixed exit callback may expose the inner call and the object's address separately from the registration arguments. In mixed x86-64 ELF builds, a pointer-width libc++abi implementation table and its metaclass can identify the type of a relative-vtable descriptor. ELF and MinGW PE member-pointer queries discover Itanium type descriptors and decode a supplied value against its owner and pointee. On x86/x64 PE, member-pointer queries discover Microsoft ThrowInfo records for methods and data members and interpret stored values using the declared representation size. Data-member queries can use an initialized object and a same-type null value. See the [tool reference](../tools.md#c-abi-evidence) and [tested compilers](../compiler-test-matrix.md).
- Decompilation review exposes paged, evidence-based machine traces and supports rescanning after IDB edits. See the [tool reference](../tools.md#finding-machine-traces).
- Explicit in-memory Python contexts preserve work between MCP calls while retaining stateless execution by default; see [Tool Federation v1.60](contracts/tool_contract.md#python-execution-contexts).
- Install/operational practicality: supports cross-platform plugin installation and MCP client configuration automation.

## 3. In Scope
- Registry-based instance lifecycle management
- [Save and close a selected GUI instance](../tools.md#ida_closeinstance_id-expected_path) without confirmation dialogs using the [IDA plugin](../../src/ida_auto_mcp/ida_mcp/api_core.py).
- Router-based `instance_id` enforced dispatch
- Cache/paged retrieval of large responses
- IDA plugin auto-load/auto-register

## 4. Out of Scope
- External public HTTP API platform
- External database services and automatic sharing across users
- On-call operational services (services requiring a runbook)

## 5. Project Profile
```yaml
project_profile:
  interfaces:
    http_api: false
    external_api: false
    cli: true
  persistence:
    has_db_or_persistent_store: true
  ai_tooling:
    uses_ai_agents: true
    uses_rag_kb: false
```

## 6. N/A Document Types
- API Spec: `N/A`
- Local schema is covered by [Reuse v1](contracts/reuse.md)
- Runbook: `N/A`
- KB Config: `N/A`

## Local persistence

[IMPRINT](../imprint.md) implements the [recovery reuse plan](../plans/01-recovery-reuse/README.md) with local signature packs, reviewed knowledge and a shared read cache. [Clean paired checks](../../src/ida_auto_mcp/ida_mcp/api_pseudocode.py) collect local review hints by default with a persistent per-database pause. It builds on [name_library](../../src/ida_auto_mcp/ida_mcp/api_workflow.py) and [cross-build matching](../../src/ida_auto_mcp/tools/build_match.py). [ADR-005](decisions/INDEX.md) admits local stores under [Reuse v1](contracts/reuse.md). Only shipped commands appear in the tool catalogue.

## 7. Authority Links
- Contracts (SSOT): `docs/.ssot/contracts/INDEX.md`
- Decisions: `docs/.ssot/decisions/INDEX.md`
- Architecture: `docs/.ssot/architectures/00_INDEX.md`
- Roadmap: `docs/ops/ROADMAP.md`
