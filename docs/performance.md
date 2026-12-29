# Performance

Last updated: 2026-12-03
[Documentation index](README.md)

## Performance

Benchmarked against a large game client (736K functions, x86-64, IDA 9.3):

| Metric | Value |
|---|---:|
| Total tool latency (28 tools) | **32.0 s** |
| Total response payload | 373 KB |
| Estimated token cost | ~93K tokens |

| Category | Latency | Tokens |
|---|---:|---:|
| Triage (`survey_binary`) | 17.0 s | ~77K |
| Query (`func_query`, `imports_query`) | 7.5 s | ~2.4K |
| Navigation (`list_funcs`, `find_*`, `xrefs_*`) | 5.5 s | ~8.5K |
| Analysis (`decompile`, `analyze_function`) | 41 ms | ~3.7K |
| Modification (`set_comments`, `append_comments`) | 4 ms | ~125 |

Infrastructure overhead:
- Registry operations: <1ms (JSON file, file-locked)
- Tool discovery: ~50ms per IDA instance (one-time cache)
- Tool call routing: <5ms (local HTTP JSON-RPC)
- Heartbeat interval: 60 seconds (negligible overhead)

**Cross-instance dispatch.** Measured against two live GUI instances, issuing a call to
instance B while instance A was busy for ~3.7 s:

| | Before ([#27](https://github.com/MeroZemory/ida-multi-mcp/pull/27)) | After |
|---|---:|---:|
| Response time for the call to instance B | 3.41 s | **0.01 s** |

[Full benchmark report with per-tool detail &rarr;](benchmark-report.md)

## Review fingerprints in 1.162

[Review storage](../src/ida_auto_mcp/ida_mcp/api_reviews.py) now collects the local variables used for review diagnostics during the [snapshot traversal](../src/ida_auto_mcp/ida_mcp/api_analysis.py). For name findings, that traversal also collects referenced object addresses. Each review still checks the current database, object types, references and layouts. This change introduces no persistent cache.

In a headless IDA 9.5 comparison on private copies, a two-function batch of 132 local-name findings took a median 468 ms before and 453 ms after the change (12 calls per build, reversed run order). The serialized review records matched byte for byte before the version bump. A separate 17-item batch of warnings and return casts showed no speedup. Timing depends on the function mix and decompiler cost.

## Global type previews in 1.163

When a global `set_type` preview exceeds the response budget, the [central server](../src/ida_auto_mcp/server.py) preserves the physical, declared and requested sizes. Pass `expected_size` to receive `size_matches`. A successful preview can still report `can_apply=false` for a mismatch. A matching size alone does not guarantee a successful write. For very small multi-edit budgets, check `global_previews`, `size_mismatches` and the first 20 zero-based `size_mismatch_indices`. Read the cached response for the complete metadata and cross-references before editing.
