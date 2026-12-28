# Local reuse v1

Last updated: 2026-12-28

[Tool Federation v1.60](tool_contract.md), [Registry v1.9](registry_contract.md) and [Routing v2.7](routing_contract.md) continue to apply. This additive contract governs capabilities as they ship. See the [plan](../../plans/01-recovery-reuse/README.md).

* Store only local data under IDA_AUTO_MCP_REUSE_DIR or the current user's registry directory. Use independent SQLite databases, WAL, transactions with bounded waits and a checked schema version. Never hold a SQLite transaction across IDA calls.
* Knowledge records are content addressed. A collection explicitly scopes source revisions, fingerprints, enabled state, provenance and application history. Revoke plans when evidence changes. Imported material is untrusted until explicitly reviewed. Missing canonical material, missing hashes and ambiguous references bar writes. Recognition is advisory. Writes require explicit fields, a current target-bound preview, undo, readback and paired inspection.
* A cache entry binds owner, worker session, read generation, method, parameters, payload digest and expiry. L1 is process local. L2 and settings are shared locally. A miss or unsupported worker follows ordinary routing. An unavailable or unverified worker cannot supply a hit. Disable reuse during mutation, autoanalysis and on unknown invalidation ordering. Never substitute saved evidence for an independent read or verification. Errors and partial results are ineligible.
* Capability absence must preserve the baseline tools. No server starts an upload or transfers content between project collections implicitly.

## Signature inventory

[Knowledge](../../../src/ida_auto_mcp/knowledge.py) stores packs, records by collection and content ID, an index by level, size and digest pair, per-input inventories and an application journal. [Worker tools](../../../src/ida_auto_mcp/ida_mcp/api_knowledge.py) compare original chunks and x86 references with proven PC-relative or loader fixup widths. Unknown bindings, short functions, shared tails, unavailable material and ambiguous targets require review. The [live tests](../../../tests/test_knowledge_live.py) use independently built modules and a closed source.

## Guarded application

[knowledge_apply](../../../src/ida_auto_mcp/ida_mcp/api_knowledge.py) issues a single-use token for the exact selection, target state, collection revision and fields. Each call accepts up to 32 entries. Re-preview the remaining selection after a committed batch. A pending journal row requires reconciliation against the live IDB. Only external library records can request FUNC_LIB. Selected metadata uses [the existing transfer checks](../../../src/ida_auto_mcp/ida_mcp/transfer_metadata.py). Paired reads of affected functions and callers are required before and after the edit. Each fresh pair must agree exactly. Reject changed caller scope or any added diagnostic across the edit. Resolved warnings may disappear. Check rollback_verified on failure.

## Review-only ranking

Enable ranking at capture and lookup with structural or semantic. The latter requires two matching fresh trees. [Ranked suggestions](../../../src/ida_auto_mcp/ida_mcp/api_knowledge.py) are page-local, at most five per unresolved function and never authorize a transfer. Survey totals precede ranking. Stable hashes of instruction and tree windows serve only as retrieval features.

## Code hints in 1.62

[Lookup](../../../src/ida_auto_mcp/ida_mcp/api_knowledge.py) with hints=true compares up to 16 entries per page. Each candidate retains its evidence ID, source provenance and review status. Bindings require unique anchors. Compare native observation shapes directly. Reconstruct transferable type summaries in a private type library with layout checks. Never issue an application token from a hint. Reject target generation drift and collection revision changes. See [live coverage](../../../tests/test_knowledge_live.py).

## Automatic collection in 1.63

[Learning](../../../src/ida_auto_mcp/knowledge.py) defaults to the local `imprint_auto` collection without canonical bytes in 1.66. Explicit collections and persistent pauses take precedence per IDB path and input SHA-256. A read-only policy query does not create storage. The first paired check binds an unconfigured scope in a transaction. The `learning_paused` table preserves pauses and disconnected policies, including deletes by older workers. An explicit `learn` clears the pause. A policy epoch fences each commit against concurrent reconfiguration. On complete, stable [paired pages](../../../src/ida_auto_mcp/ida_mcp/api_pseudocode.py), only entries without diagnostics provide candidate annotations. Automatic observations store source layouts for review without importing declarations. Pending analysis, interruption, errors or instability block the entire page. Automatic observations cannot grant a write. `imprint.conflict_groups` groups differing fact paths by zero-based indexes into `imprint.conflicts`. Each group displays at most 12 paths and reports its `omitted` count. These paths identify changed annotations without disclosing their values. Preserve competing versions, avoid redundant publication and keep the original diagnostics independent of learning errors. [Live tests](../../../tests/test_knowledge_live.py) check fresh pass counts, persistence, conflicting data and strict readback.

## Read generation

The [publisher](../../../src/ida_auto_mcp/read_generation.py) is limited to Windows IDALib workers. A single IDB per process, serialized SDK calls and active hooks are required. The marker is invalid throughout a call. Only passive operations can preserve the generation. Other tools and metadata changes invalidate all results. A lease expires after five seconds without a completed worker operation. Hot replacement retires the publisher until the next open. See [generation checks](../../../tests/test_reuse_live.py).

## Central cache

[ReadCache](../../../src/ida_auto_mcp/read_cache.py) checks the global and per-IDB settings generation at lookup and publication. The local read database stores policy, entries and bounded lease records. A short-lived worker marker and a matching registration are both necessary. Entries expire from capture. The disk budget is a payload limit with a free-space reserve. SQLite and WAL files have additional overhead. Cache control does not alter historical output pagination or knowledge. [Router integration](../../../src/ida_auto_mcp/router.py) follows normal routing checks. The allowlist is defined in [read_generation](../../../src/ida_auto_mcp/read_generation.py).

## Coalescing and projections

Only eligible reads may share a cache fill. A local flight has one cancellation vote per subscriber. SQLite leases fence foreign writers and expire on crash. Requests arriving at an already busy worker still respect the router's busy response. [cache_read](../../../src/ida_auto_mcp/read_cache.py) supports explicit projections, caller-held digests and private historical views. The [single-pass observation](../../../src/ida_auto_mcp/ida_mcp/api_bulk.py) is distinct from paired verification. Validate both with [cache regressions](../../../tests/test_reuse_cache.py).

## Live transport in 1.61

A disabled policy skips generation mapping and creates no storage on an ordinary read. The policy marker is checked on every eligible request. The [router](../../../src/ida_auto_mcp/router.py) can retain one idle connection negotiated with the [headless HTTP handler](../../../src/ida_auto_mcp/ida_mcp/zeromcp/mcp.py) for list_funcs only, independently of response caching. Each request still goes through routing, identity, busy and cancellation checks. A socket is checked out exclusively for a matching registration for up to four idle seconds. No retry after transmission. Older workers retain per-request connections. See [live checks](../../../tests/test_list_funcs_transport.py).
