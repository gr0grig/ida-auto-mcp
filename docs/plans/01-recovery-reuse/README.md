# Reusing verified functions and caching IDA reads

Last updated: 2026-12-28
Status: [IMPRINT pilot and measurements](../../imprint.md) against 1.52. This document records the design targets. See [Reuse v1](../../.ssot/contracts/reuse.md) for implemented scope.

[Roadmap](../../ops/ROADMAP.md) | [Product scope](../../.ssot/PRD.md) | [Tool Federation v1.52](../../.ssot/contracts/tool_contract.md) | [Routing v2.7](../../.ssot/contracts/routing_contract.md) | [Registry v1.9](../../.ssot/contracts/registry_contract.md)

## 1. Outcomes and boundaries

1. Recognize functions already recovered in another module, even with the original database closed. Return verified source annotations and the evidence for matching them to this target. Prioritize a local, FLIRT-like library recognizer.
2. Avoid repeat IDA requests for eligible reads of the **same open database** while its state can be verified locally. Share work across clients without allowing two agents to edit one database.
3. Save tokens by returning deltas and selected evidence on request. Measure IDA calls, elapsed time and tokens separately.
4. Preserve every independent verification pass, user annotation and existing backup rule. A recognized function can still contain target-specific problems.

A result cache answers a question about a particular IDB generation. A signature identifies candidates. The knowledge store records what was established about a source. Only fresh target validation can connect the three. Never return another binary's addresses, pseudocode or clean status as an observation of this IDB.

**Scope decision before implementation.** The current PRD excludes a general persistent database. Record a decision covering local, per-user SQLite storage, update the project profile, schemas and relevant contract versions, then expose any new API. No hosted service, automatic upload or external embedding model is required. Existing contracts govern until superseded.

## 2. Start from the current implementation

| Existing component | Reuse or extend |
| --- | --- |
| [name_library](../../../src/ida_auto_mcp/ida_mcp/api_workflow.py) | Already exports SQLite symbols, supports shape and fuzzy review, and transfers metadata after source closure. Add a read-only adapter for existing libraries. Keep old tokens, files and semantics separate. |
| [Feature extraction](../../../src/ida_auto_mcp/ida_mcp/api_similarity.py), [matching](../../../src/ida_auto_mcp/tools/build_match.py), [index store](../../../src/ida_auto_mcp/tools/index_store.py) | Reuse chunk framing, exact SHA-256, sketches, landmarks and candidate review. Retain the existing per-binary similarity index for discovery. |
| [transfer_functions](../../../src/ida_auto_mcp/tools/similarity.py), [metadata mapping](../../../src/ida_auto_mcp/ida_mcp/transfer_metadata.py) | Factor out common preview, mapping and conflict checks. Run any IDB write in the target worker. |
| [Central dispatcher](../../../src/ida_auto_mcp/server.py), [router](../../../src/ida_auto_mcp/router.py), [identity](../../../src/ida_auto_mcp/identity.py) | Check identity, capabilities, policy, cancellation and ownership before a hit. Preserve the current busy and error behavior. |
| [Output cache](../../../src/ida_auto_mcp/cache.py), [scan pages](../../../src/ida_auto_mcp/ida_mcp/api_decomp_scan.py) | Preserve large-output retrieval and verified page continuation. An existing output handle is a historical result, never proof of freshness. |
| [Change hooks](../../../src/ida_auto_mcp/ida_mcp/api_core.py), [execution control](../../../src/ida_auto_mcp/ida_mcp/sync.py), [bulk evidence](../../../src/ida_auto_mcp/ida_mcp/api_bulk.py) | Extend change tracking and use existing digests, selectors and cancellation checkpoints. Keep Python contexts private to their worker. |

## 3. Persistent knowledge across modules

### 3.1. Records and evidence

Use an opt-in project namespace. Permit sharing across projects only for explicitly selected library collections. Keep reviewed records until retired or deleted. Retain revisions and conflicting interpretations separately. An automatically transferred result cannot become independent evidence for itself.

| Record | Proposed fields |
| --- | --- |
| Source | Collection, original input SHA-256, module identifier, source revision, relative entry and chunk layout, patched-byte state, architecture, bitness, endianness, ABI, compiler evidence and tool versions |
| Fingerprint | Source revision, level, format version, canonical length, BLAKE3, SHA-256, reference to canonical material if retained |
| Annotations | Function name, prototype, calling convention, parameter names and types, comments with anchors, library classification and per-field provenance |
| Dependencies | Referenced globals and types, records, member offsets and widths, unions, enums, classes, inheritance, vtables, callbacks, callees, strings and reference roles |
| Locals | Explicit names, types, source storage and range, definition and use evidence. Source local IDs have no meaning in the destination. |
| Review | Reviewer, timestamp, source evidence digest, quality checks, unresolved issues, status, superseded revision and parent evidence IDs |
| Application | Target identity and revision, plan digest, field outcomes, readback, verification status and recovery checkpoint |

Separate inferred fields from explicit ones. Exclude generated names such as `sub_401000`, embedded address stubs and `unknown_libname_*` from trusted naming evidence. Record source limitations such as missing decompiler support. Do not retain source paths, raw code or full pseudocode by default in portable exports.

### 3.2. Two hashes per representation

Compute independent full-length **BLAKE3-256 and SHA-256** over the same versioned, length-framed bytes. Include level, processor mode and chunk boundaries. Index the first digest and length, confirm the second, then compare the underlying representation before allowing automatic reuse. Keep a bucket of candidates for each key. Never overwrite an earlier function on collision. A mismatched second digest or mismatched content quarantines that pair for investigation.

For source-closed operation, allow explicitly authorized local storage of compressed canonical material. Otherwise retrieve it from a verified local source or limit the match to review. A digest-only package cannot authorize a write. Compute both digests centrally when possible to avoid adding native dependencies to every IDAPython installation. Verify the BLAKE3 dependency on supported hosts. If unavailable, report reduced capability and disable automatic matching that requires it.

| Level | Canonical input | Decision |
| --- | --- | --- |
| Exact | All current function chunks in deterministic order with lengths, entry position and tail ownership. Reject missing bytes. | Candidate for automatic reuse after reference and metadata checks. |
| Normalized | Decoded instructions with only supported relocations and proven address operands replaced by typed references. Preserve widths, signedness, branch topology, meaningful constants and field offsets. | Require an unambiguous binding for every changed operand. Unknown relocations require review. |
| Structural | Ordered basic blocks, edge kinds, calls, operand classes and control flow. | Rank for review only. Use existing sketches for approximate neighbors when exact keys differ. |
| Semantic | Versioned normalized Hex-Rays tree, operators, value widths, effects, selected type facts and dependencies. | Optional shortlist refinement only. A matching tree never establishes general semantic equivalence. |

Keep algorithm, normalization and SDK versions in the index. Rebuild incompatible derived keys lazily from vetted inputs. Do not mix versions. Run expensive structural and semantic comparisons only on unresolved candidates within a budget. A patched function needs its own revision even if the original input digest has not changed.

## 4. Local FLIRT-like signature packs

Build a reusable recognizer for common static libraries and repeated project routines. Start with a plugin-owned format. Native IDA `.sig` or `.pat` compatibility would require a separate feasibility review. Existing IDA library recognition remains intact.

1. **Collect.** Select reviewed functions from a known IDB, a legacy `name_library` export or a locally built reference library with trusted symbols. Record library version, architecture, ABI, compiler, optimization mode and provenance. Separate shared project code from external library code.
2. **Generate.** Store stable byte runs, masks for proven variable operands, length and chunk constraints, both hashes, secondary distinguishing positions, referenced symbols and expected caller or callee relationships. Keep optional annotations and type dependencies in a companion bundle. Skip uncertain masks, incomplete chunks and unreviewed names.
3. **Compile a pack.** Group signatures by platform and version. Index stable anchors and lengths for cheap candidate retrieval. Keep a conflict table for indistinguishable signatures, aliases and identical code folding. Include a manifest with format version, content checksums, source permissions and dependencies. Rebuild reproducibly from the same reviewed inputs.
4. **Recognize.** Scan existing function entries in bounded pages without decompiling every function. Resolve anchors, verify the entire pattern including unmasked bytes, then compare canonical material and reference bindings. Use already verified callees to disambiguate later passes. Stop on convergence or a pass limit. Cycles without independent anchors stay unresolved.
5. **Preview.** Report pack, library, candidate name, supporting evidence, competing candidates, missing dependencies and proposed field changes. Separate exact, normalized, review-only, conflicting, unsupported and unknown counts. Never identify a library from a common tiny wrapper alone.
6. **Apply.** Only a proven external library origin can propose IDA's `FUNC_LIB` flag. Repeated application code keeps its normal classification. Preserve existing library flags and user names. For external libraries prioritize correct types and retain local names unless an explicit policy authorizes transfer. Do not hide recognized functions from strict scans.
7. **Maintain.** Support local build, validate, list, enable, disable, export, import, supersede and revoke operations. Validate bounded data-only packages, reject unsafe paths and unsupported formats, and require explicit trust before use. Revocation invalidates pending plans and lists earlier applications for review without silently undoing subsequent edits.

**Example.** A reference library has two identical wrappers that call different external routines. A target DLL contains both wrappers at new addresses. The first pass finds two candidates per wrapper. Matching import identities can resolve the pairs. A missing import binding leaves that wrapper pending even when both hashes agree.

## 5. Preview, transfer and verification

**Proposed MCP surface.** Prefer extending existing commands for equivalent operations. Publish names only after reviewing overlap and tool discovery cost. Require the exact `instance_id` for every operation involving a live IDB.

| Proposed operation | Result |
| --- | --- |
| `knowledge_index` | Incremental, resumable indexing of selected functions. Return changed, skipped, removed and failed entries. |
| `knowledge_store` | Capture a reviewed source revision and its dependency closure. Return conflicts and missing evidence before publication. |
| `knowledge_lookup` | Search enabled collections. Return compact candidates with evidence IDs, confidence reasons, unresolved bindings and requested annotations. |
| `knowledge_restore` | Survey a whole module or selected scope. Default to read-only preview with disjoint totals, a cursor and an expiring plan. |
| `knowledge_apply` | Apply explicitly selected plan rows and fields to one target with guard checks and fresh verification. |
| `knowledge_stats` | Show reuse, review outcomes, false matches, coverage, skipped work and storage by collection. |
| `knowledge_control` | Manage collections, signature packs, trust, storage policy, retention, validation and revocation. |
| `cache_control` | Manage transient data and policy independently of the knowledge store. |

A default survey returns only totals and the first actionable page. Request details by candidate ID. Count a function once by its strongest resolved outcome. Include errors and pending pages in coverage. Detect duplicate assignments across the whole selection before publishing any page.

**Proposed flow**

1. Store a verified source revision in module A. Close A. Open module B, validate its input and wait for analysis. Select permitted collections explicitly.
2. Run `knowledge_restore` in preview mode. Read a page of conflicts or retrieve a verified candidate via `knowledge_lookup`. Reuse its explanation and metadata without requesting the entire source pseudocode.
3. Bind each plan to the target open-session nonce, input digest, generation, function boundaries and bytes, source revision, enabled pack set, proposed field values, prior target values and options. Expire on any mismatch. Require explicit selection for writes. A later automatic mode should start disabled and accept only independently validated, unique exact or normalized matches.
4. Resolve type declarations in dependency order with forward declarations for cycles. Verify sizes, alignment, packing, bitfields, base offsets, enum values, argument locations and calling convention. Bind globals by reference role and layout, locals by storage, lifetime and definition-use evidence, and comments by stable anchors. Preserve user edits and report ambiguous fields individually. Never copy absolute source addresses or overwrite a conflicting definition by name.
5. Preflight the complete selection before each bounded write batch. Use the existing protected edit paths and a recoverable checkpoint. Abort on stale input. Re-read all changed fields, refresh affected functions and callers and compare two independent fresh inspections. Keep the existing final save and reopen checks. Mark each row applied, unchanged, skipped, conflicted, failed or rolled back.
6. On cancellation or failure, stop new writes, roll back the current batch where supported and verify rollback. Report committed batches and any unresolved state. Never claim atomicity across SQLite and an IDB. Reconcile interrupted operations from actual target state before retrying. Reapplying a completed plan must cause no further writes.

## 6. Short-lived cache for the same database

### Storage and expiry

Use a bounded process-local L1 and a per-user L2 SQLite database shared by local MCP processes. Keep persistent knowledge in a different database. A cache clear or eviction must never remove reviewed records. Default to disabled until change tracking passes the tests below.

| Proposed class | Initial TTL from capture |
| --- | ---: |
| Database summaries | 5 minutes |
| Function lists and deterministic searches | 15 minutes |
| Pseudocode, local evidence and references eligible for ordinary reads | 30 minutes |
| Disassembly, record layouts and enums | 60 minutes |
| Import and string inventories | 2 hours |

Start with 256 MiB per process and 2 GiB shared on disk, configurable globally and per IDB. Apply a per-entry cap, expire entries on read, sweep incrementally, then evict least recently used entries under pressure. Count SQLite side files and reserve free space. Reject expired leases after clock discontinuities. Never refresh TTL on a hit. Benchmark optional Zstandard compression for large payloads and store codec and uncompressed size with bounded decoding.

Use SQLite WAL on a local disk, short transactions, bounded busy waits, per-thread connections and versioned migrations under a process lock. Never hold a SQLite transaction while calling IDA. Store immutable payloads with checksums and publish complete rows atomically. Cache failures fall back to a normal authorized read. On knowledge store corruption, stop writes, preserve the original and provide verified restore or rebuild procedures.

### How to answer without calling IDA

Each worker publishes a small local state record readable by all central servers. Use shared memory where supported. Publish the worker and open-IDB nonces, registration binding, PID and start identity, generation, analysis and write flags, settings revision, hook health, sequence and heartbeat. A heartbeat alone cannot certify freshness.

1. Honor existing registry, input identity, visibility and routing checks first. A local marker cannot extend the current routing identity lifetime. If a probe is due, perform it. A fully local hit is possible only while every required guard is valid.
2. Build the key from user and project scope, instance and open-IDB identity, generation, worker, IDA, Hex-Rays and schema versions, effective settings, tool and canonical arguments with defaults. Keep ordered inputs ordered. Include all result-affecting filters, selectors and permission scope. Never key by file path or original module hash alone.
3. Publish a busy or invalid state **before** any managed write. An odd sequence means a write is in progress. Publish an even sequence only after edits, queued analysis and invalidations finish. Check the same valid sequence before and after each lookup and each fill. Discard a result if the sequence changed. Prevent a late writer from repopulating a newer generation.
4. Cover GUI actions, direct worker requests, Python edits, autoanalysis, undo, redo, IDB replacement, rebase, processor changes, hot reload and settings changes. A post-edit hook alone leaves a race. If the SDK cannot guarantee timely invalidation for a class of edits, require a live serialized read for that class. Never promise zero IDA traffic for unobservable changes.
5. Treat disconnect, heartbeat expiry, a missed event, hook failure, old worker, unknown identity, busy state or analysis in progress as ineligible. Preserve normal routing errors if the worker cannot be reached. A new central process can reuse L2 for the same live worker. A reopened IDB starts cold even at the same path.

### Dependencies and invalidation

Begin with one generation per open IDB. Introduce finer revisions only after comparing them against fresh results in shadow mode. A global epoch must still invalidate all tiers on uncertain changes.

| Change | Minimum affected data |
| --- | --- |
| Function name, prototype, bounds or shared tail | Function, owners, callers, references, lists and summaries |
| Local name, type, lifetime or comment | Function observations, relevant searches and summaries |
| Global name, type, value or reference | Object, all referring functions and dependent inventories |
| UDT, enum or class layout | Transitive dependent declarations, globals, functions and rendered output |
| Bytes, fixups, new code, segments or analysis | Rebuild affected indexes. Invalidate the entire IDB when the affected set is uncertain. |
| Decompiler options, SDK, plugin or schema | All dependent representations and pending handles |
| Python execution or unknown mutation | Block reuse before execution and invalidate the entire IDB afterwards, including failures. |

Cache detached data only. Ordinary eligible requests may project line text, diagnostics, variable evidence, calls, fields and references from one complete observation. Record which sections were captured. Missing evidence is a miss. Never serialize live SDK objects or Python contexts. Never use a partial response, error, timeout, cancellation, truncated preview or unstable pair as a successful cache fill.

### Strict bypass and concurrent clients

- Exclude writes, debugger and live UI state, arbitrary Python, identity and lifecycle commands, strict saves and reopens, post-edit readback, verification scans and all required fresh decompilations. In 1.52 this includes `pseudocode_check`, `local_evidence` and selective paired `analyze_batch`. Preserve fresh reads required by `metadata_snapshot` and `type_catalog`. Their digests can reduce output without relaxing their contracts.
- Preserve the existing verified `decomp_scan` continuation rules. A new first page or independent verification cannot reuse an old inspection. Never merge independent verification passes.
- Coalesce identical eligible misses within one generation. Start within a process, then add a short cross-process lease with owner identity, fencing token and crash expiry. A follower with a shorter deadline leaves independently. Cancel the underlying call only when no subscribers remain. No lock is held across IDA calls.
- Store results before client-specific rendering. Reapply access checks, response limits, truncation notices, session logging and output ownership for each recipient. Never share raw response handles or assume another model has seen a result.

### Controls and token savings

Propose `cache_control` actions `status`, `configure`, `clear`, `invalidate`, `stats` and `verify`. Persist global defaults and per-database overrides using the concurrency pattern of [debug_logs](../../../src/ida_auto_mcp/tools/debug_logs.py). Support explicit inheritance, a per-call fresh bypass, opt-out from disk storage and a strict emergency disable that clears L1 and invalidates L2 across processes.

Offer explicit `if_digest`, `changes_only`, `since_revision` and selective retrieval by `result_id` where compatible. A delta requires a matching scope and caller-supplied baseline. Include deletions, skipped items, diagnostics, cursor and revision. An unknown baseline requires a full result or a clear restart signal. A short-lived historical result remains retrievable only by its owner. No implicit suppression after a client reconnect or context reset.

Track hits by tier, misses by reason, discarded fills, invalidations, busy waits, shared requests, actual IDA calls, decompilations, elapsed time, bytes and tokens. Record source versions and aggregate counts by default. Keep code, annotations and file paths out of metrics. Log detailed comparisons only under explicit debug settings.

## 7. Delivery sequence and acceptance gates

Each phase should be independently switchable, tested and committed with the project versioning rules. Publish no release solely for a plan. Keep existing clients working with older workers by negotiating capabilities and falling back to existing tools.

| Phase | Deliverable | Gate before moving on |
| --- | --- | --- |
| 0 | Scope decision, storage and privacy review, contract updates, test corpus and baseline measurements | Record current tool outputs and independent ground truth. Agree on limits and migration policy. |
| 1 | Canonical encoders, two digests, reviewed records, adapter for existing SQLite libraries | Deterministic fixtures, collision handling, deletion and revocation tests pass. No target writes. |
| 2 | FLIRT-like pack builder, exact and relocation-aware recognition, cross-module lookup and preview | Recognize known routines after closing the source. Report ambiguous and unsupported cases without guessing. |
| 3 | Guarded type and annotation transfer, target verification, rollback and resumable application | No incorrect automatic writes on the held-out corpus. Preserve manual work. Verify full save and reopen. |
| 4 | Structural and semantic candidate ranking | Report top-1 and top-5 against the current matcher, including missed cases and latency. Review only. |
| 5 | Worker generation publication, hook coverage and shadow comparisons | Demonstrate invalidation ordering per supported SDK and mode. Leave unproven classes on live reads. |
| 6 | L1 and L2 for allowlisted reads, TTL, quotas, controls and metrics | Zero stale hits and zero cross-session data leaks in stress tests. Confirm no worker requests on eligible warm hits. |
| 7 | Detached evidence projections, deltas and concurrent request sharing | Reconstruct full results exactly. Preserve independent cancellations, deadlines and strict pass counts. |
| 8 | Pilot, documentation, rollback rehearsals and release decision | Recheck supported versions, publish benchmark scope and limitations, enable only validated paths. |

### Required tests

Use generated, locally owned reference modules with labelled functions and separate builds held out from tuning. Keep labels outside the matcher. Reuse [matching](../../../tests/test_build_match.py), [metadata](../../../tests/test_transfer_metadata.py), [source-closed scenarios](../../../tests/test_original_cases.py), [routing](../../../tests/test_router.py), [pagination](../../../tests/test_cache.py), [bulk evidence](../../../tests/test_bulk_evidence_live.py) and [strict regressions](../../../tests/test_recovery_performance.py).

- **Identification.** Test identical functions in different DLLs, rebasing, moved imports, changed constants, architecture and ABI mismatches, shared tails, thunks, padding, identical code folding, missing chunks, inlining and different optimization levels. Force collision buckets with test doubles for one and both digests. Verify that content and dependency checks still reject the wrong match.
- **Packs.** Build twice from identical inputs. Compare manifests and match sets. Test conflicting libraries, aliases, circular references, wrong or unknown versions, revoked packs, corrupt payloads, untrusted imports, missing dependency bundles and a closed source IDB. Check the library flag independently from the function name.
- **Transfer.** Cover nested records, arrays, unions, bitfields, callbacks, prototypes, reused stack slots, unavailable source data, differently bound globals and existing explicit names. Modify a target between preview and apply. Interrupt a batch, reopen and reconcile. Verify target values, unaffected fields, strict diagnostics and rollback.
- **Cache.** Compare every enabled read against a fresh control under the same generation. Race edits against lookup and fill. Test undo, redo, direct Python, settings changes, cold reopen, same input in two edited IDBs, reused PID or port, stale marker, dropped event, worker crash, hot reload, full disk, locked SQLite, corrupted payload, clock changes and expiry.
- **Concurrency.** Run several central processes and independent sessions against disposable workers. Exercise duplicate requests, one cancelled subscriber, expired leader, concurrent clear, configuration races and unrelated databases. Verify per-client ownership, error visibility and no duplicate target writes.
- **Verification.** Instrument native reads and decompilations. Inject disagreement in the second pass after a warm hit. Assert that failures, red locals, warnings, changed trees and incomplete coverage remain visible. Confirm no bypass of strict save and reopen verification.

### Measurements and rollout

Start headless on IDA 9.2 and 9.5 with isolated profiles and disposable copies. Test GUI event ordering only on an isolated Windows desktop after confirming isolation. If unavailable, leave GUI reuse disabled. Expand to other supported adapters before claiming coverage. Remove temporary artifacts after each run.

Compare 1.52, the new build with features off, cold and warm cache, and reuse with the source closed. Include a large module, multiple related builds and unrelated controls. Record corpus size, versions, hardware and settings. Time indexing and first capture separately. Alternate runs with warm-up and at least 30 measured pairs for median and p95. Report input and output tokens separately using `o200k_base`, counting content once. Measure total work to recover a module, including review and verification.

Report precision, recall, false positives, top-1 and top-5, conflicts, abstentions, confirmed library identifications and correct fields transferred. Report stale hits, actual IDA calls, cache size, hit rate and latency by tier. A reduction in runtime alone does not establish token savings. Publish observed results and sample counts without projecting them onto other projects.

Start with report-only knowledge lookup and shadow cache verification. On a stale hit disable the affected cache class, invalidate it and preserve a diagnostic for reproduction. On an incorrect transfer suspend automatic use of the responsible pack and list affected applications. Keep the existing live route, original libraries and manual transfer available throughout rollout. Test disabling both features and restoring a verified knowledge backup before enabling automatic use.
