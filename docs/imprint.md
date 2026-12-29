# IMPRINT and local read caching

Last updated: 2026-12-28

[Tools](tools.md) | [Reuse v1](.ssot/contracts/reuse.md) | [Design and acceptance gates](plans/01-recovery-reuse/README.md)

**IMPRINT** is the plugin's local library recognizer. Use it to identify previously reviewed routines after closing the source database. Its JSON packs are specific to ida-auto-mcp. Native IDA FLIRT files stay separate. Recognition and caching are independent capabilities.

## Setup

Use the same tested build on the server and worker. New installations include BLAKE3. For an older installation or optional compression, install the reuse dependencies with `python -m pip install -e ".[reuse]"` in the Python environment that launches the worker. BLAKE3 must be importable there. The central server can use Zstandard for large responses. Check `knowledge_control(action="list")` for `dual_hash`. Older workers can still use `name_library`. Restart existing MCP servers to pick up central commands and schemas. A headless worker must start with the generation publisher to participate in caching.

Local stores default to `reuse` beside the registry. Set `IDA_AUTO_MCP_REUSE_DIR` to the same absolute private local directory on participating processes to override it. Use a separate directory for unrelated trust boundaries. Treat the directory as sensitive. The knowledge store can include annotations, identifiers and, by explicit request, function bytes. The read cache may include pseudocode and static data. Protect exports like source material.

## Create and recognize a library

Use one agent per database and pass the exact `instance_id` on each worker call. Finish analysis first. The following snippets show argument objects. Substitute real addresses and IDs from the selected instance.

1. Choose reviewed source entries. `knowledge_index` inventories changed fingerprints without publishing annotations. `knowledge_store` publishes selected records. Name a confirmed external library only when the evidence supports that classification. Omit `external_library` for common application code.
2. Select `retain_material=true` only with permission to store the canonical code locally. Digest-only records provide hints. Set `metadata=false` for a lightweight name and comment inventory. Specify additional `types` when capturing metadata. `legacy` can restrict capture to entries confirmed by an existing `name_library` file. `supersede=true` retires old revisions for the same source and entry.
3. In the target, run `knowledge_restore` with `summary=true` for totals or `compact=true` for matched names and addresses. Follow `next_offset` for the same scope. The worker considers all selected entries before paging and rereads the scope on each call. `legacy=true` instead queries the original SQLite library for review.
4. Use `knowledge_lookup` with `details=true` for provenance and proposed annotations. Optional `ranking="structural"` or `"semantic"` must be enabled at capture too. The latter uses two fresh Hex-Rays observations. Use up to 32 entries per ranking page. Review candidates cannot authorize writes.

Example source capture with `knowledge_store`

~~~json
{"instance_id":"source","collection":"project_a","addrs":["0x401000"],"reviewer":"maintainer","retain_material":true,"ranking":"structural","timeout_sec":120}
~~~

Example target survey with `knowledge_restore`

~~~json
{"instance_id":"target","collection":"project_a","compact":true,"count":50,"timeout_sec":120}
~~~

The [extractor](../src/ida_auto_mcp/ida_mcp/api_knowledge.py) frames chunks and verifies two independent digests and retained material. Supported x86 PC-relative references and fixups can be normalized. It checks reference roles and resolves dependent routines from verified anchors. It does not remove arbitrary immediates. Other instruction families default to conservative byte matching. Short functions, shared chunks, ambiguous references, duplicate targets and derived evidence require review.

## Code hints in 1.62

Use `knowledge_lookup` with `hints=true` to compare reviewed code against the open target. The [lookup](../src/ida_auto_mcp/ida_mcp/api_knowledge.py) caps a page at 16 functions and reports `next_offset`. Request a single function for a large type graph. Each entry has a hints object keyed by evidence ID. Inspect the IDs on the match, candidates and optional ranking. A similarity suggestion always remains advisory.

~~~json
{"instance_id":"target","collection":"project_a","addrs":["0x402000"],"hints":true,"timeout_sec":120}
~~~

* Compare function names, both function comments, prototypes, globals, locals and argument positions. Each value carries a source and a state. A conflict includes the current value. Missing means no corresponding explicit value. Unbound means the target identity is uncertain. Declarations use the placeholder `__mcp_value`.
* The [metadata reader](../src/ida_auto_mcp/ida_mcp/transfer_metadata.py) binds only unique variable anchors. For each binding, uses lists up to 16 target addresses. Source references list up to 32 named code and data sites by chunk and byte offset. Omitted counts indicate additional sites.
* Type summaries include byte size and alignment, field offsets and widths in bits, nested types, arrays, unions and enum members. A private type library checks the source layouts without installing them in the target. Look for local_error and type_error. Use `details=true` for the underlying declarations. No token or change is made by lookup.
* Existing packs work without recapture. Metadata cannot be reconstructed from fingerprints alone. [Live checks](../tests/test_knowledge_live.py) cover closed sources, conflicting comments, changed builds and subsequent strict save and reopen.

## Automatic collection

Starting with 1.66, clean paired checks collect review-only hints in the shared local `imprint_auto` collection by default. No setup call is needed. The first check creates the local store. The default retains fingerprints and annotations without raw code bytes. Use `knowledge_stats(collection="imprint_auto")` to count records. Automatic capture does not scan existing databases in the background.

To keep projects separate, select a different collection before the first check with `knowledge_control(action="learn", collection="project_a_observations")`. The [worker](../src/ida_auto_mcp/ida_mcp/api_knowledge.py) ties the setting to the absolute IDB path and the SHA-256 of its input. A second copy stays independent. The setting survives reopening. A pause persists until an explicit `learn` call. Resume the default with `knowledge_control(action="learn", collection="imprint_auto")`. Use `action="learning"` to check it and `action="pause"` to stop without deleting evidence. Disabling, revoking or deleting a pack disconnects its collectors.

~~~json
{"instance_id":"source","action":"learn","collection":"project_a_observations","include_material":false}
~~~

Run [pseudocode_check](../src/ida_auto_mcp/ida_mcp/api_pseudocode.py) for the functions just edited. Each stable function without diagnostics on a completed page contributes an observation. Omit additional full scans. Check `imprint.stored`, `unchanged`, `skipped`, `conflicts` and `errors`. Warnings exclude the affected functions. Failed, interrupted, unstable or pending reads block publication for the page. Automatic hints use native IDA type layouts, including nested anonymous unions. Explicit type transfer still requires a verified declaration round trip. Collection uses the existing pair of fresh reads. A clean page confirms stable diagnostics only. It cannot certify the recovered meaning of code. The optional work shares the caller's timeout. Use smaller pages for complex functions.

The [store](../src/ida_auto_mcp/knowledge.py) records explicit metadata even on unnamed routines and omits empty observations. It preserves function, instruction, Hex-Rays and available local comments. `source_notes` keys identify a source chunk and offset, a decompiler address and placement, or a local ID. These hints never write target comments. Referenced type declarations include dependencies. Use manual capture with `types` for additional definitions. Raw bytes require explicit `include_material=true` when enabling learning. Export is a separate choice.

Only an automatic snapshot fully covered by a richer observation of the same code can be retired automatically. Incomplete and identical repeats preserve richer data. Contradictions keep both versions and identify the conflicting entry. The collector does not combine unrelated snapshots. Inspect alternatives using `knowledge_lookup(hints=true)`. Automatic observations are review-only even with retained bytes. Publish independently confirmed functions with `knowledge_store` in a separate reviewed collection. Automatic capture does not run on saves or arbitrary edits. See [policy and concurrency tests](../tests/test_knowledge.py) and [live checks](../tests/test_knowledge_live.py).

## What persists

`knowledge_index` keeps an inventory revision digest per collection, source SHA-256 and function address. It cannot restore annotations. `knowledge_store` keeps reviewed names, function comments, origin, platform, external references, masks, length, instruction count and fingerprint keys. Each key combines encoded length, BLAKE3 and SHA-256. With the default metadata setting, the record also contains explicit declarations, local and global identifiers, binding keys and type definitions with dependencies. Local default names and guessed types are filtered.

With `retain_material=false` the bytes and normalized bytes are omitted. Optional ranking retains hashed feature windows. Enabling material also retains the canonical inputs to each selected fingerprint, including normalized instruction data and optional structural or semantic features. IMPRINT does not store a rendered pseudocode listing. A matching digest alone permits review only. See [storage and export](../src/ida_auto_mcp/knowledge.py).

## Transfer selected fields

Preview with `knowledge_apply`. Check existing values, names, declarations, bindings and conflicts. A preview has no write permission for unlisted fields. Reissue the exact request with its `token` within five minutes. A token is single use. Re-preview after an edit, expiry or restart. Each batch contains up to 32 entries.

~~~json
{"instance_id":"target","collection":"project_a","addrs":["0x402000"],"fields":["name","comments","prototype","types","globals","locals"],"timeout_sec":180}
~~~

Use `library` only for an externally sourced record. This requests IDA's `FUNC_LIB` flag. For external libraries, `locals` imports types and omits local names unless `local_names` is also selected. Preserve existing explicit user annotations. A conflict requires manual review. Verify `applied`, `verified`, `issues` and individual results. If a batch fails inspect `rolled_back` and `rollback_verified`. An interrupted journal entry requires a fresh preview and inspection of current values. Previous completed batches remain separate. Use the normal backup schedule and strict final save.

## Pack lifecycle

`knowledge_control` handles list, export, validate, import, trust, disable, enable, revoke and delete. Use a simple `filename` stem under the private folder. Export defaults to omitting material. Set `include_material=true` only for a complete authorized pack. Portable exports retain names, comments, type data and provenance. Inspect the file independently. The checksum detects changes and does not authenticate its author.

Import into an unused collection. Untrusted collections cannot participate in matching. Call `trust` once for the checksum, then confirm that exact digest only after review. `revoke` prevents further use and reports previous application IDs. It never silently undoes target edits. `delete` requires `confirm` equal to the collection name. `knowledge_stats` reports pack state and up to 50 recent applications. Use a validated export and a new collection for logical recovery. For a full backup including history, back up SQLite consistently with all clients stopped or use SQLite's backup API.

## Headless read caching

Use `cache_control(action="status", instance_id="...")` for one registered database. `settings.enabled` reports policy. `availability.eligible_now` and `eligible_tools` describe the latest marker snapshot. A hit still requires an identical valid query and the normal routing checks. The `reason` field explains a bypass. Older workers without a publisher cannot supply hits. A GUI marker requires an updated runtime, an idle analyzer and an inactive debugger. An idle worker can report `marker_expired` after five seconds even while its cached results are within TTL. The next eligible live request can refresh the marker. `registered_version` is registration metadata. A `version_mismatch` requires a different version in the published marker itself. A global status has no worker-specific availability.

After a hot worker update, call `server_health(instance_id=...)` once and check `plugin_version` before measuring cache hits. This binds the new publisher on IDA's main thread. An IDALib request sent before the first publication goes directly to IDA and cannot populate the cache. To verify reuse, compare two identical eligible reads and the change in `process_counts.ram_hits` or `process_counts.disk_hits`. Counters cover the central process. Disk entries are scoped to the selected database. When the GUI is debugging, automatic analysis is pending or the worker cannot publish a valid marker, expect live reads.

Enabled globally by default with a 24-hour TTL, 256 MiB in RAM and 2 GiB on disk. Existing explicit settings take precedence. Windows IDA Library workers with a live generation marker can reuse `list_funcs`, `list_globals`, `lookup_funcs`, `get_bytes`, `function_scope` and `function_observation`. Windows GUI instances use the same tools except `function_observation`. Before a GUI hit, the central server obtains a fresh main-thread identity and revision check. Unsupported workers and stale generation markers take the live route. Ordinary registration, identity and busy checks still apply. The publisher deliberately invalidates all reads on a potential edit. The effective lifetime can be much shorter than the TTL. Central sessions can reuse a verified response for the same worker. Distinct workers must each confirm their own first read. Identical disk payloads of at least 512 bytes after compression share storage, while validity and expiration remain independent. Check `shared_payload_reads`, `shared_payload_writes` and `disk_bytes_saved` in process counters.

To disable reuse globally, call `cache_control(action="configure", scope="global", enabled=false)`. To test reuse on a disposable workload, use `action="verify"`. Shadow mode compares each hit with a live response and stops caching on disagreement. Then set `action="configure"`, `enabled=true` and `verify=false`. Specify `scope="global"` or `scope="database"` with an instance. A database override survives reopening at the same path with the same input. `inherit` removes overrides. `status` and `stats` show effective settings, process counters and disk totals. `clear` and `invalidate` fence earlier results. `stop` disables caching and clears overrides and reusable entries across scopes. It leaves IMPRINT intact.

The optional `measure_tokens=true` setting loads tiktoken's o200k_base in the configuring server. Install tiktoken first. Its first initialization may download the vocabulary. For offline use prepopulate the tokenizer cache. Configure it again in each new server process to enable counting. For suppressed digest responses the process counters compare the original selected value to the unchanged reply. They exclude request parameters, transport overhead and one-time capture. `live_us` records aggregate time in worker requests for instrumented fills and shadow reads.

Defaults are 256 MiB RAM, 2048 MiB disk payload and 900 seconds from capture. Change `memory_mb`, `disk_mb`, `ttl_sec` or `compress`. Use `disk_mb=0` to avoid persistent result bodies. SQLite control data remains local. Keep extra free space for WAL, metadata and backups. The DB may retain reusable free pages after clearing.

Example `cache_read` for the pseudocode lines of a single-pass observation

~~~json
{"instance_id":"target","tool":"function_observation","params":{"addr":"0x402000","timeout_sec":120},"path":["lines"]}
~~~

Reuse the returned `digest` as `if_digest` to suppress an unchanged response. With RAM enabled, pass `result_id` as `since_revision` to get replacements and deleted paths. Apply replacements by path, including a complete replacement for resized lists. `result_id` alone requests the old view, labelled historical. A lost baseline requires a full query. `fresh=true` bypasses result caching. After truncation read the full output through `get_cached_output`.

For edits and verification use the original guarded commands. Python execution, strict scans, paired checks, saves and reopens never read these cached observations. [Live tests](../tests/test_reuse_live.py) and [concurrency tests](../tests/test_reuse_cache.py) exercise invalidation and cancellation.

## Measurements on 2026-12-28

[Reproduce the benchmark](../tests/test_reuse_bench.py) with the private Windows headless test setup, the dev and reuse dependencies and `IDA_REUSE_BENCH=1`. Run against 1.52 (commit `deb011e`) and 1.60 with the same test file. The source and target are independently built local MSVC x86 DLLs with 48 shared exported functions. Close the source before reading the destination, clear destination names and check the proposed name at every address. No user IDBs are involved.

The host ran Windows 11 Pro on an AMD Ryzen 9 9900X3D with 24 logical processors and about 126 GiB of usable RAM. Both fixtures used MSVC /Od. The table reports 30 timed requests after one warm-up per mode. Each time cell gives median / p95 in milliseconds. Token counts are for one request plus its response text, counted once with o200k_base. A one-token difference can come from the temporary instance ID. A digest request assumes a captured baseline.

| Workflow | IDA 9.2 ms | IDA 9.5 ms | Tokens 9.2 / 9.5 |
| --- | ---: | ---: | ---: |
| 1.52 name_library preview | 47.13 / 63.47 | 46.61 / 59.25 | 1907 / 1907 |
| 1.60 IMPRINT compact matches | 29.67 / 35.56 | 27.89 / 32.73 | 666 / 667 |
| 1.60 IMPRINT counts only | 18.68 / 41.02 | 16.11 / 36.66 | 51 / 52 |
| 1.52 list_funcs | 2.62 / 20.44 | 2.87 / 26.40 | 1192 / 1191 |
| 1.60 list_funcs, cache off | 3.98 / 17.07 | 15.18 / 27.34 | 1191 / 1192 |
| 1.60 list_funcs, warm | 0.86 / 1.21 | 0.73 / 1.18 | 1191 / 1192 |
| 1.60 cache_read, unchanged | 1.56 / 2.19 | 1.20 / 1.42 | 123 / 124 |

In request + response tokens, the original preview used 29 + 1878 on 9.2 and 28 + 1879 on 9.5. IMPRINT used 28 + 638 and 29 + 638 respectively. Counts used the same requests with 23 output tokens. In 1.60 a list used 26 + 1165 and 27 + 1165, compared to 76 + 47 and 77 + 47 for an unchanged digest. These are command costs, excluding human review and subsequent verification.

Cold capture took 344.73 / 973.17 ms with 1.52 and 87.14 / 112.37 ms with IMPRINT. The first compact search took 19.74 / 16.94 ms. Alternating the two methods within 1.60 for 30 pairs and checking the same 48 address/name pairs gave median times of 89.95 to 21.43 ms on 9.2 and 70.19 to 28.10 ms on 9.5. Compact mode omits the full annotation preview and saves about 65% of tokens. Counts alone cannot be used to approve a transfer.

With optional token measurement enabled, initial list cache fills took 82.34 / 70.51 ms, with 62 subsequent RAM hits per SDK in this workload. A single query may be cheaper live. A warm full response saves time but carries the same payload. An unchanged digest saves about 90% of tokens if the caller already has that payload. Cache-off medians increased on both versions in this run. They varied substantially across runs (13.19 / 3.26 ms in an earlier run), so the cause and size of the slowdown remain uncertain.

[Additional synthetic tests](../tests/test_knowledge_live.py) recovered 512 of 512 labels from the larger pair on each SDK, with no matches among 12 unrelated entries. The two-page survey including repeated scope checks took about 157 / 216 ms. On eight changed routines both the old sketch ranking and the new structural and semantic ranking placed the correct candidate first and in the top five in 8/8 cases. This small corpus does not establish a general accuracy improvement. The tests also exercise a modified constant, a relocated call, a changed reference, conflicting names, revocation, rollback and strict save and reopen of restored types.

## Live list_funcs follow-up in 1.61

The [benchmark](../tests/test_list_funcs_transport.py) uses the same Windows host, headless workers, MSVC /Od and one additional export per DLL. Run with IDA_HEADLESS=1 and IDA_LIST_BENCH=1, with a private empty reuse directory for each fixture. For each archived runtime, check 160 sequential tools/call results against the initial response with count=100. Each cell shows median / p95 milliseconds, excluding the first call. Both result hashes matched across all versions and SDKs.

| IDA | Functions / returned | 1.52 | 1.60 | 1.61 |
| --- | ---: | ---: | ---: | ---: |
| 9.2 | 49 / 49 | 2.68 / 26.09 | 13.38 / 25.74 | 1.47 / 1.74 |
| 9.2 | 513 / 100 | 13.66 / 26.03 | 12.46 / 27.49 | 2.03 / 2.57 |
| 9.5 | 49 / 49 | 13.27 / 26.72 | 14.90 / 27.51 | 1.25 / 1.48 |
| 9.5 | 513 / 100 | 8.36 / 27.27 | 14.86 / 27.37 | 1.72 / 2.08 |

The original connection setup cost varied sharply even on 1.52. In these runs, opening 160 loopback connections consumed 1.19 to 1.57 seconds per series. The [router](../src/ida_auto_mcp/router.py) and [worker](../src/ida_auto_mcp/ida_mcp/zeromcp/mcp.py) now negotiate one reusable connection for list_funcs. The result cache remained off. All 160 requests reached the worker over that connection, without another connect. After four idle seconds, a new connection is required. Initial 1.61 calls still took 6.73 to 46.33 ms. The improvement applies to repeated calls.

With IDA_LIST_EXPLICIT=1 the test writes an explicit disabled policy. The 1.61 medians were 1.60 and 1.53 ms on 9.2, 1.45 and 1.54 ms on 9.5 in ascending fixture size. Neither mode skips checking for a policy change. The live test also checks a rename, a changed filter and a closed socket.

A 1.63 rerun after adding code hints and automatic collection used the same disabled-cache protocol. For 49 and 513 functions, median / p95 times were 1.52 / 1.80 and 1.53 / 1.74 ms on 9.2, and 1.65 / 2.02 and 1.56 / 1.87 ms on 9.5. All four series reproduced the 1.52 response hashes with zero reconnections after the initial call. The first calls took 31.35 and 11.36 ms on 9.2 and 7.99 and 11.17 ms on 9.5.
