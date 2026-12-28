# Decisions Index

Last updated: 2026-12-28
Status: Active

## Decision Baseline
- ADR-001: Single MCP aggregator + per-instance routing
- ADR-002: Dynamic port binding for IDA plugin
- ADR-003: File-based registry + lock + atomic write
- ADR-004: Explicit `instance_id` requirement

## ADR-005. Local reuse stores

Allow separate user-local SQLite stores for reviewed signatures and disposable read results. A signature can propose metadata across IDBs. Only the target worker may validate and apply it. A cached result is scoped to one live session. Neither store can satisfy an independent check. Keep caching off by default. See [Reuse v1](../contracts/reuse.md) and the [implementation plan](../../plans/01-recovery-reuse/README.md).

## Source
- Summary: `docs/.ssot/architectures/20_adr_summary.md`
- Follow-up: ADR file splitting is tracked in `docs/.ssot/TODO.md`
