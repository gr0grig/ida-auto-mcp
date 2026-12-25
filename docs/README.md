# Documentation Hub

Last updated: 2026-12-25
Status: Active

This document is the entry point for the `ida-auto-mcp` documentation.

## User guides

- [Installation and MCP client setup](installation.md)
- [Command-line reference](cli.md)
- [Tools, Python contexts and cancellation](tools.md)
- [Recovery workflows, coverage and limits](recovery-workflows.md)
- [Original recovery scenarios and headless checks by IDA release](original-scenarios.md)
- [Recovery audit results and cross-version regression matrix](remaining-recovery-work.md)
- [Headless and GUI test examples for all 126 IDA worker tools](tool-test-coverage.csv)
- [C++ compiler and target test matrix](compiler-test-matrix.md)
- [Troubleshooting](troubleshooting.md)
- [Architecture](architecture.md)
- [Function similarity](function-similarity-usage.md) and [performance](performance.md)

## Governance First
- Governance entry: this file (`docs/README.md`)
- Top authority (SSOT): `docs/.ssot/contracts/*`
- Precedence when documents conflict:
1. `docs/.ssot/contracts/*`
2. `docs/.ssot/PRD.md`
3. `docs/.ssot/decisions/*`
4. `docs/.ssot/architectures/*`
5. `docs/plans/_completed/*`
6. `docs/ops/*`

## Canonical Map
- SSOT root: `docs/.ssot/`
- PRD: `docs/.ssot/PRD.md`
- Contracts: `docs/.ssot/contracts/INDEX.md`
- Decisions: `docs/.ssot/decisions/INDEX.md`
- Architecture: `docs/.ssot/architectures/00_INDEX.md`
- SSOT TODO: `docs/.ssot/TODO.md`
- Ops roadmap: `docs/ops/ROADMAP.md`
- Installation guide: `docs/installation.md`

## Applicability Snapshot
- HTTP API spec: `N/A` (CLI-centric for now)
- DB schema docs: `N/A` (file-based registry)
- Runbook: `N/A` (not an on-call service)
- KB config: `N/A` (`uses_rag_kb: false`)
