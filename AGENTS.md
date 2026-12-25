# AGENTS

Last updated: 2026-12-25

## 1) Entry Rules
- Read order: `docs/README.md` -> `docs/.ssot/PRD.md` -> `docs/.ssot/contracts/*` -> target domain docs.
- Conflict resolution: Contracts are the source of truth.

## 2) Documentation Rules
- Do not redefine contract semantics outside `docs/.ssot/contracts/*`.
- Use links + versions when referencing contracts.
- Update absolute dates in modified docs.

## 3) Code/Docs Traceability
- When changing architecture or behavior docs, include references to affected code paths.
- Keep roadmap and PRD synchronized with repository reality.

## 4) Test databases
- Use headless IDA Library workers for tests, including synthetic IDBs and schema generation. The idb_verify tool uses the headless idat CLI for its disposable verification copy. Set `IDA_HEADLESS=1` and select the installation with `IDADIR`. Use a private registry per run.
- GUI commands may be tested in real IDA GUI instances. Limit this exception to GUI-specific behavior such as dialog inspection, GUI registration, opening, saving and closing. Use disposable databases and close only instances created for the test. Report GUI coverage separately.

## 5) Project Profile
- CLI-centric project
- No external HTTP API spec
- No DB-backed schema docs
- Uses AI agents
- Does not use RAG KB currently
