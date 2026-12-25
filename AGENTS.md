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
- Always run GUI checks on a separate Windows desktop. Use `python scripts/ida_gui_tests.py` with pytest arguments, pywin32 and IDA_GUI set to ida.exe. Never switch the user's desktop or fall back to it. Verify the desktop name inside IDA. Test GUI commands and, when explicitly requested, the full suite including invalid parameters. Use disposable databases and close only instances created for the test. Report GUI coverage separately.
- On this Windows machine each IDA installation has its own `idapro.hexlic`. Run serial GUI checks with `scripts/with_ida_license.ps1 -Version 9.3 -Run { ... }`, selecting the matching version and waiting for all its children before the block returns. Before a temporary switch, preserve the original `%APPDATA%\Hex-Rays\IDA Pro\idapro.hexlic` with its attributes in `backup_idapro.hexlic.bak`. Verify the backup and never overwrite it with a test license. Switch the shared file only between serial runs. Restore the original and verify its contents and attributes afterward. Keep all license files outside the repository.

## 5) Project Profile
- CLI-centric project
- No external HTTP API spec
- No DB-backed schema docs
- Uses AI agents
- Does not use RAG KB currently
