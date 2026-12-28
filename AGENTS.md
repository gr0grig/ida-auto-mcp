# AGENTS

Last updated: 2026-12-28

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
- On this Windows machine each IDA installation has its own `idapro.hexlic`. Run GUI tests without concurrent headless or GUI runs of other IDA versions. On Windows the native license selector can retain a path from another release even with separate APPDATA profiles. Inspect the observer events and repeat any affected run in isolation. Run serial GUI checks with `scripts/with_ida_license.ps1 -Version 9.3 -Run { ... }`, selecting the matching version and waiting for all its children before the block returns. Before a temporary switch, preserve the original `%APPDATA%\Hex-Rays\IDA Pro\idapro.hexlic` with its attributes in `backup_idapro.hexlic.bak`. Verify the backup and never overwrite it with a test license. Switch the shared file only between serial runs. Restore the original and verify its contents and attributes afterward. Keep all license files outside the repository.

## 5) Versioning and publication
- The first stable release is `1.0`. The updater test release was `0.99`.
- After `1.0`, increment the minor integer for each subsequent change commit. Include the bump in the same commit, without recursive version-only commits. Examples include `1.1`, `1.124` and `1.4356`. Never treat the version as a decimal or roll over the minor number.
- Keep `pyproject.toml`, the package version and MCP server versions in sync. Test the committed runtime before publishing an update. Publish only when authorized.
- Publish GitHub Releases only from tested commits on `main`. Attach `ida-auto-mcp.zip` built with `python scripts/prepare_update.py --archive dist`. The plugin downloads that asset via `releases/latest/download/`. A push alone does not publish an update. Stage new files under `src/ida_auto_mcp`, run `python scripts/prepare_update.py` and commit the refreshed checksums in `pyproject.toml` with the changes. Run `python scripts/prepare_update.py --check` before pushing. See the [update procedure](docs/updates.md#maintainers).

## 6) Project Profile
- CLI-centric project
- No external HTTP API spec
- Document local reuse schemas under docs/.ssot/contracts. No external database service.
- Uses AI agents
- Does not use RAG KB currently
