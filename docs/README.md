# ida-auto-mcp documentation

Last updated: 2026-12-28

## Start here

1. [Install the package and verify the loader](installation.md). The MCP client starts the [stdio server](cli.md). You can read the [recovery guide](../src/ida_auto_mcp/recovery-guide.md) with `get_instructions()` before opening a database.
2. **Choose the requested mode.** Use the GUI for the primary database by default. Follow an explicit request for CLI, headless or another mode. Use a disposable headless worker for tests by default.
3. Call `list_instances()`. If the database is already open, select its `instances[].id` and check its `type` and PID. Otherwise use the table below. Keep one agent per database, including reads.
4. Call `server_health(instance_id="ID")` with the selected ID. Confirm the absolute `idb_path`, `ida_version` and `sdk_adapter`. Wait for new analysis with `analysis_wait(instance_id="ID")` before relying on function counts or references. Start with `survey_binary(instance_id="ID")`.

| Task | Start | Finish |
| --- | --- | --- |
| Work interactively | Open the file in IDA or use `gui_open` for an existing packed database | Save with `idb_save`. For normal exit use `ida_close` with the exact `expected_path` and wait for the PID to exit. |
| Work headlessly | Use `idalib_open` for a binary or database when IDA Library is configured | Save with `idb_save` and close with `idalib_close`. |
| Check a packed snapshot | Use `idb_verify` to run `idat` on a temporary copy | Inspect the verification result and any sample mismatches. The check leaves no interactive session. |

See [saving, backups and reconnection](recovery-workflows.md#session-checklist) and [startup troubleshooting](troubleshooting.md#database-startup) before reopening an unresponsive database.

## Find a tool or workflow

- [Debug MCP requests and responses](tools.md#session-logging) with the opt-in `debug_logs` tool.

- [GitHub updates and hot reload](updates.md)
- [All bundled tools by task](tool-index.md) and [parameters, examples and limits](tools.md)
- [Recovery workflows](recovery-workflows.md) and [the checklist served to MCP clients](../src/ida_auto_mcp/recovery-guide.md#full-recovery-checklist)
- [Cross-build transfers](tools.md#cross-build-function-transfer), [function similarity](function-similarity-usage.md) and [performance](performance.md)
- [Troubleshooting](troubleshooting.md) and [architecture](architecture.md)

## Check test coverage

- [Windows GUI and headless results on IDA 9.0 through 9.5](remaining-recovery-work.md#full-gui-and-headless-regression) and [per-tool test cases](tool-test-coverage.csv)
- [1.0 incident fixes and verification](recovery-10.md)
- [0.99 recovery changes, per-call timeouts and incident tests](recovery-099.md)
- [Packed database startup on 9.4 and 9.5](remaining-recovery-work.md#packed-database-startup-on-94-and-95)
- [Original recovery scenarios](original-scenarios.md), [follow-up audit](remaining-recovery-work.md) and [compiler and target matrix](compiler-test-matrix.md)

## Reuse across modules

- [IMPRINT signatures, guarded transfer and local cache controls](imprint.md)

- [Cross-module knowledge, local FLIRT-like signatures and shared read caching](plans/01-recovery-reuse/README.md)

## Project references

In order of precedence, consult the [contracts](.ssot/contracts/INDEX.md), [product requirements](.ssot/PRD.md), [decisions](.ssot/decisions/INDEX.md), [architecture notes](.ssot/architectures/00_INDEX.md), completed plans and [roadmap](ops/ROADMAP.md). See the [documentation backlog](.ssot/TODO.md) for open work.
