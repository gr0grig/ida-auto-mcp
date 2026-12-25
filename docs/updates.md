# Plugin updates and live tool replacement

Last updated: 2026-12-25

[Installation](installation.md) · [Tool index](tool-index.md) · [Recovery workflow](recovery-workflows.md#session-checklist)

## From the IDA GUI

Choose **Edit → Plugins → ida-auto-mcp: Check for updates...** to check GitHub and install a newer published build. This command is separate from the existing server toggle. The [menu handler](../src/ida_multi_mcp/plugin/update_menu.py) downloads in a background thread. A nonmodal result window reports the active version, an already-current installation or the error. There is no automatic check at startup.

Older installations without the command need a one-time [package upgrade](installation.md#upgrade-and-reconnect) and a restart of the affected IDA instance.

## From MCP

Check the target with `list_instances()` and `server_health(instance_id="ID")`. The latter includes `plugin_version`. Run one of the following actions when other work on that database has finished.

| Call | Effect |
| --- | --- |
| `plugin_update(instance_id="ID")` | Check GitHub without writing files. Returns `available`, `current` or `reload_required`. |
| `plugin_update(instance_id="ID", action="install")` | Check, install if newer and activate the tools in this worker. Returns `updated`, `reloaded` or `current`. |
| `plugin_update(instance_id="ID", action="reload")` | Load the installed worker tools again without network access. Useful after editing an active development checkout. |

The [MCP command](../src/ida_multi_mcp/ida_mcp/api_core.py) runs without dialogs. Compare `previous_version`, `running_version`, `installed_version` and `latest_version`. The last value is null for an offline reload.

The [swap](../src/ida_multi_mcp/hot_reload.py) loads candidate tools and resources separately before replacing the running registries. It keeps the database, listener, PID, instance ID and Python contexts. It preserves disabled tools and headless restrictions. Busy workers reject activation. Wait for other requests to finish and retry. A failed import keeps the previous tools active.

Other open instances retain their current code until reloaded or reopened. Restart the central MCP server to load new server code, instructions and schemas. The `restart_server` field compares the worker's startup version with the installed version. A separate server interpreter or checkout may require its own upgrade. Changes to the loader, GUI hooks, transport, synchronization and native callbacks require reopening the affected worker.

## Switching from the previous test build

An older `0.99` installation may still look for the retired distribution branch. Its built-in updater cannot migrate itself. If you installed that package from GitHub, run these commands once in the same Python environment. The forced reinstall is necessary because both test builds use the same version.

```sh
python -m pip install --force-reinstall --no-deps git+https://github.com/gr0grig/ida-auto-mcp.git@main
python -m ida_multi_mcp --verify
```

For an editable checkout, update the checkout on `main` instead. If verification reports a stale or missing loader, repeat [loader installation](../README.md#3-install-and-verify-the-ida-loader) with the original destination. Restart the central MCP server and reopen the affected IDA instance after saving. Installations already using the new updater need no migration.

## Distribution and recovery

The [updater](../src/ida_multi_mcp/updater.py) reads [pyproject.toml](../pyproject.toml) from [main](https://github.com/gr0grig/ida-auto-mcp/tree/main) over HTTPS. This single response supplies the project version and the SHA-256 of every runtime file. A check downloads only that metadata. Installation reuses matching local files and retrieves changed or missing files only from `src/ida_multi_mcp/`. Documentation, tests, banners and Git history stay out of the update.

The hashes bind the contents to the version the worker checked. If a concurrent push or a stale cache returns different bytes, the worker stops before activation. Retry after GitHub has refreshed the files. Both code and checksums come from the same trusted repository. The checksums do not independently authenticate the publisher.

The [bootstrap](../src/ida_multi_mcp/_release.py) selects a newer per-user runtime under `~/.ida-mcp/updates/<installation-key>/`. The original checkout or installed package stays in place. To revert to the base installation, close affected workers and the server, move that installation's `current.json` aside, then restart. Keep older directories until processes using them have exited.

## Maintainers

Keep `0.99` during update testing. The first accepted release is `1.0`. Then increment the minor integer with every change commit under the [project rules](../AGENTS.md). Compare versions as integer pairs, so `1.124` comes after `1.99`.

1. Update the version in `pyproject.toml` and `src/ida_multi_mcp/__init__.py` together. Stage new or removed package files so Git lists the intended runtime.
2. Run [`python scripts/prepare_update.py`](../scripts/prepare_update.py) from a working tree containing the intended source. The helper records SHA-256 values in `[tool.ida-auto-mcp.files]` with LF line endings. Commit the source and `pyproject.toml` together.
3. Run `python scripts/prepare_update.py --check` and the [offline checks](../tests/test_plugin_update.py). Once authorized, push the reviewed commit to `main`. This is the only publication step.
4. Set `IDA_UPDATE_NETWORK=1` for the [live update tests](../tests/test_plugin_update_live.py). Test on disposable installations and use an [isolated desktop](recovery-workflows.md#gui-dialog-checks) for the expected GUI windows.

## Verification on Windows

On 2026-12-25 the [live update suite](../tests/test_plugin_update_live.py) exercised the earlier 0.99 test build on IDA Professional 9.0, 9.1, 9.2, 9.3, 9.4 and 9.5. Each version passed all three applicable GUI tests and all four applicable headless tests, for 42 successful cases. This targeted run used a disposable copy with a simulated 0.98 version to exercise installation. Each GUI ran on an isolated Windows desktop.

- Both modes verified an actual change to a tool's output after reload, preserved Python context state, rejection of a broken import and a successful database save. The GitHub test checked a read-only version query, installation, a second install check and reopening with the installed runtime.
- The GUI observer recorded exactly the two expected nonmodal result windows from explicit menu actions. Both allowed a subsequent MCP call while visible. MCP updates displayed no dialogs.
- Headless tests also verified that reloading one worker left a second worker unchanged and that a restricted session still rejected Python execution.

The [offline tests](../tests/test_plugin_update.py) cover version ordering, invalid archives, checksum failures, busy workers, publication failure and concurrent installation. The [earlier full regression](remaining-recovery-work.md#full-gui-and-headless-regression) predates the update command.
