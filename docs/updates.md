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

## Distribution and recovery

The [updater](../src/ida_multi_mcp/updater.py) trusts the [GitHub updates branch](https://github.com/gr0grig/ida-auto-mcp/tree/updates). Only publish reviewed code there. The manifest and archive come from that same repository over HTTPS. SHA-256 checks consistency between them. The digest does not independently authenticate the publisher. The manifest pins the archive to a specific Git commit. GitHub may briefly cache the previous version, which still points to its original files. A checksum mismatch stops installation.

The [bootstrap](../src/ida_multi_mcp/_release.py) selects a newer per-user runtime under `~/.ida-mcp/updates/<installation-key>/`. The original checkout or installed package stays in place. To revert to the base installation, close affected workers and the server, move that installation's `current.json` aside, then restart. Keep older directories until processes using them have exited.

## Maintainers

Keep `0.99` during update testing. The first accepted release is `1.0`. Then increment the minor integer with every change commit under the [project rules](../AGENTS.md). Compare versions as integer pairs, so `1.124` comes after `1.99`.

Run `python scripts/publish_update.py` to validate the committed runtime. With authorization, add `--publish` to fast-forward only the distribution branch. The [publisher](../scripts/publish_update.py) includes the package tree and a manifest. It refuses to overwrite a published version with different content. During development only, `--replace-test-build` also permits another `0.99` build. Existing installations with the same version skip downloads. Run the [offline checks](../tests/test_plugin_update.py) and [live tests](../tests/test_plugin_update_live.py) on disposable installations. Set `IDA_UPDATE_NETWORK=1` for the published build checks, including the two expected GUI messages on an [isolated desktop](recovery-workflows.md#gui-dialog-checks).
