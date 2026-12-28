# Plugin updates and live tool replacement

Last updated: 2026-12-28

[Installation](installation.md) · [Tool index](tool-index.md) · [Recovery workflow](recovery-workflows.md#session-checklist)

## From the IDA GUI

Choose **Edit → Plugins → ida-auto-mcp: Check for updates...** to download the [latest stable ZIP](https://github.com/gr0grig/ida-auto-mcp/releases/latest/download/ida-auto-mcp.zip) and install it if its version is newer. This command is separate from the existing server toggle. The [menu handler](../src/ida_auto_mcp/plugin/update_menu.py) downloads in a background thread. A nonmodal result window reports the active version, an already-current installation or the error. There is no automatic check at startup.

## Testing an upgrade before publication

With the `v1.0` tag available locally, set `IDA_UPDATE_LOCAL=1` for [the live update tests](../tests/test_plugin_update_live.py). They build the candidate ZIP from tracked files and redirect only the previous release's download to that file. Use a disposable headless profile for `test_local_release_install`. Use the isolated desktop runner for `test_local_release_menu`. Run it separately from tests of other IDA releases on Windows. The native license selector can remember a path from a concurrent installation even when profiles differ. These checks do not publish or download a release.

The [worker initialization](../src/ida_auto_mcp/ida_mcp/__init__.py) loads the candidate's synchronization decorators but retains the existing HTTP listener, cancellation registry and native callbacks. [Pointer analysis](../src/ida_auto_mcp/ida_mcp/pointer_evidence.py) updates independently of the persistent Hex-Rays repair hook. This allows upgrades from 1.0 to run the new scan rules without replacing an active callback.

## Central server

Use [server_status](../src/ida_auto_mcp/central.py) to compare the central PID and running version with the local installation. Filter with `instance_id`. Each worker version comes from registration or the last successful full `server_health` or `plugin_update` observed by this process. A null value means unknown. Request full worker health separately when fresh data is needed.

| Call | Effect |
| --- | --- |
| `server_status()` | Inspect versions, other active requests, generation and the last activation error without contacting IDA. |
| `server_update(action="check")` | Compare the local installation pointer with the running version without applying it. |
| `server_update()` | Apply or retry a compatible local update. The default action is `apply`. |

After installing a release, each central process sharing the same installation checks the local pointer before its next ordinary request when idle. No background download is involved. If a call is running, a manual update reports `deferred`. Let the call finish and retry, or allow the next ordinary request to activate the update. A failed candidate leaves the previous tools active. Inspect `last_error`, repair the installation and retry explicitly or install a newer build.

The [runtime loader](../src/ida_auto_mcp/central_runtime.py) keeps the transport, worker manager, output handles and connections alive. Existing clients receive `notifications/tools/list_changed` with their next response. Refresh the tool list and use `get_instructions` for current guidance. The [contract](.ssot/contracts/tool_contract.md#central-runtime-updates) describes compatibility limits.

Processes started before this feature require one planned reconnect. Finish active calls and save any temporary headless work first. Disconnecting the owner can close nonpersistent headless workers. A different installation path uses its own update directory. Replacing source files or installing a wheel in place requires a restart.

## From MCP

Check the target with `list_instances()` and `server_health(instance_id="ID")`. The latter includes `plugin_version`. Run one of the following actions when other work on that database has finished.

| Call | Effect |
| --- | --- |
| `plugin_update(instance_id="ID")` | Download the release ZIP into memory and compare versions without writing files. Returns `available`, `current` or `reload_required`. |
| `plugin_update(instance_id="ID", action="install")` | Check, install if newer and activate the tools in this worker. Returns `updated`, `reloaded` or `current`. |
| `plugin_update(instance_id="ID", action="reload")` | Load the installed worker tools again without network access. Useful after editing an active development checkout. |

The [MCP command](../src/ida_auto_mcp/ida_mcp/api_core.py) runs without dialogs. Compare `previous_version`, `running_version`, `installed_version` and `latest_version`. The last value is null for an offline reload.

The [swap](../src/ida_auto_mcp/hot_reload.py) loads candidate tools and resources separately before replacing the running registries. It keeps the database, listener, PID, instance ID and Python contexts. It preserves disabled tools and headless restrictions. Busy workers reject activation. Wait for other requests to finish and retry. A failed import keeps the previous tools active.

Other open instances retain their current code until reloaded or reopened. Check [central status](#central-server) after installation. The legacy `restart_server` hint compares the worker's startup version with the installed version and cannot observe a separate central process. A separate server interpreter or checkout may require its own upgrade. Changes to the loader, GUI hooks, transport, synchronization and native callbacks require reopening the affected worker.

## Distribution and recovery

The [updater](../src/ida_auto_mcp/updater.py) uses one fixed URL for both the menu and MCP.

```text
https://github.com/gr0grig/ida-auto-mcp/releases/latest/download/ida-auto-mcp.zip
```

GitHub selects the release marked **Latest**. The plugin follows the release download redirects over HTTPS. It needs no Git installation, token or GitHub API calls. Both `check` and `install` fetch the ZIP once per request. A missing asset or network failure reports an error. There is no fallback to `main`.

The version comes from `pyproject.toml` in the archive. The updater compares integer pairs, so `1.124` is newer than `1.99`. It skips installation when the same or a newer version is installed. Before activation it checks the file list, paths, sizes, SHA-256 values, package version, tool catalogue and Python syntax. It stages only the declared runtime under `src/ida_auto_mcp/`. The checksums detect damaged files. They share the archive's origin and do not authenticate the publisher independently.

The [bootstrap](../src/ida_auto_mcp/_release.py) selects a newer per-user runtime under `~/.ida-mcp/updates/<installation-key>/`. The original checkout or installed package stays in place. To revert to the base installation, close affected workers and the server, move that installation's `current.json` aside, then restart. Keep older directories until processes using them have exited.

## Maintainers

The updater test release was `0.99`. The first stable release is `1.0`. For subsequent changes increment the minor integer under the [project rules](../AGENTS.md). Use a new version for each new release. Pushing commits to `main` alone does not publish an update.

1. Set the version in `pyproject.toml` and `src/ida_auto_mcp/__init__.py`. Stage new and removed runtime paths, then run [`python scripts/prepare_update.py`](../scripts/prepare_update.py). Commit the checksums in `pyproject.toml` with the source.
2. Run [`python scripts/check_release.py`](../scripts/check_release.py) to compare two ZIP builds and verify a clean pip install, the generated Codex entry, stdio initialization, tool discovery and uninstall in a private profile. Run `python scripts/prepare_update.py --check` and [offline checks](../tests/test_plugin_update.py). Build from a clean checkout of the tested commit with `python scripts/prepare_update.py --archive dist`. Verify that pip can install `dist/ida-auto-mcp.zip` in a clean environment.
3. When authorized, push to `main`. On GitHub create a draft release targeting the tested commit with tag `v<major>.<minor>`. Attach **ida-auto-mcp.zip** without changing its name. Publish it as the latest stable release. GitHub's automatic source archives are separate.
4. Verify the fixed URL above. Run [live update tests](../tests/test_plugin_update_live.py) with `IDA_UPDATE_NETWORK=1` on disposable installations. Use an [isolated desktop](recovery-workflows.md#gui-dialog-checks) for GUI tests.

## Verification on Windows

On 2026-12-28 the 1.65 central update suite and related regressions passed 156 tests each with IDA Professional 9.2 and 9.5 in headless mode. The [live case](../tests/test_central_live.py) used two shared clients and a disposable database. A running Python call deferred activation. Both clients retained the same worker PID, database path, Python context and function results through manual activation, a damaged package and automatic activation. The [local package tests](../tests/test_central_update.py) used staged builds with test versions and changed instructions. No public release was downloaded for these checks.

On 2026-12-25 the [live update suite](../tests/test_plugin_update_live.py) installed [release 0.99](https://github.com/gr0grig/ida-auto-mcp/releases/tag/v0.99) from the public latest ZIP on IDA Professional 9.0, 9.1, 9.2, 9.3, 9.4 and 9.5. Each version passed all three applicable GUI tests and all four applicable headless tests, for 42 successful cases. This targeted run used a disposable copy with a simulated 0.98 version to exercise installation. Each GUI ran on an isolated Windows desktop. A separate clean pip installation from the same public URL exposed 143 MCP tools, including 127 IDA tools. The downloaded ZIP matched the local build byte for byte.

- Both modes verified an actual change to a tool's output after reload, preserved Python context state, rejection of a broken import and a successful database save. The GitHub test checked a read-only version query, installation, a second install check and reopening with the installed runtime.
- The GUI observer recorded exactly the two expected nonmodal result windows from explicit menu actions. Both allowed a subsequent MCP call while visible. MCP updates displayed no dialogs.
- Headless tests also verified that reloading one worker left a second worker unchanged and that a restricted session still rejected Python execution.

The offline suite passed 763 tests and skipped 911 opt-in cases. The [updater tests](../tests/test_plugin_update.py) cover version ordering, invalid paths and metadata, checksum failures, busy workers, publication failure and concurrent installation. The [earlier full regression](remaining-recovery-work.md#full-gui-and-headless-regression) predates the update command.
