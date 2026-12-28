# Install and update ida-auto-mcp

Last updated: 2026-12-28

[Documentation index](README.md) · [CLI reference](cli.md) · [Troubleshooting](troubleshooting.md)

## Migrating scripts from ida-multi-mcp

Replace the retired command `ida-multi-mcp` with `ida-auto-mcp` in clients, scripts and CI. The equivalent stdio command is `python -m ida_auto_mcp`. Use the absolute Python executable from the installation environment to avoid PATH changes. The old module name `ida_multi_mcp` has no alias. Run `python -m ida_auto_mcp --config` to print the new client configuration. Update the server key and review permissions for the new tool prefix `mcp__ida-auto-mcp__`. Finish active batches and keep their scan cursors before changing an installation. Restart the client and check `list_instances` before resuming.

## Prerequisites

- Python 3.11 or newer with pip. Check [package metadata](../pyproject.toml) for dependencies.
- For GUI work, IDA Pro with IDAPython. The Windows [regression matrix](remaining-recovery-work.md#full-gui-and-headless-regression) covers IDA 9.0 through 9.5. Other releases use a generic adapter with capability checks. See [Tool Federation v1.6](.ssot/contracts/tool_contract.md#worker-sdk-selection).
- For pseudocode and local-variable tools, a working Hex-Rays decompiler for the target processor.
- For managed headless sessions, [IDA Library and its Python bindings](#headless-setup).

The Python distribution and CLI are named `ida-auto-mcp`. The import name is `ida_auto_mcp`. The [GUI loader](../src/ida_auto_mcp/plugin/ida_auto_mcp_loader.py) must be able to import that module from IDAPython.

## Choose a Python environment

In the IDA Python console, check the interpreter used by the GUI.

```python
import sys
print(sys.version)
print(sys.base_prefix)
```

Check the terminal interpreter before installing. Use the corresponding Python executable in all commands below. On Windows, for example, use `py -3.12` in place of `python` if IDA uses Python 3.12. On macOS or Linux, use the matching `python3.X`.

```sh
python --version
python -m pip --version
```

A virtual environment or pipx installation can run the central server. If IDAPython cannot import that installation, install the same package version for IDA's interpreter too. Keep the two installations in sync when upgrading.

The [installer](../src/ida_auto_mcp/__main__.py) uses the running Python executable even when its virtual environment is not activated. It preserves unrelated Codex TOML sections, existing server environment overrides for unrelated keys and invalid IDA configuration files. Check any skipped entries. For inline or interleaved TOML tables that cannot be edited independently, merge the output of `--config` manually. See [installation tests](../tests/test_install_release.py).

## Install from a checkout

Run these commands from the directory containing `pyproject.toml`. A regular installation copies the package. For development, substitute `python -m pip install -e .` for the first command.

```sh
python -m pip install .
python -m ida_auto_mcp --install
python -m ida_auto_mcp --verify
```

For the latest stable release, replace the first command with `python -m pip install --upgrade https://github.com/gr0grig/ida-auto-mcp/releases/latest/download/ida-auto-mcp.zip`. This works without Git. Use a checkout of `main` for development.

The [installer](../src/ida_auto_mcp/__main__.py) deploys the loader, tries to locate IDA Library and updates detected MCP client configurations. Review its output for skipped or locked files. The loader normally lives in a shared per-user directory.

| Platform | Default loader |
| --- | --- |
| Windows | `%APPDATA%\Hex-Rays\IDA Pro\plugins\ida_auto_mcp.py` |
| macOS and Linux | `~/.idapro/plugins/ida_auto_mcp.py` |

For a loader in a specific installation's `plugins` directory, pass the same `--ida-dir DIR` to install, verify and uninstall. This option changes the loader destination. Use `IDADIR` to select the native libraries for headless work.

## Headless setup

Install the optional bindings into the Python environment that will run the worker. From the checkout, run the following command.

```sh
python -m pip install ".[idalib]"
```

The [manager](../src/ida_auto_mcp/idalib_manager.py) looks for a valid `IDADIR` first, then `Paths.ida-install-dir` in `ida-config.json` under `%APPDATA%\Hex-Rays\IDA Pro` or `~/.idapro`. With multiple releases installed, set `IDADIR` explicitly in the MCP server's environment. The selected installation must contain `idalib.dll`, `libidalib.so` or `libidalib.dylib` for the host system.

If the worker uses a separate interpreter, add `--idalib-python` and its absolute executable path to the MCP server arguments. Library discovery controls whether the four `idalib_*` commands appear. Opening a disposable test input also checks that the worker can import the bindings and load the selected library. See [session management](tools.md#management-tools).

## Connect an MCP client

Restart the client after configuration changes. For manual configuration, run `python -m ida_auto_mcp --config` with the intended server interpreter. Use its generated command and arguments in the client's configuration format. A typical JSON client with the CLI on its search path can use the following entry.

```json
{
  "mcpServers": {
    "ida-auto-mcp": {
      "command": "ida-auto-mcp",
      "args": []
    }
  }
}
```

For a client without access to the terminal's search path, use the absolute Python executable and `["-m", "ida_auto_mcp"]`. See [Windows TOML quoting](troubleshooting.md#windows-client-configuration) for a Codex example.

## Verify the installation

| Check | What to look for |
| --- | --- |
| `python -m ida_auto_mcp --verify` | `match=true` compares the installed loader with the packaged loader. A Windows symlink can report zero length even when its target is correct. |
| MCP `get_instructions()` | A page of the recovery guide. This checks the central server even when no database is open. |
| `ida-auto-mcp --list` and MCP `list_instances()` | After opening an input, find the expected process in the same registry. An empty list is normal before opening an input. |
| MCP `server_health(instance_id="ID")` | Use the returned `instances[].id`. Confirm the database path, kernel release and selected adapter. |
| MCP `analysis_wait(instance_id="ID")` | Check `finished` before using function counts. See [analysis readiness](tools.md#analysis-readiness). |

## Upgrade and reconnect

For installations with the [built-in updater](updates.md), use the menu or `plugin_update` for a published runtime. Follow the steps below for the initial upgrade from an older package or to update the base installation.

1. Reinstall the updated package in each environment that loads it. For an editable checkout, verify the import path using `import ida_auto_mcp` and `print(ida_auto_mcp.__file__)`.
2. Run `--verify`. If the loader is missing or stale, repeat `--install` with the original destination and verify again. A copied loader can become stale after an upgrade.
3. Restart the central server for Python or startup-guide changes. For catalogue-only changes, use `refresh_tools()` and request `tools/list` again.
4. Save the selected database and reopen the affected worker to load changed plugin code. Follow the [session checklist](recovery-workflows.md#session-checklist). Other running instances keep their loaded code.

## Uninstallation

Close affected sessions first. `--uninstall` removes the loader and managed client entries. It preserves the shared registry and lock used by other installations. It is unnecessary for a normal upgrade. Run the package removal command with the interpreter used for installation.

```sh
python -m ida_auto_mcp --uninstall
python -m pip uninstall ida-auto-mcp
```

For a separate pipx installation, use `pipx uninstall ida-auto-mcp` to remove that environment. Restart the affected MCP clients.
