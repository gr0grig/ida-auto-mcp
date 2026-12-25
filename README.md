![ida-auto-mcp](./ida-auto-mcp-banner.jpg)

# ida-auto-mcp

**ida-auto-mcp can significantly reduce token usage** by running ready-made scripts for common analysis tasks inside IDA. For example, `recovery_stats` with `whole=true` summarizes issues across a database, and `decomp_scan` returns only the findings you choose to inspect. The model can focus on those results without generating a new script or reading every function's pseudocode.

This fork of [MeroZemory/ida-multi-mcp](https://github.com/MeroZemory/ida-multi-mcp) fixes bugs in individual MCP tools and adds features for recovering code in IDA.

- **Find gaps in decompiled code.** Flag unnamed globals, missing prototypes and suspicious field accesses. Inspect C++ vtables and RTTI.
- **Reuse work across builds.** Match functions and transfer names, types, structures, enums and comments between IDA databases.
- **Review a database in pages.** Summarize findings, inspect call arguments and variable lifetimes, then preview batches of names, types, comments and library flags.
- **Run longer analyses.** Keep Python state across calls and cancel a specific queued or running operation.
- **Make edits more reliable.** Preview type changes, verify local renames and search for UTF-8 strings without opening IDA dialogs.
- **Save and close a GUI instance.** Save in place or write a snapshot. Close the selected IDA instance without dialogs after a successful save.

The package, CLI and MCP server use `ida-auto-mcp`. Use `ida_auto_mcp` for Python imports and `python -m` commands.

## Installation

### 1. Check IDA's Python environment

You need IDA Pro with IDAPython, Python 3.11 or newer, and pip. Pseudocode and local-variable tools also require a Hex-Rays decompiler for the target processor.

Run these lines in IDA's Python console to identify its Python version and installation directory.

```python
import sys
print(sys.version)
print(sys.base_prefix)
```

In a terminal, check the interpreter you plan to use for installation.

```sh
python --version
python -m pip --version
```

Choose a Python environment whose packages are visible to IDAPython. For example, if IDA uses Python 3.12, replace `python` throughout the commands below with `py -3.12` on Windows or `python3.12` on macOS and Linux.

### 2. Install the package

Choose **one** installation method.

**Latest stable release** — Install the [release package](https://github.com/gr0grig/ida-auto-mcp/releases/latest) with pip. This method works without Git.

```sh
python -m pip install --upgrade https://github.com/gr0grig/ida-auto-mcp/releases/latest/download/ida-auto-mcp.zip
```

**Development build** — With Git installed, install the current development build from the [main branch](https://github.com/gr0grig/ida-auto-mcp/tree/main).

```sh
python -m pip install --upgrade git+https://github.com/gr0grig/ida-auto-mcp.git@main
```

**From a local copy** — Open a terminal in the folder containing `pyproject.toml` and run the following command. For development, use `python -m pip install -e .` to keep the installation linked to your checkout.

```sh
python -m pip install .
```

### 3. Install and verify the IDA loader

```sh
python -m ida_auto_mcp --install
python -m ida_auto_mcp --verify
```

The [installer](src/ida_auto_mcp/__main__.py) deploys the loader and configures detected MCP clients. Review its output for skipped configuration files. The verification command should report `"match": true`.

| Platform | Default loader location |
| --- | --- |
| Windows | `%APPDATA%\Hex-Rays\IDA Pro\plugins\ida_auto_mcp.py` |
| macOS and Linux | `~/.idapro/plugins/ida_auto_mcp.py` |

To install the loader in one specific IDA installation, append `--ida-dir "C:\Program Files\IDA Professional 9.5"` to **both** commands, substituting your IDA directory.

### 4. Connect your MCP client

Restart the MCP client. If the installer configured it automatically, continue to step 5. For manual setup, print the configuration for the Python interpreter you used above.

```sh
python -m ida_auto_mcp --config
```

For clients that use `mcpServers`, merge the generated entry into the existing configuration. A Windows installation using Python 3.12 might produce this JSON.

```json
{
  "mcpServers": {
    "ida-auto-mcp": {
      "command": "C:\\Python312\\python.exe",
      "args": ["-m", "ida_auto_mcp"]
    }
  }
}
```

Use the path from your own `--config` output. For Codex, see the [TOML example](docs/troubleshooting.md#windows-client-configuration). Restart the client after any manual changes.

### 5. Verify the connection

1. Start IDA and open a binary or database. If IDA was already running during installation, save your work and restart that instance to load the plugin.
2. Run `python -m ida_auto_mcp --list` in the terminal. Check the binary name and process ID.
3. In the MCP client, call `list_instances()`. Copy the selected entry's `id` into `server_health(instance_id="ID")`. Check `idb_path`, `ida_version` and `plugin_version`.
4. For a newly opened binary, call `analysis_wait(instance_id="ID")` and check `finished` before relying on function counts or references.

### Optional headless setup

For managed sessions without a GUI, use an IDA installation that includes IDA Library. Install the Python bindings in the worker's environment.

```sh
python -m pip install "idapro>=0.0.7"
```

Set `IDADIR` in the MCP server's environment to the IDA installation directory, then restart the server. If the worker uses a different interpreter, add `--idalib-python` and its absolute executable path to the server arguments. Use `idalib_open` on a disposable input to verify the setup and `idalib_close` to close it. See [headless setup](docs/installation.md#headless-setup) for library discovery and [troubleshooting](docs/troubleshooting.md) for missing tools or registrations.

### Updating the plugin

The updater compares the version in the latest GitHub release ZIP with your installed version. Choose **Edit → Plugins → ida-auto-mcp: Check for updates...** in IDA or use [`plugin_update` through MCP](docs/updates.md#from-mcp).

## Tested IDA versions

Last verified: 2026-12-25

Each release below was tested on Windows in both the interactive GUI and headless IDA Library modes. See the [regression results](docs/remaining-recovery-work.md#full-gui-and-headless-regression), [update and hot-reload tests](docs/updates.md#verification-on-windows) and [compiler test matrix](docs/compiler-test-matrix.md).

- IDA Pro 9.0
- IDA Pro 9.1
- IDA Pro 9.2
- IDA Pro 9.3
- IDA Pro 9.4
- IDA Pro 9.5
