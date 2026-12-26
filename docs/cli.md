# Command-line reference

Last updated: 2026-12-26

[Documentation index](README.md) · [Installation](installation.md)

Run `ida-auto-mcp` without an action to serve MCP over standard input and output. The [CLI](../pyproject.toml) and `python -m ida_auto_mcp` use the [same entry point](../src/ida_auto_mcp/__main__.py).

## Actions

Use one action per invocation. Run `ida-auto-mcp --help` for the installed version.

| Action | Result |
| --- | --- |
| `--install` | Install the GUI loader, configure detected MCP clients and attempt IDA Library path detection. Review the printed changes. |
| `--verify` | Compare the installed loader with the packaged loader by SHA-256. Prints JSON and exits with 0 for a match or 1 otherwise. |
| `--config` | Print an MCP client configuration as JSON without editing the client. |
| `--list` | Print the registry entries, including PID and port. Use the MCP tools `list_instances` and `server_health` to confirm mode and IDB path. |
| `--uninstall` | Remove the selected loader, default registry files and managed client entries. Uninstall the Python package separately. |

## Paths and interpreters

| Option | Applies to | Meaning |
| --- | --- | --- |
| `--ida-dir DIR` | Install, verify, uninstall | Use `DIR/plugins/ida_auto_mcp.py` instead of the user plugin directory. Use the same value for all three actions. |
| `--registry FILE` | Server, list | Select a registry JSON file. The GUI plugin must use the same path. See [Registry v1.9](.ssot/contracts/registry_contract.md#path-resolution). |
| `--idalib-python EXE` | Server | Start managed headless workers with this Python interpreter. It defaults to the server interpreter. Install the package and `idapro` there and configure [IDA Library](installation.md#headless-setup). |

For a loader installed under a particular IDA directory, check the exact destination.

```powershell
ida-auto-mcp --verify --ida-dir "C:\Program Files\IDA Professional 9.5"
```

For an isolated registry, set the same environment variable before launching both the server and IDA. Restarting a terminal does not change the environment of an existing GUI process.

```powershell
$env:IDA_AUTO_MCP_REGISTRY_PATH = "C:\work\ida\instances.json"
ida-auto-mcp --list
```

The [registry implementation](../src/ida_auto_mcp/registry.py) reads that variable when the caller omits `--registry`. The uninstaller targets the default registry even when the server uses a custom registry.

## Batch clients

Keep a single stdio process open for a batch. With the Python MCP SDK, enter
`stdio_client(StdioServerParameters(command="ida-auto-mcp"))` and
`ClientSession(read, write)` once, await `session.initialize()`, then loop over
`await session.call_tool(name, arguments)` inside that context. Choose a client
timeout longer than the worker budget. Never retry a write on a lost reply.

The [default CLI](../src/ida_auto_mcp/stdio_startup.py) starts a separate server process for the session. If the worker exits during initialization, the CLI retries only the first initialize request. Pipelined commands wait for its response. A JSON-RPC error ends startup. If the connection drops after initialization, inspect operation_status and verify previous edits before trying again.

For short-lived scripts, the [initialized_stdio example](recovery-10.md#112---stdio-startup)
shows how to retry a closed connection during initialization. The helper requires
the optional Python MCP SDK. It yields only an initialized session.

[Server startup](../src/ida_auto_mcp/server.py) and tools/list read the bundled
schemas locally. Use refresh_tools explicitly for peer extensions. Restart
the stdio process after changing packages. Set IDA_AUTO_MCP_DISABLE_DISCOVERY=1
with a private IDA_AUTO_MCP_REGISTRY_PATH for isolated tests. File arguments
such as data_file are available only with IDA_AUTO_MCP_SCRIPT_DIR configured.

## Shared local host

Use the [local bridge](../src/ida_auto_mcp/shared.py) to reuse one catalogue and worker manager across independent scripts. In PowerShell start the host in a terminal and keep its standard input open.

```powershell
ida-auto-mcp --shared "$env:LOCALAPPDATA\ida-work.json"
```

In each client use `ida-auto-mcp` as the command with arguments `--connect` and the absolute path to the same file. The bridge speaks ordinary MCP over stdio. Relative output paths, registry selection, the script directory and IDA Library settings belong to the host. Pass `--registry` and `--idalib-python` to the host only. Use separate IDBs for simultaneous work.

The descriptor must be a new file inside a private user directory. It contains the authentication key for a local Windows named pipe or Unix socket. Anyone with the file can use this host. Do not share or commit it. The bridge allows up to five seconds per connection. It can resend the first initialize frame twice before any other frame is forwarded. It never replays tool calls. Check operation_status and read back changes after a lost connection.

Close the clients first, then type `stop` in the host terminal. Normal shutdown removes the descriptor. After a crash confirm the host exited before deleting a stale descriptor. Use a new filename if in doubt.
