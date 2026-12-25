# Troubleshooting

Last updated: 2026-12-25

[Documentation index](README.md) · [Installation](installation.md) · [Session checklist](recovery-workflows.md#session-checklist)

## Identify the failing step

| Symptom | First check |
| --- | --- |
| The client cannot initialize MCP | Run `python -m ida_auto_mcp --config` with the configured interpreter. Check the command, arguments and client log. The server can initialize without a running GUI. |
| Instructions end mid-sentence | Call [get_instructions](tools.md#get_instructionsoffset0-size3500) until `next_offset` is null. Concatenate each `text` page without separators. |
| A tool or parameter is missing | Call `refresh_tools()`, request `tools/list` again and check the [tool index](tool-index.md). Restart the server after changing Python code. |
| All four `idalib_*` commands are absent | Check [IDA Library discovery](installation.md#headless-setup) in the server's environment. Choosing a Python interpreter alone does not select a native library. |
| The tool list includes `py_eval` but the headless worker rejects it | Check `py_eval_enabled` in the open result. Use [the worker's startup option](tools.md#management-tools) only when Python execution is needed. |
| An open IDB is missing from `list_instances()` | Compare registries and check the GUI loader. See [missing registrations](#missing-registrations). |
| Function counts or references change | Check [analysis readiness](tools.md#analysis-readiness). Repeat only queries that used incomplete data. |
| An output ends with a truncation notice | Use [get_cached_output](tools.md#get_cached_outputcache_id-offset-size) with the cache ID and character offset. |

## Missing registrations

1. Run `ida-auto-mcp --verify` with the original loader destination. A match checks the loader file. Look for IDAPython import errors in IDA's output, especially after changing Python versions. Compare `sys.version` and `ida_auto_mcp.__file__` in IDA and the server environment.
2. Compare `ida-auto-mcp --list` with `list_instances()`. Verify the server and GUI use the [same registry](cli.md#paths-and-interpreters). A missing or expired ID may refer to a closed database or a previous process.
3. For an existing GUI listener, call `instance_register(pid=1234)` with its actual PID. Supply the port too if needed to identify a unique listener. Read back the IDB path with `server_health`. See [Registry v1.8](.ssot/contracts/registry_contract.md#explicit-reconnection).
4. For a managed worker, check `idalib_list` and `idalib_status`. An ordinary session belongs to its manager. On Windows, an explicitly persistent worker can outlive that manager.

## Database startup

**If the path is correct but the loaded identity is missing, avoid saving from the uncertain view.** IDA can show functions and segments even when the packed database's `Root Node` failed to load. Use `idb_verify` on a disposable copy of the packed file. Compare the stored digest and known samples. Unsaved changes in a live process are outside that check.

| How the database was opened | What to expect after a confirmed empty load |
| --- | --- |
| Manually in the Windows GUI | Before any edits, the [startup checks](../src/ida_auto_mcp/gui_startup.py) can arrange one reopen on the same desktop with the same executable and packed file. An edit, even if undone, disarms recovery. If the [helper](../src/ida_auto_mcp/manual_reopen.py) cannot start, the GUI stays open. |
| MCP `gui_open` | Only a newly launched child can retry, up to twice within the original timeout. A recovered result includes `startup_retries`. A timeout can leave a live GUI. Check its PID before opening anything else. |
| MCP `idalib_open` | The [worker](../src/ida_auto_mcp/idalib_worker.py) may retry an unchanged packed file up to three times. If the [manager](../src/ida_auto_mcp/idalib_manager.py) needs a fresh process, success includes `worker_restarted=true`. |

These checks handle a transient startup failure. They cannot repair a damaged database. After a relaunch, reselect the new process by path and PID. See [Registry v1.8](.ssot/contracts/registry_contract.md#registration-identity) for the guards and [the 9.4 and 9.5 results](remaining-recovery-work.md#packed-database-startup-on-94-and-95) for observed cases.

### Input identity changed or could not be verified

If `gui_open` reports `registration_missing_identity`, check the returned PID and path. Try `instance_register` on that same listener. A missing registration digest can be refreshed when the loaded database reports a valid identity. A conflicting identity requires selecting the correct database. For an older plugin, [update the worker](installation.md#upgrade-and-reconnect).

If a second client returns `instance_busy`, check the reported operation ID and elapsed time with `operation_status`. Wait for the active job before retrying. For `lock_timeout`, check the lock path, retry reads after a short delay and verify writes before resubmitting. For a failed `idb_verify`, inspect `reason`, `exit_code`, `log_tail` and `console_tail`. See [incident regressions](recovery-099.md).

The [router](../src/ida_auto_mcp/router.py) checks the original input recorded in the IDB. A filename or a digest computed from today's disk file cannot supply missing IDB metadata. See [Routing v2.3](.ssot/contracts/routing_contract.md#loaded-input-identity).

## An operation appears stuck

1. Call `operation_status(instance_id="ID")`. Check the operation ID, elapsed time, latest progress and `main_thread`. A native call can delay the main-thread response while still making progress.
2. In a GUI, use `instance_dialogs` to check for a modal window. Only a listed dismissible warning can be acknowledged by token. Leave questions and save prompts to the user.
3. To stop a particular request, use `cancel_operation` with its operation ID. Wait for the result and check for partial writes before retrying. [Routing v2.3](.ssot/contracts/routing_contract.md#request-cancellation) explains cooperative cancellation.
4. Follow the [recovery guide](../src/ida_auto_mcp/recovery-guide.md#select-the-database) for a sustained hang. Recheck responsiveness for more than five consecutive minutes from the first failure. Ongoing progress means the operation is healthy. For a confirmed hang, restart only the affected process, in the original mode, with the exact database copy. Verify the replacement ID. Discarding unsaved edits requires explicit approval.

## Windows client configuration

For a TOML parse error, use literal strings for Windows paths and quote path keys. Replace the sample path with the server interpreter.

```toml
[mcp_servers.ida-auto-mcp]
command = 'C:\Python312\python.exe'
args = ["-m", "ida_auto_mcp"]
```

If an older server exits during initialization on a non-English Windows console, check for `UnicodeDecodeError` around `tasklist` or `netstat`. Current [discovery code](../src/ida_auto_mcp/health.py) handles Windows console output separately. [Update and restart the central server](installation.md#upgrade-and-reconnect).

## macOS and Linux client configuration

Desktop clients can have a different search path from a shell. Use the absolute path to the installed CLI or the Python interpreter that imports `ida_auto_mcp`. If the CLI is in pipx and the GUI reports a missing module, check the [IDAPython environment](installation.md#choose-a-python-environment) separately.
