# ida-auto-mcp

This fork of [MeroZemory/ida-multi-mcp](https://github.com/MeroZemory/ida-multi-mcp) fixes bugs in individual MCP tools and adds features for recovering code in IDA.

- **Find gaps in decompiled code.** Flag unnamed globals, missing prototypes and suspicious field accesses. Inspect C++ vtables and RTTI.
- **Reuse work across builds.** Match functions and transfer names, types, structures, enums and comments between IDA databases.
- **Review a database in pages.** Summarize findings, inspect call arguments and variable lifetimes, then preview batches of names, types, comments and library flags.
- **Run longer analyses.** Keep Python state across calls and cancel a specific queued or running operation.
- **Make edits more reliable.** Preview type changes, verify local renames and search for UTF-8 strings without opening IDA dialogs.
- **Save and close a GUI instance.** Save in place or write a snapshot. Close the selected IDA instance without dialogs after a successful save.

Tested with Hex-Rays on **IDA Pro 9.2**. See the [compiler test matrix](docs/compiler-test-matrix.md) for details. Testing on **IDA Pro 9.5** was limited to basic compatibility checks and selected [GUI recovery tests](docs/tools.md#recovery-tools) on disposable databases.

The server and CLI are now named `ida-auto-mcp`. The existing `ida_multi_mcp` Python module, IDA loader and IDB settings remain compatible.
