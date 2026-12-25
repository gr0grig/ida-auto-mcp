# 12. CLI and Installation Architecture

Last updated: 2026-12-25

[Architecture index and current contracts](00_INDEX.md)

## CLI Surface
See the [CLI reference](../../cli.md) and [installer](../../../src/ida_multi_mcp/__main__.py) for paths and interpreter selection.
- Default: run the MCP server
- `--install`: deploy the IDA plugin loader + automate MCP client configuration
- `--uninstall`: remove plugin/registry/client configuration
- `--list`: list registered instances
- `--config`: print MCP configuration JSON
- `--verify` compares the installed loader with the packaged source by content hash.

## Installation Architecture
- Install the plugin loader into the IDA plugins directory, preferring a symlink
- Fall back to copy on failure
- Automatically update multiple MCP client config files (JSON/TOML)

## Platform Handling
- Windows rename failure (WinError 5) handled via overwrite fallback
- Built-in per-OS config-path table

## Operational Risks
- If a client process has a config file locked, part of installation may be skipped
- A restart notice is mandatory
