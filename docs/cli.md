# CLI Reference

Last updated: 2026-12-25
[Documentation index](README.md)

## CLI Commands

### `ida-auto-mcp`
Start the MCP server (stdio). Used by MCP clients. This is the default command.

```bash
ida-auto-mcp
ida-auto-mcp --idalib-python /path/to/python3  # custom Python for headless sessions
```

### `ida-auto-mcp --list`
List all registered IDA instances.

```bash
ida-auto-mcp --list
```

### `ida-auto-mcp --install [--ida-dir DIR]`
Install the IDA plugin and auto-configure all detected MCP clients (Claude Code, Claude Desktop, Cursor, Windsurf, VS Code, Zed, and 20+ more).

```bash
ida-auto-mcp --install
ida-auto-mcp --install --ida-dir "C:\Program Files\IDA Pro 9.0"  # Windows custom path
```

### `ida-auto-mcp --uninstall [--ida-dir DIR]`
Remove the IDA plugin, clean up registry, and remove MCP client configurations.

```bash
ida-auto-mcp --uninstall
```

### `ida-auto-mcp --config`
Print the MCP client configuration JSON for easy reference.

```bash
ida-auto-mcp --config
```
