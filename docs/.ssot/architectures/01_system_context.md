# 01. System Context Architecture

Last updated: 2026-12-25

[Architecture index and current contracts](00_INDEX.md)

## Purpose
`ida-auto-mcp` unifies multiple IDA Pro instances behind a single MCP endpoint.

## External Actors
- MCP clients: Claude/Cursor/Codex, etc.
- IDA Pro processes: each instance runs a local HTTP MCP server
- Operators use the [CLI](../../cli.md) for installation, verification and registry inspection.
- Local file system: `~/.ida-mcp/instances.json`, client configuration files

## System Boundary
- Central server process: `src/ida_multi_mcp/server.py`
- IDA in-process plugin: `src/ida_multi_mcp/plugin/ida_multi_mcp.py`
- IDA tool provider layer: `src/ida_multi_mcp/ida_mcp/*`

The [headless manager](../../../src/ida_multi_mcp/idalib_manager.py) can start an IDA Library worker for a separate database. Both modes use the same [router](../../../src/ida_multi_mcp/router.py).

## Context Flow
1. The IDA plugin starts an HTTP MCP server on a dynamic port (0).
2. The plugin registers the instance with the central registry.
3. The MCP client connects to the central server over stdio.
4. The central server routes requests to the corresponding IDA based on `instance_id`.

## Core Non-functional Goals
- Concurrent multi-instance support
- Port-conflict avoidance
- Safe routing (explicit `instance_id` enforcement)
- Resilience to plugin restart / process termination
