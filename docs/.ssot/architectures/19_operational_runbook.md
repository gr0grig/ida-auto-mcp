# 19. Operational Runbook

Last updated: 2026-12-25

[Architecture index and current contracts](00_INDEX.md)

## Operating guides

- [Installation and loader verification](../../installation.md#verify-the-installation)
- [Session selection, backup and normal exit](../../recovery-workflows.md#session-checklist)
- [Registration and startup failures](../../troubleshooting.md#missing-registrations)
- [Cancellation and hang checks](../../troubleshooting.md#an-operation-appears-stuck)

The [server](../../../src/ida_multi_mcp/server.py) supplies the [same recovery guide](../../../src/ida_multi_mcp/recovery-guide.md) through initialization, paged reads and a resource.
