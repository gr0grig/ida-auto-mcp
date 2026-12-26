"""Optional SDK client for short-lived MCP subprocesses. Requires the mcp package."""
from contextlib import asynccontextmanager
import asyncio
import sys


@asynccontextmanager
async def initialized_stdio(params, *, timeout=30, errlog=None):
    """Retry a closed transport only before initialize returns. Never repeat a tool call."""
    import mcp
    from mcp.client.stdio import stdio_client
    from mcp.shared.exceptions import McpError

    if errlog is None:
        errlog = sys.stderr
    for delay in (.1, .3, None):
        async with stdio_client(params, errlog=errlog) as streams:
            async with mcp.ClientSession(*streams) as session:
                try:
                    await asyncio.wait_for(session.initialize(), timeout)
                except McpError as exc:
                    if delay is None or exc.error.message != "Connection closed":
                        raise
                    print(f"[ida-auto-mcp] Connection closed before initialize, retrying in {delay}s",
                          file=errlog, flush=True)
                else:
                    yield session
                    return
        await asyncio.sleep(delay)
