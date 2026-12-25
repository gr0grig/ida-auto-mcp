"""IDA Pro plugin package for ida-auto-mcp."""

def PLUGIN_ENTRY():
    from .ida_auto_mcp import PLUGIN_ENTRY as entry
    return entry()

__all__ = ["PLUGIN_ENTRY"]
