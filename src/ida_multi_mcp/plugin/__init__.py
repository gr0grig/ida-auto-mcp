"""IDA Pro plugin package for ida-multi-mcp."""

def PLUGIN_ENTRY():
    from .ida_multi_mcp import PLUGIN_ENTRY as entry
    return entry()

__all__ = ["PLUGIN_ENTRY"]
