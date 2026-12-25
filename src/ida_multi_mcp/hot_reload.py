"""Swap worker tool registries without restarting the HTTP listener or touching the IDB."""
import importlib
from pathlib import Path
import sys
import types
import uuid


def _discard(name):
    if name:
        for key in list(sys.modules):
            if key == name or key.startswith(name + "."):
                del sys.modules[key]


def _load(name: str, folder: Path):
    # Decorators populate an independent McpServer. Transport, cancellation,
    # thread synchronization and native callbacks have process lifetimes.
    root = types.ModuleType(name)
    root.__path__ = [str(folder)]
    root.__package__ = name
    sys.modules[name] = root
    prefix = "ida_multi_mcp.ida_mcp."
    for key, module in list(sys.modules.items()):
        if key.startswith(prefix):
            part = key[len(prefix):]
            if part.split(".")[0] in {"sync", "http", "zeromcp", "ctree_repairs"}:
                sys.modules[name + ".ida_mcp." + part] = module
    importlib.invalidate_caches()
    return importlib.import_module(name + ".ida_mcp")


def activate(server, folder, version, *, from_request, publish=None):
    """Run on the IDA thread. No mutation of live registries until all checks pass."""
    from .ida_mcp import api_python, api_core, http

    name = "_ida_mcp_runtime_" + uuid.uuid4().hex
    previous = getattr(server, "runtime_name", None)
    try:
        candidate = _load(name, folder)
        fresh = candidate.rpc.MCP_SERVER
        original = fresh.tools.methods.copy()
        if not {"plugin_update", "server_health", "idb_save", "ida_close"} <= original.keys():
            raise ValueError("Update is missing required worker tools")
        # Fail before activation on invalid annotations or unsupported schemas.
        fresh._mcp_tools_list()
        reset_caches = candidate.api_core.reset_caches
        clear_contexts = candidate.api_python.clear_python_contexts
        candidate.api_core._SERVER_START_TIME = api_core._SERVER_START_TIME
        candidate.api_python._PY_CONTEXTS = api_python._PY_CONTEXTS
        old = sys.modules[previous + ".ida_mcp.api_python"] if previous else api_python
        candidate.api_python._PY_CONTEXT_SCOPE = old._PY_CONTEXT_SCOPE

        with server.dispatch_lock:
            if server.active_dispatches > int(from_request):
                raise RuntimeError("The worker is busy. Retry when other requests have finished.")
            disabled = http.ORIGINAL_TOOLS.keys() - server.tools.methods.keys()
            fresh.tools.methods = {
                k: v for k, v in original.items()
                if k not in disabled and (server.allow_unsafe or k not in candidate.MCP_UNSAFE)
            }
            candidate.MCP_SERVER = candidate.rpc.MCP_SERVER = server
            if publish is not None:
                publish()
            server.reset_caches = reset_caches
            server.clear_python_contexts = clear_contexts
            server.tools = fresh.tools
            server.resources = fresh.resources
            server._extensions_registry = fresh._extensions_registry
            http.ORIGINAL_TOOLS = original
            http.MCP_UNSAFE = candidate.MCP_UNSAFE
            server.version = version
            server.runtime_name = name
    except BaseException:
        _discard(name)
        raise
    _discard(previous)
