"""Conservative Windows read generations for IDALib and validated GUI reads."""

import hashlib
import json
import mmap
import os
import time
import uuid

try:
    from . import __version__
except ImportError:  # Worker runtimes loaded by older hot-reload hosts.
    from ida_auto_mcp import __version__
from .identity import _operation_tag

# No fresh-read API, page continuation, debugger, editing or Python execution.
READS = frozenset(
    {"list_funcs", "list_globals", "lookup_funcs", "function_scope", "get_bytes", "function_observation"}
)
# GUI views can change decompiler options without changing the database.
GUI_READS = READS - {"function_observation"}


def gui_capable(info):
    return (info.get("type", "gui") == "gui" and bool(info.get("plugin_version"))
            and os.name == "nt")


_PASSIVE = READS | {"idb_identity_resource", "analysis_status", "server_health"}
SIZE = 1024
MAX_AGE = 5


def _tag(pid, port, fingerprint):
    tag = _operation_tag(pid, port, fingerprint)
    return tag.replace(".busy.", ".read.") if tag else None


class Publisher:
    """Owned by the worker, never shared across database opens or hot reloads."""

    def __init__(self, port, fingerprint, *, gui=False):
        self.gui = gui
        tag = _tag(os.getpid(), port, fingerprint)
        if not tag:
            raise ValueError("Missing identity")
        self.memory = mmap.mmap(-1, SIZE, tagname=tag + ".gui" if gui else tag)
        self.nonce = uuid.uuid4().hex
        self.sequence = 0
        self.depth = 0
        self.last = None
        self.invalidate()

    def invalidate(self):
        self.sequence += 2
        if self.memory is not None:
            self.memory[0] = 0

    def begin(self, name):
        self.depth += 1
        if name not in _PASSIVE:
            self.invalidate()
        if name == "plugin_update":
            self.close()
        if self.memory is not None:
            self.memory[0] = 0

    def finish(self, server):
        self.depth -= 1
        if self.depth or self.memory is None:
            return
        try:
            import ida_auto
            import ida_ida
            import ida_kernwin
            from .ida_mcp import api_core

            api_core._observe_cache_changes()
            ready = getattr(server, "_metadata_watch", None)
            if self.gui:
                import ida_dbg
                if ida_dbg.is_debugger_on():
                    self.invalidate()
                    return
            if (
                not ready
                or not ida_auto.auto_is_ok()
                or bool(ida_kernwin.is_idaq()) != self.gui
                or getattr(ready, "owner", None) is not api_core.reset_caches
            ):
                self.invalidate()
                return
            revision = (ida_ida.inf_get_database_change_count(), id(ready))
            if self.last != revision:
                self.invalidate()
                self.last = revision
            allowed = sorted((GUI_READS if self.gui else READS).intersection(server.tools.methods))
            data = json.dumps([self.nonce, self.sequence, server.version, allowed, time.monotonic()]).encode()
            self.memory[1:] = (hashlib.sha256(data).digest() + data).ljust(SIZE - 1, b"\0")
            self.memory[0] = 1
        except Exception:
            self.close()

    def close(self):
        if self.memory is not None:
            self.invalidate()
            self.memory.close()
            self.memory = None


def start(server, port, fingerprint, *, gui=False):
    if os.name == "nt":
        try:
            server._read_generation = Publisher(port, fingerprint, gui=gui)
        except (OSError, ValueError, TypeError):
            server._read_generation = None


def bind_after_reload(server):
    """The old plugin owns the listener. Bind the new publisher on the IDA thread."""
    import ida_kernwin

    listener = getattr(server, "_http_server", None)
    if listener is None:
        return
    old = getattr(server, "_read_generation", None)
    if old is not None:
        old.close()
    identity = getattr(listener, "operation_identity", None) or {}
    start(server, listener.server_port, identity.get("input_fingerprint"), gui=bool(ida_kernwin.is_idaq()))
    server._generation_runtime = server.runtime_name


def _snapshot(info):
    """Read one stable publication for both routing and diagnostics."""
    if info.get("type") != "idalib" and not gui_capable(info):
        return None, (), "unsupported_worker"
    if os.name != "nt":
        return None, (), "unsupported_platform"
    if info.get("host") not in ("127.0.0.1", "localhost", "::1"):
        return None, (), "remote_worker"
    try:
        tag = _tag(info["pid"], info["port"], info["input_fingerprint"])
        if not tag:
            return None, (), "missing_identity"
        if gui_capable(info):
            tag += ".gui"
        with mmap.mmap(-1, SIZE, tagname=tag, access=mmap.ACCESS_READ) as memory:
            raw = memory[:]
            if raw[0] != 1 or raw != memory[:]:
                return None, (), "marker_unavailable"
        data = raw[33:].rstrip(b"\0")
        if raw[1:33] != hashlib.sha256(data).digest():
            return None, (), "invalid_marker"
        nonce, sequence, version, allowed, stamp = json.loads(data)
        if (not isinstance(nonce, str) or not nonce or type(sequence) is not int
                or not isinstance(allowed, list) or not all(isinstance(x, str) for x in allowed)
                or type(stamp) not in (int, float)):
            return None, (), "invalid_marker"
        if version != __version__:
            return None, (), "version_mismatch"
        if not 0 <= time.monotonic() - stamp < MAX_AGE:
            return None, (), "marker_expired"
        if gui_capable(info):
            allowed = GUI_READS.intersection(allowed)
        return (nonce, sequence, version), allowed, "ready"
    except (OSError, TypeError, KeyError, ValueError, OverflowError, IndexError):
        return None, (), "marker_unavailable"


def current(info, name):
    """No registration authorization here. Called only after normal router checks."""
    if name not in READS:
        return None
    generation, allowed, _ = _snapshot(info)
    return generation if name in allowed else None


def availability(info, settings):
    """A point-in-time capability, never permission to bypass router checks."""
    if not settings["enabled"]:
        reason, allowed = "disabled", ()
    elif not settings["memory_mb"] and not settings["disk_mb"]:
        reason, allowed = "no_storage", ()
    else:
        _, allowed, reason = _snapshot(info)
    tools = sorted(READS.intersection(allowed))
    if reason == "ready" and not tools:
        reason = "no_supported_tools"
    return dict(eligible_now=bool(tools), reason=reason, eligible_tools=tools,
                central_version=__version__, registered_version=info.get("plugin_version"))
