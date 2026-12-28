"""Conservative read generations for single-IDB Windows IDALib workers only."""

import hashlib
import json
import mmap
import os
import time
import uuid

from . import __version__
from .identity import _operation_tag

# No fresh-read API, page continuation, debugger, editing or Python execution.
READS = frozenset(
    {"list_funcs", "list_globals", "lookup_funcs", "function_scope", "get_bytes", "function_observation"}
)
_PASSIVE = READS | {"idb_identity_resource", "analysis_status", "server_health"}
SIZE = 1024
MAX_AGE = 5


def _tag(pid, port, fingerprint):
    tag = _operation_tag(pid, port, fingerprint)
    return tag.replace(".busy.", ".read.") if tag else None


class Publisher:
    """Owned by the worker, never shared across database opens or hot reloads."""

    def __init__(self, port, fingerprint):
        tag = _tag(os.getpid(), port, fingerprint)
        if not tag:
            raise ValueError("Missing identity")
        self.memory = mmap.mmap(-1, SIZE, tagname=tag)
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
            if (
                not ready
                or not ida_auto.auto_is_ok()
                or ida_kernwin.is_idaq()
                or getattr(ready, "owner", None) is not api_core.reset_caches
            ):
                self.invalidate()
                return
            revision = (ida_ida.inf_get_database_change_count(), id(ready))
            if self.last != revision:
                self.invalidate()
                self.last = revision
            allowed = sorted(READS.intersection(server.tools.methods))
            data = json.dumps([self.nonce, self.sequence, __version__, allowed, time.monotonic()]).encode()
            self.memory[1:] = (hashlib.sha256(data).digest() + data).ljust(SIZE - 1, b"\0")
            self.memory[0] = 1
        except Exception:
            self.close()

    def close(self):
        if self.memory is not None:
            self.invalidate()
            self.memory.close()
            self.memory = None


def start(server, port, fingerprint):
    if os.name == "nt":
        try:
            server._read_generation = Publisher(port, fingerprint)
        except (OSError, ValueError, TypeError):
            server._read_generation = None


def current(info, name):
    """No registration authorization here. Called only after normal router checks."""
    if (
        os.name != "nt"
        or name not in READS
        or info.get("type") != "idalib"
        or info.get("host") not in ("127.0.0.1", "localhost", "::1")
    ):
        return None
    try:
        tag = _tag(info["pid"], info["port"], info["input_fingerprint"])
        if not tag:
            return None
        with mmap.mmap(-1, SIZE, tagname=tag, access=mmap.ACCESS_READ) as memory:
            raw = memory[:]
            if raw[0] != 1 or raw != memory[:]:
                return None
        data = raw[33:].rstrip(b"\0")
        if raw[1:33] != hashlib.sha256(data).digest():
            return None
        nonce, sequence, version, allowed, stamp = json.loads(data)
        if version == __version__ and name in allowed and 0 <= time.monotonic() - stamp < MAX_AGE:
            return nonce, sequence, version
    except (OSError, TypeError, KeyError, ValueError, OverflowError):
        pass
    return None
