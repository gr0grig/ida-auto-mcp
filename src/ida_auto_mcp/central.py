"""Local installation and passive worker version reporting for an MCP session."""

import os
import threading

from . import BASE_PACKAGE, BASE_VERSION
from ._release import manifest, update_dir, version_key


STATUS = dict(
    name="server_status",
    description="Show this central MCP PID, running and installed versions and last known IDA worker versions. "
    "No IDA calls or discovery. Filter by instance_id. Unknown workers need a separate server_health call.",
    inputSchema=dict(
        type="object", properties={"instance_id": dict(type="string")}, additionalProperties=False
    ),
)


def _identity(info):
    return tuple(info.get(k) for k in ("pid", "host", "port", "registered_at", "idb_path"))


def _version(value):
    try:
        version_key(value)
        return value
    except (ValueError, TypeError):
        return None


class Central:
    def __init__(self, owner):
        self.owner = owner
        self.base = BASE_PACKAGE
        self.folder = update_dir(self.base)
        self.lock = threading.RLock()
        self.observed = {}

    def selection(self):
        try:
            raw = (self.folder / "current.json").read_bytes()
        except FileNotFoundError:
            return BASE_VERSION, None
        meta = manifest(raw)
        if version_key(meta["version"]) <= version_key(BASE_VERSION):
            return BASE_VERSION, None
        return meta["version"], meta["sha256"]

    def observe(self, iid, info, result):
        if not info or not isinstance(result, dict):
            return
        version = _version(result.get("plugin_version") or result.get("running_version"))
        if version:
            with self.lock:
                self.observed[iid] = (_identity(info), version)

    def status(self, arguments):
        iid = arguments.get("instance_id")
        if set(arguments) - {"instance_id"} or (
            "instance_id" in arguments and (not isinstance(iid, str) or not iid)
        ):
            return dict(error="Pass only an optional nonempty instance_id")
        with self.lock:
            owner = self.owner
            running = owner.server.version
            try:
                installed, _ = self.selection()
                available = version_key(installed) > version_key(running)
            except (OSError, ValueError, TypeError, AttributeError):
                installed, available = None, None
            rows = owner.registry.peek_instances()
            if rows is None:
                return dict(
                    error="Registry unavailable", running_version=running, installed_version=installed
                )
            if iid and iid not in rows:
                return dict(error="Unknown instance_id")
            workers = {}
            for key, info in rows.items():
                if iid and iid != key:
                    continue
                identity, last = self.observed.get(key, (None, None))
                seen = identity == _identity(info)
                version = last if seen else _version(info.get("plugin_version"))
                workers[key] = dict(
                    pid=info.get("pid"),
                    type=info.get("type", "gui"),
                    version=version,
                    source="observed" if seen else "registration" if version else "unknown",
                )
            return dict(
                server_pid=os.getpid(),
                running_version=running,
                installed_version=installed,
                update_available=available,
                workers=workers,
            )
