"""Local installation and passive worker version reporting for an MCP session."""

import json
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


UPDATE = dict(
    name="server_update",
    description="Check or apply the newer locally installed central runtime without reconnecting. "
    "Does not download, restart IDA or reload workers. Busy hosts defer to the next idle request.",
    inputSchema=dict(
        type="object",
        properties={"action": dict(type="string", enum=["check", "apply"], default="apply")},
        additionalProperties=False,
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
        self.active = 0
        self.generation = 0
        self.runtime = None
        self.failed = None
        self.last_error = None

    def attach(self):
        self.transport = self.owner.server
        self.target = self.transport.registry.dispatch
        self.transport.registry.dispatch = self.dispatch

    def selection(self):
        try:
            with (self.folder / "current.json").open("rb") as stream:
                raw = stream.read(4097)
                if len(raw) > 4096:
                    raise ValueError("Oversized installation pointer")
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
            diagnostic = self.last_error
            try:
                installed, _ = self.selection()
                available = version_key(installed) > version_key(running)
            except (OSError, ValueError, TypeError, AttributeError, RecursionError) as exc:
                diagnostic = str(exc)[:500]
                installed, available = None, None
            rows = owner.registry.peek_instances()
            if rows is None:
                return dict(
                    error="Registry unavailable", running_version=running, installed_version=installed
                )
            if iid and iid not in rows:
                return dict(error="Unknown instance_id")
            from .health import missing_local_process
            workers, stale_workers = {}, {}
            for key, info in rows.items():
                if iid and iid != key:
                    continue
                identity, last = self.observed.get(key, (None, None))
                seen = identity == _identity(info)
                version = last if seen else _version(info.get("plugin_version"))
                bucket = stale_workers if missing_local_process(info) else workers
                bucket[key] = dict(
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
                generation=self.generation,
                active_requests=max(0, self.active - 1),
                last_error=diagnostic,
                auto_update=True,
                workers=workers, stale_workers=stale_workers,
            )

    @staticmethod
    def _control_call(request):
        if isinstance(request, (str, bytes, bytearray)):
            marker = "server_" if isinstance(request, str) else b"server_"
            if marker not in request:
                return False
            try:
                request = json.loads(request)
            except (TypeError, ValueError, RecursionError):
                return False
        if not isinstance(request, dict) or request.get("method") != "tools/call":
            return False
        params = request.get("params")
        name = (
            params.get("name")
            if isinstance(params, dict)
            else params[0]
            if isinstance(params, list) and params
            else None
        )
        return name in ("server_status", "server_update")

    def dispatch(self, request):
        # Only admission and replacement are serialized. Never hold this lock
        # while dispatching, including while a worker is waiting for cancellation.
        with self.lock:
            if not self.active and not self._control_call(request):
                self._apply(automatic=True)
            self.active += 1
            dispatch = self.target
        try:
            return dispatch(request)
        finally:
            with self.lock:
                self.active -= 1

    def update(self, arguments):
        action = arguments.get("action", "apply")
        if set(arguments) - {"action"} or action not in ("check", "apply"):
            return dict(error="Pass only action=check or apply")
        with self.lock:
            return self._apply(check=action == "check")

    def _apply(self, *, automatic=False, check=False):
        before = self.owner.server.version
        selected = None
        staged = None
        result = dict(previous_version=before, running_version=before)
        try:
            selected = self.selection()
            version, digest = selected
            result["installed_version"] = version
            if version_key(version) <= version_key(before):
                if not check:
                    self.failed = self.last_error = None
                return dict(result, status="current" if version == before else "ahead")
            if check:
                return dict(result, status="available")
            if automatic and selected == self.failed:
                return
            if self.active > int(not automatic) or any(
                t.name in ("ida-similarity-index", "ida-type-request") for t in threading.enumerate()
            ):
                return dict(result, status="deferred")
            if not digest:
                raise ValueError("No published runtime")
            from .central_runtime import Generation

            staged = Generation(self.folder / digest, version, digest)
            candidate = staged.prepare(self)
            if self.selection() != selected:
                raise ValueError("Installation changed during activation")
            target = candidate.server.registry.dispatch
        except (Exception, SystemExit) as exc:
            if staged:
                staged.close()
            error = f"{type(exc).__name__}: {exc}"[:500]
            if not check:
                self.failed = selected
                self.last_error = error
            return dict(result, status="failed", error=error)

        previous = self.runtime
        self.owner, self.target, self.runtime = candidate, target, staged
        self.transport.version = version
        self.transport.instructions = candidate.server.instructions
        self.generation += 1
        self.failed = self.last_error = None
        if previous:
            previous.close()
        return dict(result, status="updated", running_version=version, generation=self.generation)
