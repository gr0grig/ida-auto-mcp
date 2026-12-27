"""Opt-in, per-connection MCP diagnostics for the central stdio server."""

import json
import os
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path

from .. import __version__
from ..cache import get_cache
from ..filelock import FileLock

_LEVELS = ("off", "errors", "normal", "full")
SCHEMA = {
    "name": "debug_logs",
    "description": (
        "Control persistent, local JSONL logs per MCP connection. Off by default. "
        "Pass instance_id for one IDA or scope='global' for all clients using this registry. "
        "enable sets level (default normal), disable stops recording, inherit clears one override. "
        "Global disable clears all overrides. Full logs complete requests and responses including "
        "code, secrets and database contents, without truncation or automatic deletion."
    ),
    "inputSchema": {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "action": {
                "type": "string",
                "enum": ["status", "enable", "disable", "inherit"],
                "default": "status",
            },
            "scope": {
                "type": "string",
                "enum": ["global", "instance"],
                "description": "Required for global changes. Omit when specifying instance_id.",
            },
            "instance_id": {"type": "string", "minLength": 1},
            "level": {
                "type": "string",
                "enum": list(_LEVELS[1:]),
                "description": "errors records failure summaries, normal records metadata, full records all JSON-RPC payloads.",
            },
        },
    },
}


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _identity(info):
    return [info.get(k) for k in ("pid", "port", "registered_at")]


def _client_frame(frame, prefix):
    """Undo the shared transport's internal request ID namespace."""
    if not prefix or not isinstance(frame, dict):
        return frame
    frame = frame.copy()
    field = "id"
    obj = frame
    if frame.get("method") == "notifications/cancelled" and isinstance(frame.get("params"), dict):
        obj = frame["params"] = frame["params"].copy()
        field = "requestId"
    value = obj.get(field)
    if isinstance(value, str) and value.startswith(prefix):
        obj[field] = json.loads(value[len(prefix) :])
    return frame


def _failed(reply):
    if not isinstance(reply, dict):
        return False
    if "error" in reply:
        return True
    result = reply.get("result")
    if not isinstance(result, dict):
        return False
    if result.get("isError"):
        return True
    body = result.get("structuredContent")
    if isinstance(body, dict):
        if body.get("ok") is False or body.get("error") or body.get("timed_out") or body.get("stderr"):
            return True
        body = body.get("result")
    return isinstance(body, list) and any(
        isinstance(row, dict) and (row.get("ok") is False or row.get("error") or row.get("timed_out"))
        for row in body
    )


class DebugLogs:
    def __init__(self, registry):
        self.registry = registry
        reg = Path(registry.registry_path).absolute()
        self.config = reg.with_name(reg.name + ".debug.json")
        self.lock = str(self.config) + ".lock"
        self.root = reg.with_name(reg.name + ".logs")
        if reg == Path.home() / ".ida-mcp" / "instances.json":
            self.root = Path(os.getenv("LOCALAPPDATA") or reg.parent) / "ida-auto-mcp" / "logs"
        self.fallback = {"id": uuid.uuid4().hex}
        self.last_error = None
        self.pending = {}
        self.pending_lock = threading.Lock()

    def _read(self):
        try:
            settings = json.loads(self.config.read_bytes())
        except FileNotFoundError:
            return {"global": "off", "overrides": {}, "revision": None}
        if (
            settings["global"] not in _LEVELS
            or not isinstance(settings["revision"], str)
            or any(row["level"] not in _LEVELS for row in settings["overrides"].values())
        ):
            raise ValueError("Invalid logging settings")
        return settings

    def _save(self, settings):
        settings["revision"] = uuid.uuid4().hex
        if settings["global"] == "off" and not settings["overrides"]:
            self.config.unlink(missing_ok=True)
            return
        out = tempfile.NamedTemporaryFile(dir=self.config.parent, delete=False)
        tmp = Path(out.name)
        try:
            with out:
                out.write(json.dumps(settings).encode())
            os.replace(tmp, self.config)
        finally:
            tmp.unlink(missing_ok=True)

    def _level(self, settings, iid):
        override = settings["overrides"].get(iid)
        if override:
            current = self.registry.get_instance(iid)
            if current and override["identity"] == _identity(current):
                return override["level"]
        return settings["global"]

    def _effective(self, settings, targets):
        return min((self._level(settings, i) for i in targets), key=_LEVELS.index, default=settings["global"])

    def _file(self, connection, day):
        return self.root / day / (connection["id"] + ".jsonl")

    def configure(self, args, client):
        try:
            if args.keys() - SCHEMA["inputSchema"]["properties"].keys():
                raise ValueError("Unknown argument to debug_logs")
            action = args.get("action", "status")
            iid = args.get("instance_id")
            if "instance_id" in args and (not isinstance(iid, str) or not iid.strip()):
                raise ValueError("Provide a nonempty instance_id")
            scope = "instance" if iid else "global"
            if args.get("scope", scope) != scope or (not iid and action != "status" and "scope" not in args):
                raise ValueError("Use instance_id for one IDA or scope='global' without instance_id for all")
            if action not in ("status", "enable", "disable", "inherit") or (action == "inherit" and not iid):
                raise ValueError("Use status, enable, disable, or inherit for a single instance")
            level = args.get("level", "normal")
            if level not in _LEVELS[1:] or ("level" in args and action != "enable"):
                raise ValueError("Only enable accepts level: errors, normal or full")
            if action == "status":
                settings = self._read()
            else:
                with FileLock(self.lock):
                    # A global stop must work even if the settings file is unreadable.
                    settings = (
                        {"global": "off", "overrides": {}}
                        if action == "disable" and not iid
                        else self._read()
                    )
                    overrides = settings["overrides"]
                    if action == "inherit":
                        overrides.pop(iid, None)
                    elif iid:
                        info = self.registry.get_instance(iid)
                        if not info:
                            raise ValueError("Unknown instance_id. Check list_instances first.")
                        overrides[iid] = dict(
                            identity=_identity(info),
                            level=level if action == "enable" else "off",
                        )
                    elif action == "enable":
                        settings["global"] = level
                    if action == "enable":
                        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
                    self._save(settings)
            conn = getattr(client, "connection", self.fallback)
            effective = self._level(settings, iid)
            overrides = settings["overrides"]
            result = dict(
                ok=True,
                scope=scope,
                enabled=effective != "off",
                level=effective,
                global_level=settings["global"],
                session_id=conn["id"],
                directory=str(self.root),
                file=str(self._file(conn, _now()[:10])),
            )
            if iid:
                result["instance_id"] = iid
                info = self.registry.get_instance(iid)
                if not info and action == "status":
                    raise ValueError("Unknown instance_id. Check list_instances first.")
                result["inherited"] = not (info and overrides.get(iid, {}).get("identity") == _identity(info))
            else:
                result["overrides"] = {
                    key: item["level"]
                    for key, item in overrides.items()
                    if item["identity"] == _identity(self.registry.get_instance(key) or {})
                }
            if self.last_error:
                result["last_log_error"] = self.last_error
            return result
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def _targets(self, frame, tool, args):
        if frame.get("method") == "notifications/cancelled":
            with self.pending_lock:
                return self.pending.get(frame["params"].get("requestId"), ())
        if tool == "get_cached_output":
            iid = next(
                (
                    e["instance_id"]
                    for e in get_cache().list_entries()
                    if e["cache_id"] == args.get("cache_id")
                ),
                None,
            )
            if iid == "unknown":
                ids = self.registry.list_instances()
                return tuple(ids) if len(ids) == 1 else ()
            return (iid,) if iid else ()
        if tool == "compare_functions":
            targets = [args.get(k, {}).get("instance_id") for k in ("a", "b")]
        elif tool == "compare_binaries":
            targets = [args.get(k) for k in ("instance_id_a", "instance_id_b")]
        elif tool == "transfer_functions":
            if args.get("action", "match") != "match":
                from .build_match import plan_instances

                return plan_instances(args.get("plan_id"))
            targets = [args.get(k) for k in ("source_instance", "target_instance")]
        else:
            targets = [args.get("instance_id")]
        known = tuple(dict.fromkeys(t for t in targets if isinstance(t, str) and t))
        if (
            known
            or not tool
            or tool
            in {
                "debug_logs",
                "list_instances",
                "get_instructions",
                "refresh_tools",
                "list_cached_outputs",
                "idalib_list",
                "idalib_open",
                "idalib_status",
                "gui_open",
                "instance_register",
                "idb_verify",
                "transfer_functions",
            }
        ):
            return known
        # Older clients may omit the only registered target.
        ids = self.registry.list_instances()
        return tuple(ids) if len(ids) == 1 else ()

    def _write(self, path, record, revision):
        line = (json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n").encode(
            "utf-8", errors="backslashreplace"
        )
        with FileLock(self.lock):
            current = self._read()
            if current["revision"] != revision:
                # A switch for a different instance must not drop this reply.
                if self._effective(current, record["instances"]) != record["level"]:
                    return
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            fd = os.open(
                path,
                os.O_APPEND | os.O_CREAT | os.O_WRONLY | getattr(os, "O_BINARY", 0),
                0o600,
            )
            with os.fdopen(fd, "ab") as stream:
                stream.write(line)

    def wrap(self, dispatch, client):
        """Observe wire envelopes. A logging failure must never replay or abort a call."""

        @wraps(dispatch)
        def logged(request):
            try:
                settings = self._read()
                if settings["global"] == "off" and not settings["overrides"]:
                    settings = None
            except Exception as exc:
                self.last_error = str(exc)
                settings = None
            if settings is None:
                return dispatch(request)

            registered = False
            try:
                conn = getattr(client, "connection", self.fallback)
                try:
                    parsed = request if isinstance(request, dict) else json.loads(request)
                except (ValueError, UnicodeError):
                    parsed = {
                        "invalid_json": bytes(request).decode("utf-8", "replace")
                        if isinstance(request, (bytes, bytearray))
                        else request
                    }
                frame = parsed if isinstance(parsed, dict) else {}
                params = frame.get("params")
                params = params if isinstance(params, dict) else {}
                tool = params.get("name") if frame.get("method") == "tools/call" else None
                args = params.get("arguments")
                targets = self._targets(frame, tool, args if isinstance(args, dict) else {})
                level = self._effective(settings, targets)
                if level != "off":
                    start = time.monotonic()
                    now = _now()
                    path = self._file(conn, now[:10])
                    base = dict(
                        session=conn["id"],
                        call=uuid.uuid4().hex,
                        version=__version__,
                        client=conn.get("name"),
                        method=frame.get("method"),
                        tool=tool,
                        instances=targets,
                        level=level,
                    )
                    if level == "full":
                        self._write(
                            path,
                            dict(
                                base,
                                time=now,
                                event="request",
                                payload=_client_frame(parsed, conn.get("prefix")),
                            ),
                            settings["revision"],
                        )
                # Even an excluded target must suppress its cancellation notification.
                if tool and isinstance(frame.get("id"), (int, str)):
                    with self.pending_lock:
                        self.pending[frame["id"]] = targets
                        registered = True
            except Exception as exc:
                self.last_error = str(exc)
                level = "off"

            response = None
            try:
                response = dispatch(request)
                return response
            finally:
                if registered:
                    with self.pending_lock:
                        self.pending.pop(frame["id"], None)
                if level != "off":
                    try:
                        failed = _failed(response) or (response is None and "id" in frame)
                        if (level != "errors" or failed) and (level != "full" or response is not None):
                            row = dict(
                                base,
                                time=_now(),
                                event="response" if level == "full" else "summary",
                                duration_ms=round((time.monotonic() - start) * 1000, 3),
                                failed=failed,
                            )
                            if level == "full":
                                row["payload"] = _client_frame(response, conn.get("prefix"))
                            else:
                                error = response.get("error") if isinstance(response, dict) else None
                                if isinstance(error, dict):
                                    row["error_code"] = error.get("code")
                            self._write(path, row, settings["revision"])
                    except Exception as exc:
                        self.last_error = str(exc)

        return logged
