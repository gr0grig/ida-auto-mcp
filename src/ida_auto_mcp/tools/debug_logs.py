"""Central session diagnostics and a fallback for unmarked worker calls."""

import hashlib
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
        "Use instance_id or absolute idb_path for a persistent database setting across restarts, "
        "or scope='global' for this registry. "
        "enable sets level (default normal), disable stops recording, inherit clears one override. "
        "Global disable clears all overrides unless keep_overrides=true. Full logs complete requests and responses including "
        "code, secrets and database contents, without truncation or automatic deletion. "
        "Direct and legacy tool requests can appear in separate worker-*.jsonl files in directory."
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
                "enum": ["global", "instance", "database"],
                "description": "Required for global changes. Omit with instance_id or idb_path.",
            },
            "instance_id": {"type": "string", "minLength": 1},
            "idb_path": {
                "type": "string",
                "minLength": 1,
                "description": "Absolute registered database path, even when closed. Omit instance_id.",
            },
            "keep_overrides": {
                "type": "boolean",
                "description": "Global disable only. Turn off the default but leave database-specific logging active.",
            },
            "level": {
                "type": "string",
                "enum": list(_LEVELS[1:]),
                "description": "errors records failure summaries, normal records metadata, full records all JSON-RPC payloads.",
            },
        },
    },
}


def _settings_io(action, *args, **kwargs):
    # On Windows, concurrent opens and replacements can both fail transiently.
    # Python's CRT can translate sharing errors to EACCES without winerror.
    # Retry only snapshot I/O, never a tool call or a log record.
    for attempt in range(6):
        try:
            return action(*args, **kwargs)
        except PermissionError as exc:
            code = getattr(exc, "winerror", None)
            if attempt == 5 or not (code in (5, 32) or (os.name == "nt" and code is None)):
                raise
            time.sleep(0.005 * (2**attempt))


def _database(path):
    if not isinstance(path, str) or not path.strip() or "\0" in path:
        return None
    # IDA may register a raw input for headless analysis. Never infer an
    # extension or match on basename. Avoid filesystem access on every RPC.
    return os.path.normcase(os.path.abspath(path))


def _save_integrity(response):
    """Report current save checks separately from RPC success and prior retries."""
    result = response.get("result") if isinstance(response, dict) else None
    body = result.get("structuredContent") if isinstance(result, dict) else None
    if not isinstance(body, dict):
        return None
    summary = {}
    integrity = body.get("data_integrity")
    if isinstance(integrity, dict):
        for key in ("checked", "mismatches", "explained", "unresolved"):
            if type(integrity.get(key)) is int:
                summary[key] = integrity[key]
        if type(integrity.get("complete")) is bool:
            summary["complete"] = integrity["complete"]
    verification = body.get("verification")
    if isinstance(verification, dict) and type(verification.get("ok")) is bool:
        summary["verified"] = verification["ok"]
    if body.get("integrity_warning"):
        summary["warning"] = True
    return summary or None


def _empty():
    return {"global": "off", "databases": {}, "revision": None}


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
    if frame.get("method") == "notifications/cancelled" and isinstance(frame.get("params"), list):
        positional = frame["params"] = frame["params"].copy()
        if positional and isinstance(positional[0], str) and positional[0].startswith(prefix):
            positional[0] = json.loads(positional[0][len(prefix) :])
    value = obj.get(field)
    if isinstance(value, str) and value.startswith(prefix):
        obj[field] = json.loads(value[len(prefix) :])
    return frame


def _params(frame):
    # Match the positional and JSON-string forms accepted by JsonRpcRegistry.
    params = frame.get("params")
    if isinstance(params, list):
        names = (
            ("name", "arguments", "_meta") if frame.get("method") == "tools/call" else ("requestId", "reason")
        )
        return dict(zip(names, params))
    return params if isinstance(params, dict) else {}


def _tool(frame):
    params = _params(frame)
    name = params.get("name") if frame.get("method") == "tools/call" else None
    if not isinstance(name, str):
        return None, {}
    args = params.get("arguments")
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except ValueError:
            args = {}
    return name, args if isinstance(args, dict) else {}


def _failed(reply, tool=None):
    if not isinstance(reply, dict):
        return False
    if "error" in reply:
        return True
    result = reply.get("result")
    if not isinstance(result, dict):
        return False
    if result.get("isError"):
        return True
    # Batch errors can be in separate local/function groups or a result wrapper.
    body = result.get("structuredContent")
    # Successful verification can include the *previous* failed attempt.
    # Exclude only that history, never errors in the current result or edits.
    verified = None
    if isinstance(body, dict) and body.get("ok") is True:
        if tool == "idb_save":
            verified = body.get("verification")
        elif tool == "idb_verify":
            verified = body
    pending = [body]
    while pending:
        item = pending.pop()
        if isinstance(item, list):
            pending.extend(item)
        elif isinstance(item, dict):
            if (item.get("ok") is False or item.get("error") or item.get("errors")
                    or item.get("timed_out") or item.get("stderr") or item.get("failed")
                    or item.get("isError") or (item is body and item.get("unstable_functions"))
                    or (item is body and item.get("truncated") and
                        (item.get("errors_total") or item.get("unstable_functions_total")
                         or item.get("imprint_errors_total")))):
                return True
            recovered = (item is verified and item.get("ok") is True
                         and type(item.get("attempts")) is int and item["attempts"] > 1)
            if (tool == "declare_type" and isinstance(item.get("bit_offsets"), dict)
                    and isinstance(item.get("mismatches"), list) and "size" in item):
                # Field names are arbitrary. A member named "error" at bit 512
                # is layout data, while the parent block still reports failure.
                if item["mismatches"]:
                    return True
                pending.extend(v for k, v in item.items()
                               if k != "bit_offsets" and isinstance(v, (list, dict)))
                continue
            if not recovered and not (tool == "py_eval" and item is body):
                for value in item.values():
                    if isinstance(value, (list, dict)):
                        pending.append(value)
                continue
            pending.extend(v for k, v in item.items() if isinstance(v, (list, dict))
                           and not (recovered and k in {"first_attempt", "failed_attempts"})
                           # Arbitrary JSON returned by a script can contain
                           # ordinary data keys such as "error" or "failed".
                           and not (tool == "py_eval" and item is body and k in {
                               "result", "stdout", "result_format", "stdout_format"}))
    return False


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

        # All bridge clients use the same central server and immutable snapshot.
        self._settings_lock = threading.Lock()
        self._snapshot = None

    def _read(self):
        try:
            with self._settings_lock:
                try:
                    stat = self.config.stat()
                except FileNotFoundError:
                    self._snapshot = None
                    return _empty()
                sig = (stat.st_ino, stat.st_mtime_ns, stat.st_size)
                if self._snapshot is not None and sig == self._snapshot[0]:
                    return self._snapshot[1]
                settings = self._load()
                self._snapshot = (sig, settings)
                return settings
        except PermissionError:
            # A different server is publishing a snapshot on Windows. Release
            # the local lock first, then use the same lock order as writers.
            with FileLock(self.lock), self._settings_lock:
                return self._load(retry=True)

    def _load(self, *, retry=False):
        try:
            data = _settings_io(self.config.read_bytes) if retry else self.config.read_bytes()
            settings = json.loads(data)
        except FileNotFoundError:
            return _empty()
        if (
            not isinstance(settings, dict)
            or settings.get("global") not in _LEVELS
            or not isinstance(settings.get("revision"), str)
        ):
            raise ValueError("Invalid logging settings")
        if "databases" not in settings:
            # 1.30 overrides were valid only for the original registration.
            # Do not transfer a stale full-capture rule to a reused ID.
            databases = {}
            for iid, row in settings.pop("overrides").items():
                info = self.registry.get_instance(iid)
                if info and row["identity"] == _identity(info):
                    key = _database(info.get("idb_path"))
                    if not key or row["level"] not in _LEVELS:
                        raise ValueError("Invalid legacy logging override")
                    databases[key] = min(row["level"], databases.get(key, "full"), key=_LEVELS.index)
            settings["databases"] = databases
        databases = settings["databases"]
        changes = settings.get("changes", {})
        if (
            not isinstance(databases, dict)
            or any(_database(k) != k or v not in _LEVELS for k, v in databases.items())
            or not isinstance(changes, dict)
            or any(not isinstance(v, str) for v in changes.values())
            or not isinstance(settings.get("generation", ""), str)
        ):
            raise ValueError("Invalid database logging settings")
        return settings

    def _save(self, settings, key):
        settings["revision"] = uuid.uuid4().hex
        settings.setdefault("generation", uuid.uuid4().hex)
        # Empty string denotes the default inherited by unconfigured databases.
        settings.setdefault("changes", {})[key or ""] = settings["revision"]
        if settings["global"] == "off" and not settings["databases"]:
            _settings_io(self.config.unlink, missing_ok=True)
            return
        out = tempfile.NamedTemporaryFile(dir=self.config.parent, delete=False)
        tmp = Path(out.name)
        try:
            with out:
                out.write(json.dumps(settings, ensure_ascii=False).encode("utf-8"))
                out.flush()
                os.fsync(out.fileno())
            _settings_io(os.replace, tmp, self.config)
        finally:
            tmp.unlink(missing_ok=True)

    @staticmethod
    def _effective(settings, keys):
        levels = settings["databases"]
        default = settings["global"]
        # A detached cache entry without a known owner must not bypass opt-outs.
        return min(
            (
                levels.get(k, default) if k else min([default, *levels.values()], key=_LEVELS.index)
                for k in keys
            ),
            key=_LEVELS.index,
            default=default,
        )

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
            path = args.get("idb_path")
            if "idb_path" in args and (
                iid or not isinstance(path, str) or not os.path.isabs(path) or not _database(path)
            ):
                raise ValueError("Use an absolute idb_path without instance_id")
            scope = "instance" if iid else "database" if path else "global"
            if args.get("scope", scope) != scope or (
                scope == "global" and action != "status" and "scope" not in args
            ):
                raise ValueError("Use instance_id, idb_path, or scope='global' without a target")
            if action not in ("status", "enable", "disable", "inherit") or (
                action == "inherit" and scope == "global"
            ):
                raise ValueError("Use status, enable, disable, or inherit for one database")
            if "keep_overrides" in args and (
                action != "disable" or scope != "global" or type(args["keep_overrides"]) is not bool
            ):
                raise ValueError("keep_overrides is a boolean for global disable only")
            if iid:
                info = self.registry.get_instance(iid)
                if not info:
                    raise ValueError("Unknown instance_id. Check list_instances first.")
                path = info.get("idb_path")
                if not _database(path):
                    raise ValueError("No database path registered for this instance")
            key = _database(path)
            level = args.get("level", "normal")
            if level not in _LEVELS[1:] or ("level" in args and action != "enable"):
                raise ValueError("Only enable accepts level: errors, normal or full")
            if action == "status":
                settings = self._read()
            else:
                with FileLock(self.lock), self._settings_lock:
                    # A global stop must work even with a corrupt settings file.
                    clear = action == "disable" and not key and not args.get("keep_overrides")
                    settings = _empty() if clear else self._load(retry=True)
                    value = level if action == "enable" else "off"
                    old = settings["databases"].get(key) if key else settings["global"]
                    if action == "inherit":
                        settings["databases"].pop(key, None)
                    elif key:
                        settings["databases"][key] = value
                    else:
                        settings["global"] = value
                    if action == "enable":
                        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
                    if clear or old != (None if action == "inherit" else value):
                        self._save(settings, key)
                        self._snapshot = None
            conn = getattr(client, "connection", self.fallback)
            databases = settings["databases"]
            effective = databases.get(key, settings["global"])
            result = dict(
                ok=True,
                scope=scope,
                enabled=effective != "off",
                level=effective,
                global_level=settings["global"],
                session_id=conn["id"],
                server_pid=os.getpid(),
                settings_file=str(self.config),
                directory=str(self.root),
                file=str(self._file(conn, _now()[:10])),
            )
            if key:
                if iid:
                    result["instance_id"] = iid
                result["idb_path"] = key
                result["inherited"] = key not in databases
            else:
                result["databases"] = databases.copy()
                instances = self.registry.peek_instances()
                if instances is None:
                    result["registry_unavailable"] = True
                result["overrides"] = {
                    id_: databases[db]
                    for id_, info in (instances or {}).items()
                    if (db := _database(info.get("idb_path"))) in databases
                }
            if self.last_error:
                result["last_log_error"] = self.last_error
            return result
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def _scope(self, frame, tool, args, connection):
        if frame.get("method") == "notifications/cancelled":
            key = _params(frame).get("requestId")
            with self.pending_lock:
                if key in self.pending:
                    return self.pending[key]
            queued = connection.get("queued", {}).get(key)
            if queued is None:
                return (), ()
            tool, args = _tool(json.loads(queued))
        if tool == "get_cached_output":
            owner = get_cache().logging_owner(args.get("cache_id"))
            if not owner:
                return (), ()
            iid, path = owner
            if not path and iid and iid != "unknown":
                path = (self.registry.peek_instances() or {}).get(iid, {}).get("idb_path")
            return ((iid,) if iid else ()), (_database(path),)
        # Only the router may wait for registry recovery. An unknown owner
        # applies the strictest configured level, including any exclusions.
        instances = self.registry.peek_instances() if tool else {}
        ids = self._targets(tool, args, instances or {})
        if instances is None:
            return ids, (None,)
        return ids, tuple(_database(instances.get(i, {}).get("idb_path")) for i in ids)

    def _targets(self, tool, args, instances):
        if tool == "similar_functions":
            targets = [args.get("instance_id")]
            if args.get("scope") == "all":
                targets.extend(instances)
            elif args.get("scope") == "instances":
                targets.extend(args.get("instances") or [])
        elif tool == "compare_functions":
            targets = [
                side.get("instance_id") for side in (args.get("a"), args.get("b")) if isinstance(side, dict)
            ]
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
                "server_status",
                "server_update",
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
        return tuple(instances) if len(instances) == 1 else ()

    def _write(self, path, record, settings, connection):
        text = json.dumps(record, ensure_ascii=False, separators=(",", ":"))
        # Keep each JSON object on one line even for Unicode-aware splitlines().
        text = text.replace("\u0085", "\\u0085").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
        line = (text + "\n").encode("utf-8", errors="backslashreplace")
        # A session owns its random filename. Do not serialize unrelated MCP
        # clients through the process-wide settings writer lock.
        with connection.setdefault("write_lock", threading.Lock()):
            current = self._read()
            if current["revision"] != settings["revision"]:
                targets = settings["_keys"]
                tracked = list(targets)
                if not targets or any(key not in settings["databases"] for key in targets):
                    tracked.append("")
                if (
                    current.get("generation") != settings.get("generation")
                    or self._effective(current, targets) != record["level"]
                    or any(
                        current.get("changes", {}).get(key) != settings.get("changes", {}).get(key)
                        for key in tracked
                    )
                ):
                    return
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            fd = os.open(
                path,
                os.O_APPEND | os.O_CREAT | os.O_WRONLY | getattr(os, "O_BINARY", 0),
                0o600,
            )
            with os.fdopen(fd, "ab", buffering=0):
                start = os.fstat(fd).st_size
                try:
                    view = memoryview(line)
                    while view:
                        written = os.write(fd, view)
                        if written <= 0:
                            raise OSError("No progress writing debug log")
                        view = view[written:]
                except OSError:
                    # An interrupted record must not corrupt the next JSON line.
                    os.ftruncate(fd, start)
                    raise

    def wrap(self, dispatch, client):
        """Observe wire envelopes. A logging failure must never replay or abort a call."""

        @wraps(dispatch)
        def logged(request):
            try:
                settings = self._read()
                if settings["global"] == "off" and not settings["databases"]:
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
                tool, args = _tool(frame)
                scope = self._scope(frame, tool, args, conn)
                targets, keys = scope or ((), ())
                settings = dict(settings, _keys=keys)
                level = self._effective(settings, keys) if scope is not None else "off"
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
                    if conn.get("source"):
                        base["source"] = conn["source"]
                    if level == "full":
                        # Capture the registered source before dispatch. A save
                        # destination or a later reuse of the ID is not the owner.
                        if targets and len(targets) == len(keys):
                            base["database_ids"] = [
                                hashlib.sha256(k.encode("utf-8", "surrogatepass")).hexdigest()
                                if k else None for k in keys
                            ]
                        self._write(
                            path,
                            dict(
                                base,
                                time=now,
                                event="request",
                                payload=_client_frame(parsed, conn.get("prefix")),
                            ),
                            settings,
                            conn,
                        )
                # Even an excluded target must suppress its cancellation notification.
                if tool and client is not None and isinstance(frame.get("id"), (int, str)):
                    with self.pending_lock:
                        self.pending[frame["id"]] = (targets, keys)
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
                        failed = _failed(response, tool) or (response is None and "id" in frame)
                        if (level != "errors" or failed) and (level != "full" or response is not None):
                            row = dict(
                                base,
                                time=_now(),
                                event="response" if level == "full" else "summary",
                                duration_ms=round((time.monotonic() - start) * 1000, 3),
                                failed=failed,
                            )
                            if tool == "idb_save":
                                checks = _save_integrity(response)
                                if checks:
                                    row["save_integrity"] = checks
                                    if checks.get("warning"):
                                        row["warning"] = True
                            if level == "full":
                                row["payload"] = _client_frame(response, conn.get("prefix"))
                            else:
                                error = response.get("error") if isinstance(response, dict) else None
                                if isinstance(error, dict):
                                    row["error_code"] = error.get("code")
                            self._write(path, row, settings, conn)
                    except Exception as exc:
                        self.last_error = str(exc)

        return logged


class WorkerDebugLogs(DebugLogs):
    """Observe only tool calls that arrived without a central logging owner."""

    def __init__(self, registry, port):
        super().__init__(registry)
        self.port = port
        # A listener can serve multiple older clients. Never impersonate a
        # client session or mix its request IDs with the central pending map.
        self.fallback.update(source="worker", id="worker-" + self.fallback["id"])

    def _scope(self, frame, tool, args, connection):
        if not tool:
            return None
        # Do not trust caller-supplied paths or IDs. HTTP handlers cannot
        # query IDA's SDK, including while a foreground SDK call is running.
        owners = [
            (iid, _database(info.get("idb_path")))
            for iid, info in (self.registry.peek_instances() or {}).items()
            if info.get("pid") == os.getpid() and info.get("port") == self.port
        ]
        if len(owners) != 1 or not owners[0][1]:
            return None
        iid, key = owners[0]
        return (iid,), (key,)


def worker_observer(dispatch, port):
    from ..registry import InstanceRegistry

    return WorkerDebugLogs(InstanceRegistry(), port).wrap(dispatch, None)
