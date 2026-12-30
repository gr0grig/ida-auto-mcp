"""Request routing for ida-auto-mcp.

Routes MCP requests to the appropriate IDA instance with fallback verification.
"""

import json
import http.client
import os
import select
import threading
import time
import uuid
from typing import Any

from .registry import InstanceRegistry, ALLOWED_HOSTS
from .health import query_binary_identity
from .identity import busy_operation, normalize_fingerprint
from .vendor.zeromcp.jsonrpc import get_current_cancel_event, RequestCancelledError


def _normalize_binary_name(name: str | None) -> str | None:
    if not isinstance(name, str) or not name:
        return None
    # Normalize both Windows and POSIX-like paths, then compare case-insensitively.
    normalized = os.path.basename(name.replace("\\", "/")).strip()
    return normalized.casefold() if normalized else None


class InstanceRouter:
    """Routes MCP tool requests to IDA instances.

    Handles instance_id extraction, fallback verification, and error handling.
    """

    def __init__(self, registry: InstanceRegistry):
        """Initialize the router.

        Args:
            registry: The instance registry
        """
        self.registry = registry
        self.central_logging = False
        from .read_cache import ReadCache
        self.read_cache = ReadCache()
        self._binary_path_cache: dict[str, tuple[tuple, dict, float]] = {}
        self._cache_lock = threading.Lock()
        self._cache_timeout = 5.0  # seconds
        self._idle_list = None  # one negotiated HTTP connection, never a response
        self._list_reaper = False

    def route_request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        """Route a tool request to the appropriate IDA instance.

        Args:
            method: MCP method name (e.g., "tools/call")
            params: Method parameters (may include instance_id)

        Returns:
            Response dict from the IDA instance
        """
        started = time.monotonic_ns()
        args = params.get("arguments") or {}
        if method == "tools/call" and params.get("name") == "set_type" and "preview" in args:
            return {"error": "Invalid params: set_type does not accept top-level preview",
                    "hint": "Put preview inside each object in edits. Use preview=true on every edit for a preview.",
                    "applied": False}
        seconds = args.get("timeout_sec", 120)
        if (method == "tools/call" and params.get("name") == "set_type"
                and type(seconds) is int and 1 <= seconds <= 900):
            edits = args.get("edits")
            if isinstance(edits, str):
                try:
                    edits = json.loads(edits)
                except ValueError:
                    pass
            edits = edits if isinstance(edits, list) else [edits]
            if any(isinstance(edit, dict) and edit.get("preserve_locals") for edit in edits):
                return self._protected_request(method, params, started + seconds * 1_000_000_000, len(edits))
        return self._route(method, params)

    def _route(self, method, params, protected=None, fresh=False):
        # Extract instance_id from params
        instance_id = params.get("arguments", {}).get("instance_id")

        # Never infer the target of an exit request, even with one instance.
        closing = method == "tools/call" and params.get("name") == "ida_close"
        if params.get("name") in {"cancel_operation", "operation_status", "instance_dialogs"} and not instance_id:
            return {"error": "Select an explicit instance_id", "hint": "Call list_instances() first."}
        if closing and not instance_id:
            return {"error": "ida_close requires an explicit instance_id.",
                    "hint": "Select a GUI instance with list_instances()."}

        # Auto-select when exactly one instance is registered; require explicit
        # instance_id when 0 or 2+ to avoid cross-agent contention.
        if not instance_id:
            instances = self.registry.list_instances()
            if len(instances) == 1:
                instance_id = next(iter(instances))
            else:
                return {
                    "error": "Missing required parameter 'instance_id'.",
                    "hint": (
                        "Call list_instances() and pass instance_id explicitly."
                        if len(instances) != 0
                        else "No IDA instances registered. Start IDA with the MCP plugin first."
                    ),
                    "available_instances": [
                        {"id": id, "binary_name": info.get("binary_name", "unknown")}
                        for id, info in instances.items()
                    ],
                }

        # Get instance info
        instance_info = self.registry.get_instance(instance_id)

        # Check if instance exists
        if instance_info is None:
            # Check if it was expired
            expired_info = self.registry.get_expired(instance_id)
            if expired_info is not None:
                return self._handle_expired_instance(instance_id, expired_info)
            else:
                return self._handle_missing_instance(instance_id)

        if closing and instance_info.get("type", "gui") != "gui":
            return {"error": "ida_close requires a GUI instance.",
                    "hint": "For a managed session use idb_save and idalib_close."}

        control = (method == "tools/call" and params.get("name") in {"operation_status", "cancel_operation", "instance_dialogs"}
                   and instance_info.get("type", "gui") in ("gui", "idalib"))
        # A native decompile can hold the GIL, blocking even the control
        # listener. This marker only refuses work, never grants access.
        marker = busy_operation(instance_info)
        if (marker and not control and not fresh and instance_info.get("type")=="idalib"
                and marker.get("tool")==params.get("name") and instance_info.get("idb_path")):
            pending = dict(params,arguments={k:v for k,v in params["arguments"].items() if k!="instance_id"})
            if self.read_cache.wait_pending(instance_info,pending,get_current_cancel_event()):
                marker = busy_operation(instance_info)
        if marker and not control:
            return dict(error="IDA is busy. The requested operation was not forwarded.",
                        reason="instance_busy", transient=True, **marker,
                        hint="Check operation_status and retry when this instance is free.")
        from .read_generation import GUI_READS, gui_capable
        gui_read = (not fresh and method == "tools/call" and params.get("name") in GUI_READS
                    and gui_capable(instance_info) and bool(instance_info.get("idb_path")))
        # GUI edits can bypass MCP. Sample the live main-thread revision through
        # the ordinary identity resource before considering any GUI cache hit.
        fast_status = (control and params.get("name") == "operation_status" and marker
                       and marker.get("tool") in {"review_batch", "decomp_scan"})
        if fast_status:
            problem = self._identity_error(instance_id, instance_info, control=True, fast_status=True)
        elif gui_read:
            problem = self._identity_error(instance_id, instance_info, refresh=True)
        else:
            problem = self._identity_error(instance_id, instance_info, control=control)
        if problem == "identity_unavailable" and marker and params.get("name") == "operation_status":
            current = busy_operation(instance_info)
            if current:
                if current.get("tool") in {"review_batch", "decomp_scan"}:
                    from .identity import read_checkpoint
                    current = dict(current, **read_checkpoint(instance_info, current))
                status = dict(operations=[current], main_thread=dict(state="no_response"),
                              source="local_operation_marker", partial=True)
                return dict(content=[dict(type="text", text=json.dumps(status))], structuredContent=status)
            if fast_status:
                problem = self._identity_error(instance_id, instance_info, control=True)
        args = params.get("arguments", {})
        if (problem in {"loaded_identity_missing", "registration_missing_identity"} and control
                and params.get("name") == "operation_status" and instance_info.get("type","gui") == "gui"):
            listener = query_binary_identity(instance_info.get("host","127.0.0.1"), instance_info["port"], control=True)
            if (listener and listener.get("pid") == instance_info.get("pid")
                    and listener.get("idb_path") and listener["idb_path"] == instance_info.get("idb_path")):
                problem = None
        if closing and args.get("save") is False:
            path = args.get("expected_path")
            if (not path or not isinstance(path,str) or not os.path.isabs(path)
                    or os.path.normcase(path)!=os.path.normcase(instance_info.get("idb_path") or "")
                    or not args.get("expected_pid") or args["expected_pid"]!=instance_info.get("pid")):
                return {"error": "Discard requires a matching PID and absolute registered database path."}
            if problem in {"loaded_identity_missing", "registration_missing_identity"}:
                problem = None
        if problem == "identity_unavailable" and not control:
            # Work may have started while the identity request was waiting.
            current = busy_operation(instance_info)
            if current:
                return dict(error="IDA is busy. The requested operation was not forwarded.",
                            reason="instance_busy", transient=True, **current,
                            hint="Check operation_status and retry when this instance is free.")
            # Listener metadata is safe for diagnosis, never for authorizing a write.
            listener = query_binary_identity(instance_info.get("host", "127.0.0.1"),
                                             instance_info["port"], timeout=1, control=True)
            if (listener and listener.get("operations")
                    and listener.get("pid", instance_info.get("pid")) == instance_info.get("pid")
                    and os.path.normcase(os.path.normpath(listener.get("idb_path", instance_info.get("idb_path")) or ""))
                    == os.path.normcase(os.path.normpath(instance_info.get("idb_path") or ""))
                    and _normalize_binary_name(listener.get("module")) == _normalize_binary_name(instance_info.get("binary_name"))
                    and normalize_fingerprint(listener.get("input_fingerprint"))
                    == normalize_fingerprint(instance_info.get("input_fingerprint"))):
                active = next((op for op in listener["operations"] if op.get("state") == "running"),
                              listener["operations"][0])
                return dict(error="IDA is busy. The requested operation was not forwarded.",
                            reason="instance_busy", transient=True, operation_id=active.get("operation_id"),
                            tool=active.get("tool"), elapsed_sec=active.get("elapsed_sec"),
                            hint="Check operation_status and retry when this instance is free.")
        if problem == "identity_unavailable" and method == "tools/call" and params.get("name") == "server_health":
            from .health import missing_local_process
            if missing_local_process(instance_info):
                return dict(error="Registered IDA process unavailable.", reason="instance_unavailable",
                            hint="Refresh list_instances and select the current instance_id.")
            # Retry only the identity read, never the actual MCP request.
            if not busy_operation(instance_info):
                problem = self._identity_error(instance_id, instance_info)
        if problem:
            hints = {
                "registration_missing_identity": "Wait for IDA startup or re-register the database with a stored input digest.",
                "identity_unavailable": "The endpoint did not return an identity. Check operation_status and retry.",
                "loaded_identity_missing": "The open IDB did not report a valid input digest. Check its load and plugin version.",
                "identity_mismatch": "Select the correct database in list_instances. The loaded input differs from registration.",
            }
            return {"error": f"Instance '{instance_id}' input identity could not be verified ({problem}).",
                    "reason": problem, "hint": hints[problem]}

        # Remove instance_id from arguments before forwarding to IDA
        forward_params = params.copy()
        if "arguments" in forward_params:
            forward_args = forward_params["arguments"].copy()
            forward_args.pop("instance_id", None)
            forward_params["arguments"] = forward_args

        # Route the request
        if protected is not None:
            return self._send_request(instance_info, method, forward_params, protected)
        if gui_read or (not fresh and method=="tools/call" and instance_info.get("type")=="idalib" and instance_info.get("idb_path")):
            from .read_generation import READS
            if params.get("name") in READS:
                return self.read_cache.read(instance_info,forward_params,get_current_cancel_event(),
                    lambda: self._send_request(instance_info,method,forward_params),
                    lambda event: self._send_request(instance_info,method,forward_params,
                                                     ("ida-auto-"+uuid.uuid4().hex,event)))
        return self._send_request(instance_info, method, forward_params)

    def _verify_binary_path(self, instance_id: str, instance_info: dict) -> bool:
        """Compare registration identity with the loaded input; unknown is unsafe.

        Successful identity reads are cached for five seconds. A cache entry is
        bound to the registration and endpoint, never just the short instance ID.
        """
        return self._identity_error(instance_id, instance_info) is None

    def _identity_error(self, instance_id, instance_info, *, control=False, refresh=False, fast_status=False):
        expected = normalize_fingerprint(instance_info.get("input_fingerprint"))
        if expected is None:
            return "registration_missing_identity"
        now = time.monotonic()

        signature = (
            instance_info.get("host", "127.0.0.1"), instance_info.get("port"),
            instance_info.get("pid"), instance_info.get("registered_at"),
            instance_info.get("idb_path"), instance_info.get("binary_name"),
            expected["algorithm"], expected["digest"],
        )
        with self._cache_lock:
            entry = self._binary_path_cache.get(instance_id)
        if not refresh and not control and entry and entry[0] == signature and now - entry[2] < self._cache_timeout:
            identity = entry[1]
        else:
            if fast_status and control:
                identity = query_binary_identity(signature[0], signature[1], control=True, timeout=0.35)
            else:
                identity = (query_binary_identity(signature[0], signature[1], control=True)
                            if control else query_binary_identity(signature[0], signature[1]))
            if not isinstance(identity, dict):
                return "identity_unavailable"
            # Do not cache failures: a busy endpoint should be retryable immediately.
            if normalize_fingerprint(identity.get("input_fingerprint")) is None:
                return "loaded_identity_missing"
        current = normalize_fingerprint(identity.get("input_fingerprint"))
        current_name = _normalize_binary_name(identity.get("module"))
        if not (
            current == expected
            and current_name is not None
            and current_name == _normalize_binary_name(instance_info.get("binary_name"))
        ):
            return "identity_mismatch"
        if not control and (not entry or entry[1] is not identity):
            with self._cache_lock:
                self._binary_path_cache[instance_id] = (signature, identity, now)
        return None

    def _send_request(self, instance_info: dict, method: str, params: dict, protected=None) -> dict[str, Any]:
        """Send HTTP request to IDA instance.

        Args:
            instance_info: Instance metadata
            method: MCP method name
            params: Method parameters

        Returns:
            Response dict
        """
        host = instance_info.get("host", "127.0.0.1")
        port = instance_info.get("port")

        # Security: validate host is localhost only (prevent SSRF)
        if host not in ALLOWED_HOSTS:
            return {"error": "Connection refused: only localhost instances allowed"}

        request_id, cancel_event = protected or ("ida-auto-" + uuid.uuid4().hex, get_current_cancel_event())
        if cancel_event is not None and cancel_event.is_set():
            raise RequestCancelledError("Request was cancelled before forwarding")
        reuse = None
        if (method == "tools/call" and params.get("name") == "list_funcs"
                and instance_info.get("type") == "idalib" and instance_info.get("idb_path")
                and instance_info.get("pid") and instance_info.get("registered_at")):
            fp = normalize_fingerprint(instance_info.get("input_fingerprint"))
            if fp:
                reuse = (host, port, instance_info["pid"], instance_info["registered_at"],
                         instance_info["idb_path"], instance_info.get("binary_name"),
                         fp["algorithm"], fp["digest"])
        return self._exchange(host, port, method, params, request_id, cancel_event, reuse)

    def _take_list_connection(self, key):
        # Exclusive checkout. Never retry a request after starting transmission.
        with self._cache_lock:
            idle, self._idle_list = self._idle_list, None
        if idle:
            previous, deadline, conn = idle
            if previous == key and time.monotonic() < deadline and conn.sock is not None:
                try:
                    # An idle socket must have neither EOF nor unsolicited data.
                    if not any(select.select([conn.sock], [], [conn.sock], 0)):
                        return conn
                except (OSError, ValueError):
                    pass
            conn.close()

    def _park_list_connection(self, key, conn):
        with self._cache_lock:
            if not self._list_reaper:
                try:
                    threading.Thread(target=self._expire_list_connection, daemon=True,
                                     name="ida-list-idle").start()
                except RuntimeError:
                    conn.close()
                    return
                self._list_reaper = True
            old = self._idle_list
            self._idle_list = (key, time.monotonic() + 4, conn)
        if old:
            old[2].close()

    def _expire_list_connection(self):
        # One sleeper per active router, not one timer per request. Never close
        # a checked-out socket, even if a long-running request crosses the TTL.
        while True:
            with self._cache_lock:
                idle = self._idle_list
                remaining = idle[1] - time.monotonic() if idle else 0
                if remaining <= 0:
                    self._idle_list = None
                    self._list_reaper = False
                    break
            time.sleep(remaining)
        if idle:
            idle[2].close()

    def _protected_request(self, method, params, deadline, total):
        # The worker may hold the GIL inside a native SDK call. Bound the
        # router wait independently, leaving the socket owned by the sender.
        import queue
        key, client = uuid.uuid4().hex, get_current_cancel_event()
        request_id = f"ida-auto-{key}-{deadline}"
        output = queue.Queue(1)
        expired = threading.Event()
        dispatch = threading.Lock()

        class Cancellation:
            sent = False

            def begin_send(self):
                with dispatch:
                    if self.is_set() or time.monotonic_ns() >= deadline:
                        return False
                    self.sent = True
                    return True

            def is_set(self):
                return expired.is_set() or (client is not None and client.is_set())

        token = Cancellation()

        def exchange():
            try:
                output.put(self._route(method, params, (request_id, token)))
            except Exception as exc:
                output.put(exc)

        threading.Thread(target=exchange, name="ida-type-request", daemon=True).start()
        try:
            result = output.get(timeout=max(0, (deadline - time.monotonic_ns()) / 1e9))
        except queue.Empty:
            with dispatch:
                expired.set()
                sent = token.sent
            if not sent:
                return dict(error="Protected edit timed out before transmission.", status="timeout",
                            operation_id=key, total=total, applied_count=0, timed_out=True, pending=False, applied=False, ok=False)
            return dict(error="Protected edit deadline reached. Check operation_status before retrying.",
                        status="timeout", operation_id=key, request_id=request_id, timed_out=True,
                        total=total, applied_count=None, pending=True, partial=True, applied=None, rolled_back=None, ok=False)
        if isinstance(result, Exception):
            raise result
        if not token.sent and isinstance(result, dict) and result.get("timed_out") and not result.get("pending"):
            result.update(operation_id=key, total=total, applied_count=0)
        return result

    def _exchange(self, host, port, method, params, downstream_id, cancel_event, reuse=None):
        finished = threading.Event()
        watcher = None

        def forward_cancellation():
            retry_delay = 0.05
            while not finished.wait(0.025):
                if cancel_event.is_set():
                    self._send_cancellation(host, port, downstream_id)
                    # The notification may arrive before IDA registers a queued
                    # request. Retry until its response, always using the same ID.
                    if finished.wait(retry_delay):
                        break
                    retry_delay = min(retry_delay * 2, 1.0)

        conn = None
        phase = "prepare"
        explicit_python = False
        try:
            if cancel_event is not None and method == "tools/call":
                watcher = threading.Thread(target=forward_cancellation, daemon=True,
                                           name="ida-mcp-cancel")
                watcher.start()
            request_body = json.dumps({
                "jsonrpc": "2.0",
                "method": method,
                "params": params,
                "id": downstream_id
            })
            phase = "connect"
            seconds = params.get("arguments", {}).get("timeout_sec")
            maximum = 86400 if params.get("name") == "idb_save" else 900
            valid_budget = type(seconds) is int and 1 <= seconds <= maximum
            explicit_python = method == "tools/call" and params.get("name") == "py_eval" and valid_budget
            # A native SDK call or modal dialog may outlive Python's watchdog.
            # Allow the normal timeout reply to arrive before giving up on I/O.
            transport = max(300, seconds + 60) if valid_budget else 300
            if explicit_python:
                transport = seconds + 5
            if reuse:
                conn = self._take_list_connection(reuse)
            if conn is None:
                conn = http.client.HTTPConnection(host, port, timeout=transport)
                conn.connect()
            else:
                conn.sock.settimeout(transport)
            if cancel_event is not None:
                if cancel_event.is_set():
                    raise RequestCancelledError("Request was cancelled before transmission")
                if hasattr(cancel_event, "begin_send") and not cancel_event.begin_send():
                    return dict(error="Protected edit timed out before transmission.", status="timeout",
                                timed_out=True, pending=False, applied=False, ok=False)
            phase = "send"
            headers = {"Content-Type": "application/json"}
            if reuse:
                headers["X-IDA-MCP-Reuse"] = "list_funcs"
                headers["Connection"] = "keep-alive"
            if self.central_logging:
                # The central policy covers the entire request, including
                # excluded multi-database calls and their nested operations.
                headers["X-IDA-MCP-Logging"] = "central"
            conn.request("POST", "/mcp", request_body, headers)
            phase = "response"
            response = conn.getresponse()
            response_data = json.loads(response.read().decode())
            if cancel_event is not None and cancel_event.is_set():
                raise RequestCancelledError("Request was cancelled")

            if reuse and response_data.get("id") != downstream_id:
                raise ValueError("Unexpected JSON-RPC response ID")
            if (reuse and response.status == 200 and not response.will_close
                    and response.getheader("X-IDA-MCP-Reuse") == "list_funcs"
                    and "result" in response_data and "error" not in response_data
                    and conn.sock is not None):
                self._park_list_connection(reuse, conn)
                conn = None

            # Return result or error
            if "result" in response_data:
                return response_data["result"]
            elif "error" in response_data:
                return {"error": response_data["error"]}
            else:
                return response_data

        except RequestCancelledError:
            raise
        except Exception as e:
            # Exception messages can contain endpoint details or response bodies.
            if cancel_event is not None and cancel_event.is_set():
                raise RequestCancelledError("Request was cancelled") from e
            message = {
                "prepare": "Failed to prepare request for instance",
                "connect": "Failed to connect to instance",
                "send": "Failed while sending request to instance",
                "response": "Failed to read a complete response from instance",
            }[phase]
            result = {"error": f"{message}: {type(e).__name__}", "phase": phase}
            if phase in ("send", "response"):
                result["request_id"] = downstream_id
                result["operation_id"] = downstream_id.removeprefix("ida-auto-").split("-", 1)[0]
                result["hint"] = "The operation may have taken effect. Verify its result before retrying."
                if explicit_python and isinstance(e, TimeoutError):
                    self._send_cancellation(host, port, downstream_id, reason="py_eval transport timeout")
                    result.update(timed_out=True, applied=None, cancellation_attempted=True,
                                  hint="Match this operation_id in operation_status. Cancellation is best effort. "
                                       "Verify changes before retrying. No rollback is implied.")
            return result
        finally:
            finished.set()
            if watcher is not None:
                watcher.join(timeout=1.1)
            if conn is not None:
                conn.close()

    @staticmethod
    def _send_cancellation(host: str, port: int, request_id: str, *, reason="MCP client cancelled") -> None:
        """Send a standard MCP cancellation on an independent HTTP connection."""
        conn = http.client.HTTPConnection(host, port, timeout=1.0)
        try:
            payload = {"jsonrpc": "2.0", "method": "notifications/cancelled",
                       "params": {"requestId": request_id, "reason": reason}}
            conn.request("POST", "/mcp", json.dumps(payload), {"Content-Type": "application/json"})
            conn.getresponse().read()
        except (OSError, http.client.HTTPException):
            pass  # best effort; the watcher retries until the original call completes
        finally:
            conn.close()

    def _handle_expired_instance(self, instance_id: str, expired_info: dict) -> dict[str, Any]:
        """Handle request for an expired instance.

        Args:
            instance_id: Expired instance ID
            expired_info: Expired instance metadata

        Returns:
            Error response with replacement suggestions
        """
        # Find replacement: same binary name
        binary_name = expired_info.get("binary_name", "")
        instances = self.registry.list_instances()
        replacements = [
            (id, info) for id, info in instances.items()
            if info.get("binary_name") == binary_name
        ]

        reason = expired_info.get("reason", expired_info.get("expire_reason", "unknown"))
        if replacements:
            return {
                "error": f"Instance '{instance_id}' expired at {expired_info.get('expired_at')}",
                "reason": reason,
                "replacements": [
                    {"id": id, "binary_name": info.get("binary_name")}
                    for id, info in replacements
                ],
                "hint": f"Use instance_id='{replacements[0][0]}' for subsequent calls."
            }
        else:
            return {
                "error": f"Instance '{instance_id}' expired and no replacement found.",
                "reason": reason,
                "available_instances": list(instances.keys())
            }

    def _handle_missing_instance(self, instance_id: str) -> dict[str, Any]:
        """Handle request for a missing instance.

        Args:
            instance_id: Missing instance ID

        Returns:
            Error response with available instances
        """
        instances = self.registry.list_instances()
        return {
            "error": f"Instance '{instance_id}' not found.",
            "available_instances": [
                {"id": id, "binary_name": info.get("binary_name", "unknown")}
                for id, info in instances.items()
            ],
            "hint": "Use list_instances() to see all available instances."
        }
