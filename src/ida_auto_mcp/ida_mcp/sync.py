import logging
import queue
import uuid
import functools
import os
import sys
import threading
import time

import idaapi
import ida_kernwin
from . import compat
from .rpc import MCP_SERVER, McpToolError
from .zeromcp.jsonrpc import get_current_cancel_event, RequestCancelledError

# ============================================================================
# IDA Synchronization & Error Handling
# ============================================================================

ida_major, ida_minor = compat.IDA_VERSION[0], compat.IDA_VERSION[1]


class IDAError(McpToolError):
    def __init__(self, message: str):
        super().__init__(message)

    @property
    def message(self) -> str:
        return self.args[0]


class IDASyncError(McpToolError):
    pass


class CancelledError(RequestCancelledError):
    """Raised when a request is cancelled via notifications/cancelled."""
    pass


logger = logging.getLogger(__name__)
_TOOL_TIMEOUT_ENV = "IDA_MCP_TOOL_TIMEOUT_SEC"
_DEFAULT_TOOL_TIMEOUT_SEC = 15.0

# After the deadline fires ida_kernwin.set_cancelled(), how long a tool may keep
# running so it can notice the flag and format a partial response before
# IDASyncError is raised.
#
# This does extend the worst case to timeout + grace. It only buys anything for
# work that actually polls user_cancelled() (the C SDK calls); a pure-Python
# loop just runs longer. Set to 0 to enforce the timeout strictly.
_NATIVE_CANCEL_GRACE_ENV = "IDA_MCP_CANCEL_GRACE_SEC"
_DEFAULT_NATIVE_CANCEL_GRACE_SEC = 5.0


def _get_native_cancel_grace_seconds() -> float:
    value = os.getenv(_NATIVE_CANCEL_GRACE_ENV, "").strip()
    if value == "":
        return _DEFAULT_NATIVE_CANCEL_GRACE_SEC
    try:
        return max(0.0, float(value))
    except ValueError:
        return _DEFAULT_NATIVE_CANCEL_GRACE_SEC


def _get_tool_timeout_seconds() -> float:
    value = os.getenv(_TOOL_TIMEOUT_ENV, "").strip()
    if value == "":
        return _DEFAULT_TOOL_TIMEOUT_SEC
    try:
        return float(value)
    except ValueError:
        return _DEFAULT_TOOL_TIMEOUT_SEC



call_stack = queue.LifoQueue()
_operations = {}
_operations_lock = threading.Lock()
_native_inflight = threading.Event()
_active_operation = None
_last_integrity_failure = None
_recent_types = {}
_last_save = {}
_execution = threading.local()

if __name__.startswith("_ida_mcp_runtime_"):
    # The listener, old HTTP handler and native callbacks outlive generations.
    # Do not mutate their module: a failed candidate must leave it untouched.
    from ida_auto_mcp.ida_mcp import sync as _host

    MCP_SERVER = _host.MCP_SERVER
    IDAError, IDASyncError, CancelledError = _host.IDAError, _host.IDASyncError, _host.CancelledError
    call_stack = _host.call_stack
    _operations, _operations_lock = _host._operations, _host._operations_lock
    _native_inflight = _host._native_inflight
    _recent_types = getattr(_host, "_recent_types", {})
    _last_save = getattr(_host, "_last_save", {})


def clear_integrity_history():
    global _last_integrity_failure
    with _operations_lock:
        _last_integrity_failure = None
        _recent_types.clear()
        _last_save.clear()


def scan_loop(walk, *args):
    """Use explicit per-item cancellation for bounded, read-only ctree walks.

    Only replace our own hook on the active scan thread. The native watchdog
    stays active. Nested commands, SDK hooks and external profilers retain
    their ordinary behavior. A profile exception normally disarms the hook
    so decomp_scan can finish its partial page without a second exception.
    """
    profile = getattr(_execution, "scan_profile", None)
    if profile is None:
        return walk(lambda: None, *args)

    interrupted = False

    def checkpoint():
        nonlocal interrupted
        try:
            profile(None, None, None)
        except (CancelledError, IDASyncError):
            interrupted = True
            raise

    # An SDK callback can change the profiler. Keep checking the original
    # budget explicitly without replacing a foreign hook.
    own_hook = sys.getprofile() is profile
    if own_hook:
        sys.setprofile(None)
    try:
        checkpoint()
        result = walk(checkpoint, *args)
        checkpoint()
        return result
    finally:
        if own_hook and not interrupted:
            sys.setprofile(profile)


def begin_protected_types():
    if getattr(_execution, "check_type_budget", None) is not None:
        _execution.protected_types = True


def check_type_budget(entry=None, role="function"):
    """GUI SDK calls can restore a different Python profiling hook."""
    check = getattr(_execution, "check_type_budget", None)
    if check is not None:
        check(entry, role)


def operation_progress(address=None, **fields):
    """Report a progress checkpoint without making any IDA SDK calls."""
    with _operations_lock:
        if _active_operation in _operations:
            row = _operations[_active_operation]
            row.update(fields, updated=time.monotonic())
            if address is not None:
                row["address"] = hex(address) if isinstance(address, int) else str(address)
            checkpoint = getattr(_execution, "checkpoint", None)
            if checkpoint is not None:
                checkpoint.update(row)


def operations_snapshot():
    with _operations_lock:
        now = time.monotonic()
        result = []
        for key, row in _operations.items():
            public = {k: v for k, v in row.items() if k not in ("event", "started", "updated")}
            result.append(dict(public, operation_id=key, elapsed_sec=round(now-row["started"], 3),
                               since_progress_sec=round(now-row["updated"], 3),
                               cancel_requested=row["event"].is_set()))
        status = {"operations": result, "native_cancel_pending": _native_inflight.is_set()}
        if _last_save:
            status["last_save"] = _last_save.copy()
        if _recent_types:
            status["recent_type_operations"] = list(reversed(_recent_types.values()))
        if _last_integrity_failure is not None:
            status["last_integrity_failure"] = _last_integrity_failure
        return status


def request_cancel(operation_id):
    with _operations_lock:
        row = _operations.get(operation_id)
        if row is None:
            raise IDAError("Unknown or completed operation")
        row["event"].set()
    return {"operation_id": operation_id, "cancel_requested": True}



def _sync_wrapper(ff):
    """Call a function ff with a specific IDA safety_mode."""

    res_container = queue.Queue()

    def runned():
        if not call_stack.empty():
            # Non-blocking: a reentrant @idasync call from within another
            # tool's ff() on this same main thread may have drained the queue
            # between empty() and get().
            try:
                last_func_name = call_stack.get_nowait()
            except queue.Empty:
                last_func_name = "<empty>"
            # Report through res_container instead of raising: execute_sync
            # swallows the exception, and the res_container.get() below would
            # then block the requesting thread forever on an empty queue.
            res_container.put(IDASyncError(
                f"Call stack is not empty while calling the function "
                f"{ff.__name__} from {last_func_name}"
            ))
            return

        # A queued Qt timer may not run between a cancellation and the
        # next status request. Only count work on the actual IDA thread.
        MCP_SERVER.thread_heartbeat()
        call_stack.put((ff.__name__))
        try:
            res_container.put(ff())
        except Exception as x:
            res_container.put(x)
        finally:
            MCP_SERVER.thread_heartbeat()
            # Non-blocking: a reentrant @idasync invoked synchronously inside
            # ff() may have already popped our entry. A blocking get() here
            # would freeze the IDA main thread and hang every later call.
            try:
                call_stack.get_nowait()
            except queue.Empty:
                pass

    idaapi.execute_sync(runned, idaapi.MFF_WRITE)
    try:
        res = res_container.get_nowait()
    except queue.Empty:
        raise IDASyncError(f"IDA did not run {ff.__name__}") from None
    if isinstance(res, Exception):
        raise res
    return res

def _normalize_timeout(value: object) -> float | None:
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def sync_wrapper(ff, timeout_override: float | None = None):
    """Wrapper to enable timeout and cancellation during IDA synchronization.

    Do not enable IDA's process-global batch mode here. Batch mode suppresses
    dialogs and selects their default actions, so using it for MCP calls can
    auto-accept unrelated dialogs in the interactive GUI.
    """
    # Capture cancel event from thread-local before execute_sync
    cancel_event = get_current_cancel_event() or threading.Event()
    import re
    transport = getattr(cancel_event, "transport_id", None)
    match = re.fullmatch(r"ida-auto-([a-f0-9]{32})(?:-([0-9]{1,20}))?", transport or "") if isinstance(transport, str) else None
    operation_id = match[1] if match else uuid.uuid4().hex
    absolute = int(match[2]) / 1e9 if match and match[2] and ff.__name__ == "set_type" else None
    outcome = dict(operation_id=operation_id, applied=None, rolled_back=None, status="interrupted")

    if absolute is not None:
        edits = ff.keywords.get("edits", ff.args[0] if ff.args else None)
        if isinstance(edits, str):
            import json
            try:
                edits = json.loads(edits)
            except ValueError:
                pass
        queued = edits if isinstance(edits, list) else [edits]
        outcome.update(total=len(queued), applied_count=None)

    timeout = timeout_override
    if timeout is None:
        timeout = _get_tool_timeout_seconds()
    def timed_ff():
        global _active_operation, _last_integrity_failure
        if _native_inflight.is_set():
            raise IDASyncError("Previous native cancellation still pending. Retry shortly.")
        if cancel_event.is_set():
            outcome.update(status="cancelled_before_execution", applied=False, applied_count=0,
                           cancelled=True, timed_out=absolute is not None and time.monotonic() >= absolute)
            raise CancelledError("Request was cancelled before execution")
        deadline = time.monotonic() + timeout if timeout > 0 else None
        if absolute is not None:
            # Localhost peers share the system monotonic clock. Leave time
            # for rollback and transport. A wire deadline can only shorten it.
            deadline = min(deadline, absolute) - min(0.25, timeout * 0.15)
            if time.monotonic() >= deadline:
                outcome.update(status="expired_in_queue", applied=False, applied_count=0,
                               timed_out=True, cancelled=False)
                return [dict(outcome, edit=edit, ok=False, pending=False, error="Tool timed out before execution")
                        for edit in queued]

        # Never wait for a worker or invoke the SDK under a lock on the GUI
        # thread. In IDA 9.x a native cancellation can itself wait for UI.
        ida_kernwin.clr_cancelled()
        gui = bool(ida_kernwin.is_idaq())
        with _operations_lock:
            _active_operation = operation_id
            _operations[operation_id].update(state="running", updated=time.monotonic())
        grace = _get_native_cancel_grace_seconds()
        cancel_fired_at = [None]
        done = threading.Event()

        def native_cancel():
            # A deferred GUI callback can arrive in a later operation.
            if not done.is_set() and _active_operation == operation_id:
                ida_kernwin.set_cancelled()
            return False

        def watch_cancel():
            while not done.wait(0.025):
                expired = deadline is not None and time.monotonic() >= deadline
                if not expired and not cancel_event.is_set():
                    continue
                # Python loops already have cooperative checkpoints. Let those
                # unwind before asking idalib to interrupt a blocked native call.
                # Only the watchdog waits, never the IDA execution thread.
                cooperative = ff.__name__ == "py_eval" or (
                    ff.__name__ in {"decomp_scan", "pseudocode_check"} and not expired
                )
                if cooperative and done.wait(0.1):
                    return
                with _operations_lock:
                    if done.is_set() or _active_operation != operation_id:
                        return
                    if expired:
                        cancel_fired_at[0] = time.monotonic()
                    if not gui:
                        _native_inflight.set()
                if gui:
                    ida_kernwin.execute_ui_requests([native_cancel])
                else:
                    try:
                        native_cancel()
                    finally:
                        _native_inflight.clear()
                return

        if not (gui and ff.__name__ == "py_eval"):
            threading.Thread(target=watch_cancel, daemon=True, name="ida-tool-cancel").start()

        def check_type_deadline(entry, role):
            remaining = deadline - time.monotonic() if deadline is not None else None
            if remaining is not None and remaining <= 0:
                raise IDASyncError(f"Tool timed out after {timeout:.2f}s")
            if cancel_event.is_set():
                raise CancelledError("Request was cancelled")
            if remaining is None:
                return
            if entry is not None:
                # A native decompile can hold the GIL throughout. Reserve
                # 1 s/KiB for large functions before entering the SDK, even
                # if Python has not yet reached the watchdog deadline.
                import ida_funcs
                func = ida_funcs.get_func(entry)
                size = compat.function_size(func) if func else 0
                if size >= 4096 and remaining < min(120, size / 1024):
                    raise IDASyncError(
                        f"Tool timed out before {role} {entry:#x} ({size} bytes). "
                        f"Only {remaining:.2f}s left for a non-interruptible decompilation. "
                        "Increase timeout_sec or review caller_limit.")

        hook_codes = getattr(getattr(MCP_SERVER, '_metadata_watch', None), 'callback_codes', ()) or ()
        if not isinstance(hook_codes, tuple):
            hook_codes = ()
        hook_frame = None
        guarded_tool = getattr(ff, "__guard_records__", False) or ff.__name__ == "set_type"
        is_cancelled = cancel_event.is_set
        clock = time.monotonic

        def profilefunc(frame, event, arg):
            # Never raise into a native callback. A swallowed profile exception
            # disables profiling for the remainder of the Python request.
            nonlocal hook_frame
            if hook_frame is not None:
                if frame is hook_frame and event == "return":
                    hook_frame = None
                return
            if hook_codes and event == "call" and frame.f_code in hook_codes:
                hook_frame = frame
                return
            # Check deadline and cancellation between protected edits and
            # callers. Do not throw into IDA undo or the integrity cleanup.
            if guarded_tool and getattr(_execution, "protected_types", False):
                return
            if is_cancelled():
                raise CancelledError("Request was cancelled")
            # If native cancel just fired, give the tool a short grace
            # period to format a partial response rather than racing the
            # IDASyncError. Beyond that we still raise to bound the
            # response time.
            fired_at = cancel_fired_at[0]
            if fired_at is not None and clock() < fired_at + grace:
                return
            if deadline is not None and clock() >= deadline:
                raise IDASyncError(f"Tool timed out after {timeout:.2f}s")

        old_profile = sys.getprofile()
        marker = None
        if (os.name == "nt" and getattr(MCP_SERVER, "runtime_name", None)
                and getattr(MCP_SERVER, "_generation_runtime", None) != MCP_SERVER.runtime_name):
            from ..read_generation import bind_after_reload
            bind_after_reload(MCP_SERVER)
        publisher = getattr(MCP_SERVER,"_read_generation",None)
        if publisher is not None:
            publisher.begin(ff.__name__)
        try:
            if os.name == "nt" and ff.__name__ not in {"idb_identity_resource", "analysis_status", "server_health"}:
                from ..identity import OperationCheckpoint, publish_operation
                marker = publish_operation(getattr(MCP_SERVER, "_http_server", None), operation_id, ff.__name__)
                if marker is not None and ff.__name__ in {"review_batch", "decomp_scan"}:
                    _execution.checkpoint = OperationCheckpoint(operation_id)
            if ff.__name__ == "set_type":
                _execution.check_type_budget = check_type_deadline
            if ff.__name__ in {"decomp_scan", "name_audit", "local_evidence", "metadata_snapshot", "function_scope", "global_audit", "stack_field_audit", "type_catalog", "knowledge_index", "knowledge_restore", "knowledge_lookup", "knowledge_apply", "function_observation", "knowledge_store", "analyze_batch", "pseudocode_check"}:
                _execution.scan_profile = profilefunc
            if ff.__name__ not in {"decomp_scan", "name_audit", "function_scope", "global_audit", "idb_identity_resource", "analysis_status", "server_health"}:
                # Not all edits (notably Hex-Rays settings and Python) generate IDB events.
                MCP_SERVER._scan_epoch = getattr(MCP_SERVER, "_scan_epoch", 0) + 1
            sys.setprofile(profilefunc)
            if getattr(ff, "__guard_records__", False):
                from .data_guard import protect_records, _Created, _Records
                hook_codes += (_Created.make_data.__code__, _Created.changing_ti.__code__, _Records.ev_undefine.__code__)
                _execution.protected_types = True
                result = None
                guard_failed = False
                def guarded():
                    nonlocal result
                    try:
                        _execution.protected_types = False
                        result = ff()
                        return result
                    finally:
                        # The postcondition check owns native hooks. Never
                        # interrupt unhook or recovery from the profile hook.
                        _execution.protected_types = True
                report = None
                try:
                    result = protect_records(guarded)
                    rows = result if isinstance(result, list) else (result,)
                    report = next((r["data_integrity"] for r in rows
                                   if isinstance(r, dict) and r.get("data_integrity")), None)
                except Exception as exc:
                    guard_failed = True
                    report = getattr(exc, "data_integrity", None)
                    raise
                finally:
                    integrity_failed = bool(report and (report.get("mismatches") or report.get("complete") is False))
                    if ff.__name__ == "set_type" and isinstance(result, list) and result and (
                            absolute is not None or any(r.get("undo_token") and (r.get("local_batch") or r.get("edit", {}).get("preserve_locals"))
                                                       for r in result)):
                        rolled = all(row.get("rolled_back") for row in result)
                        applied = all(row.get("ok") for row in result)
                        token = result[0].get("undo_token")
                        expired = deadline is not None and time.monotonic() >= deadline
                        if token and (guard_failed or integrity_failed or cancel_event.is_set() or expired):
                            # Native type propagation runs after the transaction
                            # body and may consume the remaining deadline.
                            from .api_recovery import _undo
                            try:
                                rolled = bool(_undo(token))
                            except Exception as exc:
                                outcome["rollback_error"] = str(exc)[:180]
                            applied = False
                            for row in result:
                                row.pop("stored_signature", None)
                                row.pop("undo_token", None)
                                row.update(ok=False, rolled_back=rolled, applied=False if rolled else None,
                                           timed_out=expired, status="integrity_failed" if integrity_failed else "interrupted",
                                           partial=not rolled, error=("Protected edit failed integrity verification"
                                               if integrity_failed else "Protected edit interrupted during type propagation"))
                                if not rolled:
                                    row["error"] += ". Rollback unconfirmed. Verify the database before retrying."
                        # A protected batch commits or rolls back as a unit.
                        # If undo failed, neither the count nor the affected
                        # subset can be inferred from earlier per-row success.
                        count = sum(r.get("applied") is not False for r in result)
                        outcome.update(status="rolled_back" if rolled else "applied" if applied else "check_required",
                                       applied_count=0 if rolled else count if applied else None,
                                       applied=False if rolled else True if applied else None,
                                       rolled_back=True if rolled else False if applied else None,
                                       total=len(result), timeout_at=result[0].get("timeout_at"),
                                       timed_out=bool(expired or result[0].get("timed_out")),
                                       cancelled=bool(cancel_event.is_set() or result[0].get("cancelled")))
                        if outcome["timed_out"]:
                            for row in result:
                                row.update(total=len(result), applied_count=outcome["applied_count"],
                                           operation_id=operation_id)
                    if integrity_failed:
                        outcome.update(status="integrity_failed", integrity_failed=True,
                                       mismatches=report.get("mismatches"), complete=report.get("complete"))
                        with _operations_lock:
                            _last_integrity_failure = dict(operation_id=operation_id, tool=ff.__name__,
                                                           data_integrity=report)
                if cancel_event.is_set() and report:
                    exc = CancelledError("Request was cancelled")
                    exc.data_integrity = report
                    raise exc
            else:
                result = ff()
                if ff.__name__ == "idb_save" and isinstance(result, dict):
                    # The client may have disconnected during verification.
                    # Retain only scalar facts, never paths or database contents.
                    check = result.get("verification") or {}
                    outcome.update(status="completed", ok=result.get("ok"),
                                   verified=check.get("ok"), reason=check.get("reason"),
                                   sha256=result.get("sha256"),
                                   integrity_warning=bool(result.get("integrity_warning")))
            # Tool code can catch an exception raised by the profile hook
            # (py_eval does); cancellation must still win over that result.
            if cancel_event.is_set():
                raise CancelledError("Request was cancelled")
            return result
        finally:
            try:
                # The hook can itself raise on this c_call if cancellation
                # arrives during teardown. Native cleanup must still run.
                sys.setprofile(old_profile)
            finally:
                _execution.scan_profile = None
                _execution.check_type_budget = None
                _execution.protected_types = False
                with _operations_lock:
                    done.set()
                    _active_operation = None
                if publisher is not None:
                    publisher.finish(MCP_SERVER)
                if marker is not None:
                    marker.close()
                checkpoint = getattr(_execution, "checkpoint", None)
                if checkpoint is not None:
                    _execution.checkpoint = None
                    checkpoint.close()
                ida_kernwin.clr_cancelled()

    timed_ff.__name__ = ff.__name__
    now = time.monotonic()
    with _operations_lock:
        if operation_id in _operations:
            raise IDASyncError("Operation already queued")
        _operations[operation_id] = dict(tool=ff.__name__, event=cancel_event, state="queued",
                                         started=now, updated=now)
    try:
        return _sync_wrapper(timed_ff)
    finally:
        with _operations_lock:
            _operations.pop(operation_id, None)
            if ff.__name__ == "idb_save":
                _last_save.clear()
                _last_save.update({k: v for k, v in outcome.items() if type(v) in (str, bool)})
            if absolute is not None:
                _recent_types[operation_id] = outcome
                while len(_recent_types) > 8:
                    _recent_types.pop(next(iter(_recent_types)))


def guard_records(f):
    """Mark a mutation requiring physical data item postconditions."""
    f.__guard_records__ = True
    return f


def idasync(f):
    """Run the function on the IDA main thread in write mode.
    
    This is the unified decorator for all IDA synchronization.
    Previously there were separate @idaread and @idawrite decorators,
    but since read-only operations in IDA might actually require write
    access (e.g., decompilation), we now use a single decorator.
    """

    import inspect
    signature = inspect.signature(f)

    @functools.wraps(f)
    def wrapper(*args, **kwargs):
        ff = functools.partial(f, *args, **kwargs)
        ff.__name__ = f.__name__
        ff.__guard_records__ = getattr(f, "__guard_records__", False)
        timeout_override = _normalize_timeout(
            getattr(f, "__ida_mcp_timeout_sec__", None)
        )
        if "timeout_sec" in signature.parameters:
            # One bound argument controls both the watchdog and cooperative checkpoints.
            bound = signature.bind_partial(*args, **kwargs)
            value = bound.arguments.get("timeout_sec", signature.parameters["timeout_sec"].default)
            maximum = 86400 if f.__name__ == "idb_save" else 900
            if type(value) is not int or not 1 <= value <= maximum:
                raise IDAError(f"timeout_sec must be an integer from 1 to {maximum}")
            timeout_override = value
        return sync_wrapper(ff, timeout_override)

    return wrapper


# Backwards compatibility aliases
idaread = idasync
idawrite = idasync


def tool_timeout(seconds: float):
    """Decorator to override per-tool timeout (seconds).

    IMPORTANT: Must be applied BEFORE @idasync (i.e., listed AFTER it)
    so the attribute exists when it captures the function in closure.

    Correct order:
        @tool
        @idasync
        @tool_timeout(90.0)  # innermost
        def my_func(...):
    """
    def decorator(func):
        setattr(func, "__ida_mcp_timeout_sec__", seconds)
        return func
    return decorator


def is_window_active():
    """Returns whether IDA is currently active."""
    # Source: https://github.com/OALabs/hexcopy-ida/blob/8b0b2a3021d7dc9010c01821b65a80c47d491b61/hexcopy.py#L30
    QtWidgets = compat.SDK.qt_widgets()
    app = QtWidgets.QApplication.instance()
    if app is None:
        return False
    return app.activeWindow() is not None
