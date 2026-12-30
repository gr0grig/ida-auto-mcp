"""Tests for ida_mcp/sync.py reentrancy and GUI-safe handling (IDA stubbed).

sync.py imports IDA modules at module scope, so every IDA module is replaced
with a stub before importing it. idaapi.execute_sync is stubbed to call the
callback inline, which is exactly the situation the real one creates: the
callback runs on the IDA main thread while the requesting thread waits. The
idc stub remains as a regression spy for forbidden batch-mode calls.

Regression coverage for two bugs:
  1. A reentrant @idasync call drained the LifoQueue, so the outer call's
     finally blocked forever on Queue.get() and froze the IDA main thread.
  2. @idasync enabled IDA's process-global batch mode, which suppresses and
     auto-accepts unrelated dialogs in the interactive GUI.
"""

import sys
import threading
import time
import types
from unittest.mock import MagicMock

import pytest

_PKG = "ida_auto_mcp.ida_mcp"

# Sentinel for "this sys.modules key did not exist before we stubbed it".
_ABSENT = object()


# Importing ida_mcp.sync executes the package __init__, which eagerly imports
# every api_* module. Stub the whole IDA surface plus those submodules so only
# sync.py itself really runs.
_IDA_MODULES = [
    "idaapi", "idautils", "idc", "ida_auto", "ida_bytes", "ida_dbg", "ida_dirtree",
    "ida_entry", "ida_frame", "ida_funcs", "ida_gdl", "ida_hexrays", "ida_ida",
    "ida_idaapi", "ida_idp", "ida_kernwin", "ida_lines", "ida_loader", "ida_moves",
    "ida_nalt", "ida_name", "ida_netnode", "ida_offset", "ida_pro", "ida_range",
    "ida_search", "ida_segment", "ida_strlist", "ida_struct", "ida_typeinf", "ida_ua",
    "ida_xref",
]

_SIBLING_MODULES = [
    "http", "framework", "utils", "compat",
    "api_core", "api_recovery", "api_workflow", "api_formats", "api_coverage", "api_scenarios", "api_analysis", "api_cpp", "api_decomp_scan", "api_name_audit", "api_pseudocode", "api_bulk", "api_knowledge", "api_memory", "api_types", "api_modify",
    "api_stack", "api_debug", "api_python", "api_resources", "api_survey",
    "api_composite", "api_similarity",
]


def _install_stubs(saved):
    """Stub every module sync.py touches, then import it fresh.

    Every sys.modules key written here is recorded in `saved` so the fixture
    can put the real (or absent) modules back; otherwise these stubs leak into
    whatever test runs next.
    """

    def _stub(name, value):
        if name not in saved:
            saved[name] = sys.modules.get(name, _ABSENT)
        sys.modules[name] = value

    for name in _IDA_MODULES:
        _stub(name, MagicMock())
    for name in _SIBLING_MODULES:
        _stub(f"{_PKG}.{name}", MagicMock())

    sys.modules["idaapi"].get_kernel_version.return_value = "9.3"
    sys.modules["idaapi"].MFF_WRITE = 0x2
    sys.modules["ida_kernwin"].is_idaq.return_value = False

    # execute_sync runs the callback inline, mirroring the real main-thread
    # dispatch. Exceptions escaping the callback are swallowed by IDA.
    def _execute_sync(callback, _flags):
        try:
            callback()
        except Exception:
            pass
        return 1

    sys.modules["idaapi"].execute_sync.side_effect = _execute_sync

    # Track batch state and calls so tests detect any attempt to suppress GUI
    # dialogs through IDA's process-global batch flag.
    batch_state = {"value": 0}

    def _batch(new_value):
        previous = batch_state["value"]
        batch_state["value"] = new_value
        return previous

    sys.modules["idc"].batch.side_effect = _batch

    # sync.py imports McpToolError from .rpc and cancel helpers from zeromcp;
    # stub both so no HTTP/MCP machinery is pulled in.
    rpc_stub = types.ModuleType(f"{_PKG}.rpc")
    rpc_stub.McpToolError = type("McpToolError", (Exception,), {})
    # Names the package __init__ pulls out of .rpc
    rpc_stub.MCP_SERVER = MagicMock()
    rpc_stub.MCP_UNSAFE = set()
    rpc_stub.MCP_EXTENSIONS = {}
    rpc_stub.tool = lambda f: f
    rpc_stub.unsafe = lambda f: f
    rpc_stub.ext = lambda _group: (lambda f: f)
    rpc_stub.resource = lambda _uri: (lambda f: f)
    rpc_stub.get_cached_output = lambda _id: None
    rpc_stub.set_download_base_url = lambda _url: None
    rpc_stub.get_download_base_url = lambda: ""
    _stub(f"{_PKG}.rpc", rpc_stub)

    jsonrpc_stub = types.ModuleType(f"{_PKG}.zeromcp.jsonrpc")
    jsonrpc_stub.get_current_cancel_event = lambda: None
    jsonrpc_stub.RequestCancelledError = type("RequestCancelledError", (Exception,), {})
    _stub(f"{_PKG}.zeromcp", MagicMock())
    _stub(f"{_PKG}.zeromcp.jsonrpc", jsonrpc_stub)

    saved.setdefault(f"{_PKG}.sync", sys.modules.get(f"{_PKG}.sync", _ABSENT))
    sys.modules.pop(f"{_PKG}.sync", None)
    import importlib

    return importlib.import_module(f"{_PKG}.sync"), batch_state


def _call_without_hanging(fn, timeout=5.0):
    """Run fn on a worker thread and fail (rather than hang) if it blocks.

    The regression this guards is an unbounded Queue.get(), so a plain call
    would wedge the whole test session instead of reporting a failure.
    """
    box = {}

    def run():
        try:
            box["value"] = fn()
        except BaseException as exc:  # noqa: BLE001 - re-raised on the main thread
            box["error"] = exc

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        pytest.fail(f"call blocked for more than {timeout}s (deadlock regression)")
    if "error" in box:
        raise box["error"]
    return box["value"]


@pytest.fixture
def sync_mod():
    saved: dict[str, object] = {}
    module, batch_state = _install_stubs(saved)
    module._test_batch_state = batch_state
    # Timeout machinery installs a profile hook; disable it so the tests
    # exercise the queue and GUI-state logic directly.
    module._DEFAULT_TOOL_TIMEOUT_SEC = 0.0
    try:
        yield module
    finally:
        while not module.call_stack.empty():
            module.call_stack.get_nowait()
        for name, previous in saved.items():
            if previous is _ABSENT:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = previous


def test_reentrant_idasync_does_not_hang_outer_call(sync_mod):
    """A nested @idasync must not leave the outer call blocked on the queue.

    Reentrancy is rejected by design (the guard raises IDASyncError). The bug
    was what happened next: the rejected inner call had already drained the
    LifoQueue, so the outer call's finally then blocked forever on a blocking
    Queue.get() and froze the IDA main thread for every later request.
    """

    @sync_mod.idasync
    def inner():
        return "inner-done"

    @sync_mod.idasync
    def outer():
        try:
            inner()
        except sync_mod.IDASyncError:
            pass  # guard rejected the reentrant call; the outer tool carries on
        return "outer-done"

    result = _call_without_hanging(outer)
    assert result == "outer-done"
    assert sync_mod.call_stack.empty()


def test_reentrant_call_reports_error_instead_of_blocking(sync_mod):
    """The non-empty-call-stack guard must surface, not deadlock the caller."""
    sync_mod.call_stack.put("someone_else")

    @sync_mod.idasync
    def tool():
        return "unreachable"

    with pytest.raises(sync_mod.IDASyncError, match="Call stack is not empty"):
        tool()


def test_idasync_does_not_enable_global_batch_mode(sync_mod):
    """MCP calls must not suppress or auto-accept unrelated IDA dialogs."""
    observed = {}

    @sync_mod.idasync
    def tool():
        # Inside the tool body, normal interactive prompting must remain on.
        observed["during"] = sync_mod._test_batch_state["value"]
        return "ok"

    assert tool() == "ok"
    assert observed["during"] == 0
    assert sync_mod.MCP_SERVER.thread_heartbeat.call_count == 2
    assert sync_mod._test_batch_state["value"] == 0
    sys.modules["idc"].batch.assert_not_called()


def test_native_cancel_fires_at_the_deadline(sync_mod):
    """A pure-C SDK call can only be preempted via ida_kernwin.set_cancelled().

    Ported from upstream ida-pro-mcp 55533c4. The setprofile hook cannot
    interrupt a C call, so the deadline schedules set_cancelled() on a Timer;
    SDK calls that poll user_cancelled() then bail on their own.
    """
    kernwin = sys.modules["ida_kernwin"]
    kernwin.reset_mock()
    sync_mod._DEFAULT_TOOL_TIMEOUT_SEC = 0.15

    fired = threading.Event()
    kernwin.set_cancelled.side_effect = lambda: fired.set()

    @sync_mod.idasync
    def slow_c_call():
        # Stands in for a C SDK call: no Python bytecode executes during it,
        # so profilefunc never runs and only the Timer can intervene.
        fired.wait(3)
        return "done"

    assert _call_without_hanging(slow_c_call, timeout=10) == "done"
    assert fired.is_set(), "set_cancelled() was never fired at the deadline"
    # Sticky flag must be cleared or every later user_cancelled() returns True.
    assert kernwin.clr_cancelled.call_count >= 2, (
        f"clr_cancelled called {kernwin.clr_cancelled.call_count}x; "
        "expected one at entry and one in the finally"
    )


def test_native_cancel_timer_is_cancelled_on_fast_calls(sync_mod):
    """A tool finishing well inside the deadline must not fire set_cancelled."""
    kernwin = sys.modules["ida_kernwin"]
    kernwin.reset_mock()
    kernwin.set_cancelled.side_effect = None
    sync_mod._DEFAULT_TOOL_TIMEOUT_SEC = 5.0

    @sync_mod.idasync
    def quick():
        return "fast"

    assert _call_without_hanging(quick) == "fast"
    time.sleep(0.3)
    assert kernwin.set_cancelled.call_count == 0, "timer was not cancelled"


def test_failing_tool_does_not_change_global_batch_mode(sync_mod):
    @sync_mod.idasync
    def failing_tool():
        raise ValueError("boom")

    with pytest.raises(ValueError, match="boom"):
        failing_tool()

    assert sync_mod._test_batch_state["value"] == 0
    sys.modules["idc"].batch.assert_not_called()
    assert sync_mod.call_stack.empty()


def test_request_cancellation_reaches_native_call_and_cannot_be_swallowed(sync_mod):
    event=threading.Event()
    entered=threading.Event()
    native_cancel=threading.Event()
    sync_mod.get_current_cancel_event=lambda:event
    kernwin=sys.modules['ida_kernwin']
    kernwin.reset_mock()
    kernwin.set_cancelled.side_effect=native_cancel.set
    def cancel_after_start():
        assert entered.wait(2)
        event.set()
    canceller=threading.Thread(target=cancel_after_start,daemon=True)
    canceller.start()
    @sync_mod.idasync
    def catches_cancel():
        try:
            entered.set()
            native_cancel.wait(2)
        except sync_mod.CancelledError:
            return 'tool tried to swallow cancellation'
    with pytest.raises(sync_mod.CancelledError):
        _call_without_hanging(catches_cancel)
    assert native_cancel.is_set()
    assert kernwin.clr_cancelled.call_count>=2
    assert sync_mod.call_stack.empty()


def test_queued_cancel_does_not_touch_the_native_cancel_flag(sync_mod):
    event = threading.Event()
    event.set()
    sync_mod.get_current_cancel_event=lambda:event
    kernwin = sys.modules["ida_kernwin"]
    kernwin.reset_mock()
    @sync_mod.idasync
    def never_started():
        pytest.fail('A queued cancelled tool must not execute')
    with pytest.raises(sync_mod.CancelledError):
        _call_without_hanging(never_started)
    kernwin.set_cancelled.assert_not_called()
    kernwin.clr_cancelled.assert_not_called()


def test_completed_operation_never_sets_cancel_flag_later(sync_mod):
    event=threading.Event()
    sync_mod.get_current_cancel_event=lambda:event
    kernwin = sys.modules["ida_kernwin"]
    kernwin.reset_mock()
    @sync_mod.idasync
    def fast():return 'done'
    assert _call_without_hanging(fast)=='done'
    event.set()
    time.sleep(0.1)
    kernwin.set_cancelled.assert_not_called()


def test_cancellation_during_profile_teardown_still_releases_native_state(sync_mod, monkeypatch):
    """The profile hook may raise on the c_call for sys.setprofile(old)."""
    event = threading.Event()
    sync_mod.get_current_cancel_event = lambda: event
    kernwin = sys.modules['ida_kernwin']
    kernwin.reset_mock()
    profile_calls = []

    def setprofile(profile):
        profile_calls.append(profile)
        if len(profile_calls) == 2:
            event.set()
            raise sync_mod.CancelledError('Cancellation raced with profile teardown')

    monkeypatch.setattr(sync_mod, 'sys', types.SimpleNamespace(
        getprofile=lambda: None, setprofile=setprofile))

    @sync_mod.idasync
    def completed():
        return 'done'

    with pytest.raises(sync_mod.CancelledError):
        _call_without_hanging(completed)
    assert kernwin.clr_cancelled.call_count == 2
    calls_at_exit = kernwin.set_cancelled.call_count
    time.sleep(0.1)
    assert kernwin.set_cancelled.call_count == calls_at_exit
    assert sync_mod.call_stack.empty()


@pytest.mark.parametrize("kind", ["timeout", "request"])
def test_blocking_native_cancel_cannot_deadlock_main_or_leak(sync_mod, kind):
    kernwin = sys.modules["ida_kernwin"]
    trigger, entered, release = threading.Event(), threading.Event(), threading.Event()
    cancellation = threading.Event()
    sync_mod.get_current_cancel_event = lambda: cancellation
    def native():
        entered.set()
        release.wait(3)
    kernwin.set_cancelled.side_effect = native
    def work():
        trigger.set()
        entered.wait(1)
    if kind == "request":
        threading.Thread(target=lambda: (trigger.wait(), time.sleep(.02), cancellation.set()), daemon=True).start()
    try:
        try:
            _call_without_hanging(lambda: sync_mod.sync_wrapper(work, .12 if kind == "timeout" else 0), .8)
        except sync_mod.CancelledError:
            assert kind == "request"
        assert entered.is_set()
        cancellation.clear()
        with pytest.raises(sync_mod.IDASyncError, match="still pending"):
            sync_mod.sync_wrapper(lambda: None)
    finally:
        release.set()
    for _ in range(100):
        if not sync_mod._native_inflight.is_set():
            break
        time.sleep(.01)
    assert sync_mod.sync_wrapper(lambda: 42) == 42


def test_gui_cancel_scheduled_after_return_is_ignored(sync_mod):
    kernwin = sys.modules["ida_kernwin"]
    kernwin.is_idaq.return_value = True
    posted = threading.Event()
    callbacks = []
    def enqueue(items):
        callbacks.extend(items)
        posted.set()
    kernwin.execute_ui_requests.side_effect = enqueue
    def work():
        assert posted.wait(1)
    sync_mod.sync_wrapper(work, .08)
    assert not sync_mod.operations_snapshot()["operations"]
    assert sync_mod.sync_wrapper(callbacks[0]) is False
    kernwin.set_cancelled.assert_not_called()


@pytest.mark.parametrize("blocked", [False, True])
def test_headless_python_cancellation_prefers_checkpoints(sync_mod, blocked):
    """Leave a blocked native call interruptible without poisoning the next Python call."""
    event = threading.Event()
    entered = threading.Event()
    interrupted = threading.Event()
    sync_mod.get_current_cancel_event = lambda: event
    kernwin = sys.modules["ida_kernwin"]
    kernwin.set_cancelled.side_effect = interrupted.set

    def cancel():
        assert entered.wait(1)
        time.sleep(0.01)  # let the worker enter its simulated native wait
        event.set()

    @sync_mod.idasync
    def py_eval():
        entered.set()
        interrupted.wait(1 if blocked else 0.065)

    thread = threading.Thread(target=cancel, daemon=True)
    thread.start()
    with pytest.raises(sync_mod.CancelledError):
        _call_without_hanging(py_eval)
    thread.join(timeout=1)
    assert interrupted.is_set() == blocked
    event.clear()
    assert sync_mod.sync_wrapper(lambda: 42) == 42


def test_save_status_detached_and_reset(sync_mod):
    @sync_mod.idasync
    def idb_save(timeout_sec=2):
        return dict(ok=True, path="private", sha256="d"*64, verification=dict(ok=True))
    idb_save()
    last = sync_mod.operations_snapshot()["last_save"]
    assert last.pop("operation_id")
    assert last == dict(status="completed", ok=True, verified=True, sha256="d"*64, integrity_warning=False)
    assert sync_mod.operations_snapshot()["last_save"]["operation_id"]
    sync_mod.clear_integrity_history()
    assert "last_save" not in sync_mod.operations_snapshot()


@pytest.mark.parametrize("cancel", [True, False])
def test_protected_batch_never_started(sync_mod, cancel):
    event = threading.Event()
    event.transport_id = "ida-auto-" + "a" * 32 + "-1"
    if cancel:
        event.set()
    sync_mod.get_current_cancel_event = lambda: event

    @sync_mod.idasync
    def set_type(edits, timeout_sec=1):
        pytest.fail("A queued edit ran after its deadline")

    edits = [{"preserve_locals": True}, {"preserve_locals": True}]
    if cancel:
        with pytest.raises(sync_mod.CancelledError):
            set_type(edits)
    else:
        rows = set_type(edits=edits)
        assert len(rows) == 2 and all(r["timed_out"] and r["applied_count"] == 0 for r in rows)
    last, = sync_mod.operations_snapshot()["recent_type_operations"]
    assert last["applied"] is False and last["total"] == 2 and last["applied_count"] == 0
    assert last["timed_out"] and last["cancelled"] == cancel


@pytest.mark.parametrize("exit_mode", ["normal", "error", "cancel", "timeout"])
def test_scan_loop_restores_profile_and_honors_interrupts(sync_mod, monkeypatch, exit_mode):
    event = threading.Event()
    sync_mod.get_current_cancel_event = lambda: event
    clock = [10.0]
    monkeypatch.setattr(sync_mod, "time", types.SimpleNamespace(monotonic=lambda: clock[0]))
    seen = []

    def walk(check):
        assert sys.getprofile() is None
        for index in range(10):
            if index == 3:
                if exit_mode == "cancel":
                    event.set()
                elif exit_mode == "timeout":
                    clock[0] += 11
                elif exit_mode == "error":
                    raise ValueError("fixture")
            check()
            seen.append(index)
        return "ok"

    @sync_mod.idasync
    def decomp_scan(timeout_sec=10):
        profile = sys.getprofile()
        assert profile is not None
        try:
            return sync_mod.scan_loop(walk)
        finally:
            if exit_mode in ("normal", "error"):
                assert sys.getprofile() is profile

    old = sys.getprofile()
    if exit_mode == "normal":
        assert decomp_scan() == "ok" and seen == list(range(10))
    else:
        expected = {"cancel": sync_mod.CancelledError, "timeout": sync_mod.IDASyncError, "error": ValueError}
        with pytest.raises(expected[exit_mode]):
            decomp_scan()
        assert seen == [0, 1, 2]
    assert sys.getprofile() is old
    assert sync_mod._execution.scan_profile is None
    assert not sync_mod.operations_snapshot()["operations"]


def test_scan_loop_keeps_foreign_profiler(sync_mod):
    old = sys.getprofile()

    def observer(*args):
        pass

    @sync_mod.idasync
    def decomp_scan():
        sys.setprofile(observer)
        assert sync_mod.scan_loop(lambda check: sys.getprofile()) is observer
        assert sys.getprofile() is observer

    decomp_scan()
    assert sys.getprofile() is old


def test_scan_loop_keeps_native_watchdog(sync_mod):
    event = threading.Event()
    sync_mod.get_current_cancel_event = lambda: event
    native = threading.Event()
    kernwin = sys.modules["ida_kernwin"]
    kernwin.set_cancelled.side_effect = native.set

    def blocked(check):
        event.set()
        assert native.wait(2)
        check()
        pytest.fail("cancel was ignored")

    @sync_mod.idasync
    def decomp_scan():
        return sync_mod.scan_loop(blocked)

    with pytest.raises(sync_mod.CancelledError):
        _call_without_hanging(decomp_scan)
    assert native.is_set() and kernwin.clr_cancelled.call_count >= 2


def test_cooperative_scan_cancel_does_not_race_next_call(sync_mod):
    cancel = threading.Event()
    sync_mod.get_current_cancel_event = lambda: cancel
    kernwin = sys.modules["ida_kernwin"]
    kernwin.reset_mock()

    def decomp_scan():
        def walk(check):
            cancel.set()
            # Simulate one slow item that spans two watchdog ticks.
            time.sleep(.055)
            check()
        sync_mod.scan_loop(walk)

    with pytest.raises(sync_mod.CancelledError):
        sync_mod.sync_wrapper(decomp_scan, 2)
    cancel.clear()
    assert sync_mod.sync_wrapper(lambda: 42, 2) == 42
    kernwin.set_cancelled.assert_not_called()
    assert not sync_mod.operations_snapshot()["native_cancel_pending"]
