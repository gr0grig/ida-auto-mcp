"""Local shutdown notification for a Windows idalib worker without a console."""

import os
import threading
import time

ENV_NAME = "IDA_AUTO_MCP_CLOSE_NAMESPACE"
OWNER_PID = "IDA_AUTO_MCP_WORKER_OWNER_PID"


def _event_name(namespace, pid):
    return rf"Local\ida-auto-mcp-close-{namespace}-{pid}"


def request_close(namespace, pid):
    """Signal an existing worker event. Older workers use the signal fallback."""
    import ctypes
    from ctypes import wintypes
    import _overlapped
    import _winapi

    open_event = ctypes.windll.kernel32.OpenEventW
    open_event.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
    open_event.restype = wintypes.HANDLE
    handle = open_event(
        0x0002, False, _event_name(namespace, pid)
    )  # EVENT_MODIFY_STATE
    if not handle:
        return False
    try:
        _overlapped.SetEvent(handle)
    finally:
        _winapi.CloseHandle(handle)
    return True


def _detach_orphan_stderr():
    # The manager was the only reader of this worker's diagnostics pipe.
    # CPython retries buffered writes at exit and reports 120 on a broken
    # pipe, masking the actual result of the database close.
    fd = os.open(os.devnull, os.O_WRONLY)
    if fd != 2:
        try:
            os.dup2(fd, 2, inheritable=False)
        finally:
            os.close(fd)


def watch_for_close(server):
    import _overlapped
    import _winapi

    namespace = os.environ.get(ENV_NAME)
    if not namespace:
        return
    handle = _overlapped.CreateEvent(
        None, True, False, _event_name(namespace, os.getpid())
    )

    # The manager normally closes these workers in its atexit handler.
    # An interrupted test runner or service crash bypasses that handler.
    # Persistent sessions do not inherit an owner and wait only for close.
    owner = os.environ.get(OWNER_PID)
    process = None
    if owner:
        try:
            process = _winapi.OpenProcess(0x00100000, False, int(owner))  # SYNCHRONIZE
        except OSError as exc:
            if exc.winerror != 87:  # ERROR_INVALID_PARAMETER: parent already gone
                _winapi.CloseHandle(handle)
                raise
            _overlapped.SetEvent(handle)

    def wait():
        try:
            if process is not None:
                result = _winapi.WaitForMultipleObjects([process, handle], False, _winapi.INFINITE)
                orphaned = result == _winapi.WAIT_OBJECT_0
            else:
                _winapi.WaitForSingleObject(handle, _winapi.INFINITE)
                orphaned = bool(owner)  # OpenProcess reported an absent manager.
            if orphaned:
                try:
                    _detach_orphan_stderr()
                except OSError:
                    # An unavailable diagnostic sink must never block IDB close.
                    pass
            # A startup timeout can arrive before serve() has bound its socket.
            while not server._running:
                time.sleep(0.05)
            server.stop()
        finally:
            if process is not None:
                _winapi.CloseHandle(process)
            _winapi.CloseHandle(handle)

    threading.Thread(target=wait, name="idalib-close", daemon=True).start()


def close_and_wait(namespace, pid, timeout_ms=30000):
    """Wait on this exact process, retaining its exit status across PID reuse."""
    import _winapi

    # SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION
    handle = _winapi.OpenProcess(0x00100000 | 0x1000, False, pid)
    try:
        if not request_close(namespace, pid):
            raise OSError("Worker close event unavailable")
        if _winapi.WaitForSingleObject(handle, timeout_ms) != _winapi.WAIT_OBJECT_0:
            raise TimeoutError("Close pending. Check idalib_status before reopening.")
        return _winapi.GetExitCodeProcess(handle)
    finally:
        _winapi.CloseHandle(handle)
