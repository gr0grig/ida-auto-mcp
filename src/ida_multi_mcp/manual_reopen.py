"""One-shot Windows GUI handoff for a verified, untouched empty IDB load.

The helper runs in an isolated Python interpreter. It cannot reopen the IDB
unless the original process exits with the specific recovery status.
"""

import ctypes
import os
from pathlib import Path
import subprocess
import sys
import time

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ida_multi_mcp.identity import EMPTY_SNAPSHOT_BACKOFF, snapshot_stamp

REOPEN_ENV = "IDA_AUTO_MCP_MANUAL_REOPEN"
REOPEN_EXIT = 75


def _desktop():
    from ctypes import wintypes

    user = ctypes.WinDLL("user32", use_last_error=True)
    user.GetThreadDesktop.restype = wintypes.HANDLE
    handle = user.GetThreadDesktop(ctypes.windll.kernel32.GetCurrentThreadId())
    name = ctypes.create_unicode_buffer(256)
    size = wintypes.DWORD()
    if (
        not handle
        or not user.GetUserObjectInformationW(
            wintypes.HANDLE(handle), 2, name, ctypes.sizeof(name), ctypes.byref(size)
        )
        or not name.value
    ):
        raise OSError("Unknown desktop")
    return name.value


def _startup(desktop):
    info = subprocess.STARTUPINFO()
    info.lpDesktop = desktop
    return info


def _can_reopen(path, stamp):
    return snapshot_stamp(path) == stamp and not any(
        path.with_suffix(ext).exists() for ext in (".id0", ".id1", ".id2", ".nam", ".til")
    )


def _wait_and_reopen(parent, desktop, exe, path, stamp):
    import _winapi

    if os.getppid() != parent or desktop != _desktop() or snapshot_stamp(path) != stamp:
        return
    # Hold the original Windows process object, even if its PID gets reused.
    handle = _winapi.OpenProcess(_winapi.SYNCHRONIZE | 0x1000, False, parent)
    try:
        sys.stdout.buffer.write(b"1")
        sys.stdout.buffer.flush()
        if _winapi.WaitForSingleObject(handle, 60000) != _winapi.WAIT_OBJECT_0:
            return
        if _winapi.GetExitCodeProcess(handle) != REOPEN_EXIT:
            return
    finally:
        _winapi.CloseHandle(handle)

    time.sleep(EMPTY_SNAPSHOT_BACKOFF)
    if _can_reopen(path, stamp):
        # Never replay startup scripts or other switches from the old process.
        subprocess.Popen(
            [str(exe), str(path)],
            cwd=exe.parent,
            startupinfo=_startup(desktop),
            env=dict(os.environ, IDADIR=str(exe.parent), **{REOPEN_ENV: "1"}),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )


def prepare(path, stamp):
    """Wait for a positive acknowledgement before requesting a discard."""
    import _winapi
    import msvcrt

    exe = Path(sys.executable)
    if exe.name.lower() not in ("ida.exe", "ida64.exe") or not exe.is_file():
        raise ValueError("Not a GUI executable")
    desktop = _desktop()
    child = subprocess.Popen(
        [
            str(Path(sys.base_prefix) / "python.exe"),
            "-I",
            "-S",
            "-B",
            str(Path(__file__).resolve()),
            str(os.getpid()),
            desktop,
            str(exe),
            str(path),
            *map(str, stamp),
        ],
        cwd=exe.parent,
        startupinfo=_startup(desktop),
        creationflags=subprocess.CREATE_NO_WINDOW,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    try:
        with child.stdout as pipe:
            handle = msvcrt.get_osfhandle(pipe.fileno())
            until = time.monotonic() + 2
            while child.poll() is None and time.monotonic() < until:
                if _winapi.PeekNamedPipe(handle, 0)[0] and pipe.read(1) == b"1":
                    return child
                time.sleep(0.01)
        raise RuntimeError("GUI reopen helper did not confirm startup")
    except BaseException:
        child.kill()
        child.wait()
        raise


if __name__ == "__main__":
    _wait_and_reopen(
        int(sys.argv[1]), sys.argv[2], Path(sys.argv[3]), Path(sys.argv[4]), tuple(map(int, sys.argv[5:]))
    )
