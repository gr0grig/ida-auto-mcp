"""Run pytest on an isolated Windows desktop. Requires pywin32 and IDA_GUI.

The test subprocess and its IDA children inherit the desktop. Never switch
the interactive desktop or silently fall back to it if creation fails.
"""

import os
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path


def main(args):
    import msvcrt
    import win32con
    import win32event
    import win32process
    import win32service

    if os.getenv("IDA_HEADLESS") == "1" or not Path(os.getenv("IDA_GUI", "")).is_file():
        raise SystemExit("Set IDA_GUI to ida.exe and unset IDA_HEADLESS first.")
    name = "IdaMcpTests" + uuid.uuid4().hex
    desktop = win32service.CreateDesktop(name, 0, win32con.GENERIC_ALL, None)
    try:
        startup = win32process.STARTUPINFO()
        startup.lpDesktop = name
        command = [sys.executable, "-B", "-u", "-m", "pytest", *args]
        with tempfile.TemporaryFile() as output, open(os.devnull, "rb") as empty:
            for stream in (empty, output):
                os.set_inheritable(stream.fileno(), True)
            startup.dwFlags = win32con.STARTF_USESTDHANDLES
            startup.hStdInput = msvcrt.get_osfhandle(empty.fileno())
            startup.hStdOutput = startup.hStdError = msvcrt.get_osfhandle(output.fileno())
            proc, thread, _, _ = win32process.CreateProcess(
                None,
                subprocess.list2cmdline(command),
                None,
                None,
                True,
                win32con.CREATE_NO_WINDOW,
                dict(os.environ, MCP_TEST_DESKTOP=name, PYTHONIOENCODING="utf-8"),
                None,
                startup,
            )
            try:
                win32event.WaitForSingleObject(proc, win32event.INFINITE)
                output.seek(0)
                print(output.read().decode("utf-8", "replace"), end="")
                return win32process.GetExitCodeProcess(proc)
            finally:
                thread.Close()
                proc.Close()
    finally:
        desktop.CloseDesktop()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
