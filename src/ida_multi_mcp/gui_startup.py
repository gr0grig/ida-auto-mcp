"""Handshake for the first packed IDB opened by an MCP-owned GUI child."""

import json
import os
from pathlib import Path
import time

from .identity import EMPTY_SNAPSHOT_EXIT, read_input_fingerprint, snapshot_stamp

OPEN_ENV = "IDA_AUTO_MCP_GUI_STARTUP"


def launch_request(path, stamp, deadline):
    return json.dumps([os.getpid(), str(path), stamp, deadline])


def _matches(request, path):
    try:
        parent, expected, stamp, deadline = json.loads(request)
        return (
            parent == os.getppid()
            and time.monotonic() < deadline
            and path.is_absolute()
            and path.suffix.lower() in (".i64", ".idb")
            and path == Path(expected)
            and tuple(stamp) == snapshot_stamp(path)
        )
    except (OSError, ValueError, TypeError):
        return False


def _empty_root(path):
    import ida_dbg
    import ida_loader
    import ida_nalt
    import ida_netnode

    return (
        Path(ida_loader.get_path(ida_loader.PATH_TYPE_IDB) or "") == path
        and not ida_dbg.is_debugger_on()
        and not ida_loader.is_database_flag(ida_loader.DBFL_TEMP)
        and not ida_nalt.get_root_filename()
        and not ida_nalt.get_input_file_path()
        and not read_input_fingerprint()
        and not ida_netnode.netnode.exist("Root Node")
    )


def defer_empty_open(request, plugin):
    """Never start an HTTP server or write caches for a failed managed load."""
    import ida_kernwin
    import ida_loader

    path = Path(ida_loader.get_path(ida_loader.PATH_TYPE_IDB) or "")
    if not _matches(request, path) or not _empty_root(path):
        return False

    # A late UI callback cannot act on another IDB, even after a switch back
    # to the same path. closebase invalidates the ticket.
    ticket = plugin.startup_ticket = object()

    def check_again():
        if plugin.startup_ticket is not ticket or plugin.mcp_server is not None:
            return False
        plugin.startup_ticket = None
        if not _matches(request, path) or not _empty_root(path):
            plugin.start_server()
            return False
        from .ida_mcp.api_core import _discard_target, _exit_process

        try:
            if _discard_target(str(path), os.getpid()) == tuple(json.loads(request)[2]):
                print("[ida-auto-mcp] Missing IDB root on startup. Leaving without saving.")
                _exit_process(True, EMPTY_SNAPSHOT_EXIT)
        except Exception as exc:
            # The file may have been replaced between the stat and open.
            print(f"[ida-auto-mcp] Cannot verify discard on startup: {exc}")
        # A failed discard must leave the session available for diagnosis.
        plugin.start_server()
        return False

    if ida_kernwin.execute_ui_requests([check_again]):
        return True
    plugin.startup_ticket = None
    return False
