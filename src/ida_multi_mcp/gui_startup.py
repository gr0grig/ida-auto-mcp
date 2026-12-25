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


def _revision():
    import ida_ida
    import ida_undo

    return (
        ida_ida.inf_get_database_change_count(),
        ida_undo.get_undo_action_label(),
        ida_undo.get_redo_action_label(),
    )


def _fresh_work_files(path, since):
    # A recovered .id0 can contain pre-existing unsaved work. Never discard it.
    def fresh(file):
        stat = file.stat()
        return getattr(stat, "st_birthtime_ns", stat.st_ctime_ns) >= since

    if not fresh(path.with_suffix(".id0")):
        return False
    return all(
        not file.exists() or fresh(file)
        for file in (path.with_suffix(ext) for ext in (".id1", ".id2", ".nam", ".til"))
    )


def _watch_edits(plugin, ticket):
    import ida_idp

    # Some edits do not increment the kernel counter immediately. Also
    # invalidate on edit-then-undo. Only install hooks during the short
    # interval before the first UI callback.
    def dirty(self, *args):
        if plugin.startup_ticket is ticket:
            ticket["edited"] = True
        return 0

    events = (
        "savebase changing_ti changing_op_ti changing_op_type renamed byte_patched "
        "changing_cmt changing_range_cmt extra_cmt_changed item_color_changed "
        "callee_addr_changed bookmark_changed local_types_changed frame_udm_changed "
        "make_code make_data destroyed_items func_added func_updated func_deleted "
        "segm_added segm_deleted segm_moved dirtree_move dirtree_link"
    )
    watch = type("StartupEdits", (ida_idp.IDB_Hooks,), dict.fromkeys(events.split(), dirty))()
    if not watch.hook():
        raise RuntimeError("Cannot watch IDB edits")
    return watch


def defer_manual_open(plugin, since):
    """Consider only the load just observed from its first UI notification."""
    import ida_kernwin
    import ida_loader

    if not since or os.name != "nt" or ida_kernwin.cvar.batch or plugin.mcp_server is not None:
        return False
    path = Path(ida_loader.get_path(ida_loader.PATH_TYPE_IDB) or "")
    if (
        not path.is_absolute()
        or path.suffix.lower() not in (".idb", ".i64")
        or str(path).startswith("\\\\")
        or not _empty_root(path)
    ):
        return False
    from .ida_mcp.api_core import _discard_target, _exit_process
    from .manual_reopen import REOPEN_EXIT, prepare

    if not _fresh_work_files(path, since):
        return False
    stamp = _discard_target(str(path), os.getpid())
    revision = _revision()
    if revision[1] or revision[2]:
        return False
    deadline = time.monotonic() + 10
    ticket = {"edited": False}
    watch = _watch_edits(plugin, ticket)
    plugin.startup_ticket = ticket
    plugin.edit_watch = watch

    def safe():
        return (
            plugin.startup_ticket is ticket
            and not ticket["edited"]
            and plugin.mcp_server is None
            and time.monotonic() < deadline
            and _revision() == revision
            and _empty_root(path)
            and _fresh_work_files(path, since)
            and _discard_target(str(path), os.getpid()) == stamp
        )

    def check_again():
        if plugin.startup_ticket is not ticket:
            return False
        helper = None
        try:
            if safe():
                helper = prepare(path, stamp)
                if safe():
                    print("[ida-auto-mcp] Reopening untouched GUI database after an empty root load.")
                    _exit_process(True, REOPEN_EXIT)
        except Exception as exc:
            print(f"[ida-auto-mcp] Leaving GUI session open: {exc}")
        finally:
            if helper is not None and helper.poll() is None:
                helper.kill()
                helper.wait()
            if plugin.startup_ticket is ticket:
                plugin.clear_startup()
                if plugin.mcp_server is None:
                    plugin.start_server()
        return False

    if ida_kernwin.execute_ui_requests([check_again]):
        return True
    plugin.clear_startup()
    return False
