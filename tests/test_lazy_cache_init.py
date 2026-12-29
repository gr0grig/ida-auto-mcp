"""Pure tests for lazy cache initialization in ida_mcp api_core/api_modify."""

from __future__ import annotations

import importlib
import sys
import types
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest


REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src"
IDA_MCP_ROOT = SRC_ROOT / "ida_auto_mcp" / "ida_mcp"


class _FakeString:
    def __init__(self, ea: int, text: str):
        self.ea = ea
        self._text = text

    def __str__(self) -> str:
        return self._text


@pytest.fixture
def ida_mcp_modules(monkeypatch):
    """Load api_core/api_modify with IDA modules stubbed out."""
    import ida_auto_mcp

    # Remove any prior imports so this fixture gets a clean module state.
    for name in list(sys.modules):
        if name == "ida_auto_mcp.ida_mcp" or name.startswith("ida_auto_mcp.ida_mcp."):
            sys.modules.pop(name, None)

    pkg = types.ModuleType("ida_auto_mcp.ida_mcp")
    pkg.__path__ = [str(IDA_MCP_ROOT)]
    monkeypatch.setitem(sys.modules, "ida_auto_mcp.ida_mcp", pkg)
    monkeypatch.setattr(ida_auto_mcp, "ida_mcp", pkg, raising=False)

    ida_module_names = [
        "ida_auto",
        "ida_funcs",
        "ida_hexrays",
        "ida_ida",
        "ida_loader",
        "ida_kernwin",
        "ida_lines",
        "idaapi",
        "idautils",
        "ida_nalt",
        "ida_netnode",
        "ida_typeinf",
        "ida_segment",
        "idc",
        "ida_bytes",
        "ida_dirtree",
        "ida_frame",
        "ida_ua",
    ]
    for name in ida_module_names:
        monkeypatch.setitem(sys.modules, name, MagicMock())

    rpc = types.ModuleType("ida_auto_mcp.ida_mcp.rpc")
    rpc.tool = lambda func: func
    rpc.unsafe = lambda func: func
    monkeypatch.setitem(sys.modules, "ida_auto_mcp.ida_mcp.rpc", rpc)

    sync = types.ModuleType("ida_auto_mcp.ida_mcp.sync")

    class IDAError(Exception):
        pass

    sync.IDAError = IDAError
    sync.IDASyncError = type('IDASyncError', (Exception,), {})
    sync.CancelledError = type('CancelledError', (Exception,), {})
    sync.idasync = lambda func: func
    sync.guard_records = lambda func: func
    sync.tool_timeout = lambda seconds: (lambda func: setattr(func, "__ida_mcp_timeout_sec__", seconds) or func)
    monkeypatch.setitem(sys.modules, "ida_auto_mcp.ida_mcp.sync", sync)

    utils = types.ModuleType("ida_auto_mcp.ida_mcp.utils")
    utils.Metadata = dict
    utils.Function = dict
    utils.ConvertedNumber = dict
    utils.Global = dict
    utils.Import = dict
    utils.String = dict
    utils.Segment = dict
    utils.Page = dict
    utils.NumberConversion = dict
    utils.ListQuery = dict
    utils.CommentOp = dict
    utils.CommentAppendOp = dict
    utils.AsmPatchOp = dict
    utils.DefineOp = dict
    utils.UndefineOp = dict
    utils.FunctionRename = dict
    utils.GlobalRename = dict
    utils.LocalRename = dict
    utils.StackRename = dict
    utils.RenameBatch = dict
    utils.get_image_size = lambda *_args, **_kwargs: 0
    utils.parse_address = lambda value: int(value, 0) if isinstance(value, str) and value else value
    utils.resolve_function_name = lambda name: -1
    utils.normalize_list_input = lambda value, max_items=500: value
    utils.normalize_dict_list = (
        lambda value, str_to_dict=None, max_items=500:
        value if isinstance(value, list) else [value if not isinstance(value, str) else str_to_dict(value)]
    )
    utils.get_function = lambda addr: {"addr": hex(addr), "name": f"sub_{addr:x}", "size": "0x40"}
    utils.paginate = lambda data, offset, count: {
        "data": data[offset:] if count == 0 else data[offset:offset + count],
        "next_offset": None,
    }
    utils.pattern_filter = lambda data, _pattern, _field: data
    utils.decompile_checked = lambda _ea: None
    utils.local_id = MagicMock()
    utils.has_subscript_in_name = MagicMock(return_value=False)
    utils.refresh_decompiler_ctext = lambda _ea: None
    monkeypatch.setitem(sys.modules, "ida_auto_mcp.ida_mcp.utils", utils)

    api_core = importlib.import_module("ida_auto_mcp.ida_mcp.api_core")
    api_modify = importlib.import_module("ida_auto_mcp.ida_mcp.api_modify")
    return api_core, api_modify


@pytest.fixture
def exit_session(ida_mcp_modules, monkeypatch, tmp_path):
    from concurrent.futures import Future

    core, _ = ida_mcp_modules
    rpc = sys.modules["ida_auto_mcp.ida_mcp.rpc"]
    server = object()
    rpc.MCP_SERVER = SimpleNamespace(_http_server=server)
    dbg, pro = MagicMock(), MagicMock()
    monkeypatch.setitem(sys.modules, "ida_dbg", dbg)
    monkeypatch.setitem(sys.modules, "ida_pro", pro)
    dbg.is_debugger_on.return_value = False
    core.ida_kernwin.is_idaq.return_value = True
    core.ida_loader.is_database_flag.return_value = False
    path = str(tmp_path / "test.i64")
    core.ida_loader.get_path.return_value = path
    core.ida_nalt.get_root_filename.return_value = "test.exe"
    core.ida_nalt.retrieve_input_file_sha256.return_value = bytes.fromhex("bc"*32)
    core.ida_nalt.retrieve_input_file_md5.return_value = None
    return core, server, path, Future(), dbg, pro


@pytest.mark.parametrize("reason", ["save_false", "save_exception", "temporary", "debugger", "headless"])
def test_refused_exit_does_not_queue_ui_request(exit_session, reason):
    core, server, path, reply, dbg, pro = exit_session
    if reason == "save_exception":
        core.ida_loader.save_database.side_effect = OSError("disk full")
    core.ida_loader.save_database.return_value = reason != "save_false"
    core.ida_loader.is_database_flag.return_value = reason == "temporary"
    core.ida_kernwin.is_idaq.return_value = reason != "headless"
    dbg.is_debugger_on.return_value = reason == "debugger"
    with pytest.raises(core.IDAError):
        core._save_and_schedule_exit(path, server, reply)
    core.ida_kernwin.execute_ui_requests.assert_not_called()
    pro.qexit.assert_not_called()


@pytest.mark.parametrize("change", ["cancel", "switch", "reopen", "debugger", "lost_root", "other_digest", "none"])
def test_exit_rechecks_session_after_save(exit_session, change):
    core, server, path, reply, dbg, pro = exit_session
    result = core._save_and_schedule_exit(path, server, reply)
    assert result["ok"] and result["close_scheduled"]
    core.ida_loader.save_database.assert_called_once_with(None, 0)
    callback, = core.ida_kernwin.execute_ui_requests.call_args.args[0]
    assert callback() is True
    pro.qexit.assert_not_called()
    if change == "switch":
        core.ida_loader.get_path.return_value = path + ".other"
    if change == "lost_root":
        core.ida_nalt.get_root_filename.return_value = None
    if change == "other_digest":
        core.ida_nalt.retrieve_input_file_sha256.return_value = bytes.fromhex("cd"*32)
    if change == "reopen":
        sys.modules["ida_auto_mcp.ida_mcp.rpc"].MCP_SERVER._http_server = object()
    dbg.is_debugger_on.return_value = change == "debugger"
    if change == "cancel":
        reply.cancel()
    else:
        reply.set_result(None)
    assert callback() is False
    if change == "none":
        pro.qexit.assert_called_once_with(0)
    else:
        pro.qexit.assert_not_called()


@pytest.mark.parametrize("change", ["cancel", "switch", "debugger", "modal", "none"])
def test_paused_exit_after_reply(exit_session, monkeypatch, change):
    core, server, path, reply, dbg, pro = exit_session
    core.ida_auto.is_auto_enabled.return_value = False
    sdk = MagicMock()
    monkeypatch.setattr(core.compat, "SDK", sdk, raising=False)
    sdk.qt_widgets.return_value.QApplication.activeModalWidget.return_value = object() if change == "modal" else None
    assert core._save_and_schedule_exit(path, server, reply)["close_scheduled"]
    core.ida_loader.save_database.assert_called_once_with(None, 0)
    core.ida_kernwin.execute_ui_requests.assert_not_called()
    core.ida_kernwin.execute_sync.assert_not_called()
    if change == "cancel":
        reply.cancel()
        core.ida_kernwin.execute_sync.assert_not_called()
    else:
        reply.set_result(None)
        pro.qexit.assert_not_called()
        callback, flags = core.ida_kernwin.execute_sync.call_args.args
        assert flags == core.ida_kernwin.MFF_READ | core.ida_kernwin.MFF_NOWAIT
        if change == "switch":
            core.ida_loader.get_path.return_value = path + ".other"
        dbg.is_debugger_on.return_value = change == "debugger"
        assert callback() == 0
    core.ida_auto.enable_auto.assert_not_called()
    if change == "none":
        pro.qexit.assert_called_once_with(0)
    else:
        pro.qexit.assert_not_called()


class TestApiCoreLazyCaches:
    def test_list_funcs_builds_cache_once(self, ida_mcp_modules):
        api_core, _ = ida_mcp_modules
        api_core._funcs_cache = None
        api_core.idautils.Functions.return_value = [0x1000, 0x2000]

        first = api_core.list_funcs({"offset": 0, "count": 50, "filter": ""})
        second = api_core.list_funcs({"offset": 0, "count": 50, "filter": ""})

        assert api_core.idautils.Functions.call_count == 1
        assert first == second
        assert [item["name"] for item in first[0]["data"]] == ["sub_1000", "sub_2000"]

    def test_early_queries_do_not_freeze_startup_metadata(self, ida_mcp_modules):
        core, _ = ida_mcp_modules
        core.reset_caches()
        core.ida_auto.auto_is_ok.return_value = False
        core.idautils.Functions.return_value = []
        core.idautils.Names.return_value = [(0x1000, "one_value")]
        core.idaapi.get_func.return_value = None
        core.idautils.Strings.return_value = []
        assert core.func_query({"count": 10})[0]["data"] == []
        assert core._get_globals_cache()[0]["addr"] == "0x1000"
        assert core._get_strings_cache() == []
        assert core._funcs_query_cache is None

        core.ida_auto.auto_is_ok.return_value = True
        core.idautils.Functions.return_value = [0x1000]
        core.idaapi.get_func.return_value = object()
        assert core.func_query({"count": 10})[0]["data"][0]["addr"] == "0x1000"
        assert core._get_globals_cache() == []
        core._get_strings_cache()
        assert core.idautils.Strings.call_count == 2
        core.list_funcs({"count": 10})
        assert core.idautils.Functions.call_count == 2

    def test_generation_invalidates_query_without_a_hook(self, ida_mcp_modules):
        core, _ = ida_mcp_modules
        core.ida_ida.inf_get_database_change_count.return_value = 41
        core.idautils.Functions.return_value = [0x1000]
        assert core._get_funcs_query_cache()[0]["addr"] == "0x1000"
        core.idautils.Functions.return_value = [0x2000]
        assert core._get_funcs_query_cache()[0]["addr"] == "0x1000"
        core.ida_ida.inf_get_database_change_count.return_value = 42
        assert core._get_funcs_query_cache()[0]["addr"] == "0x2000"
        assert core.idautils.Functions.call_count == 2

    def test_list_globals_builds_cache_once(self, ida_mcp_modules):
        api_core, _ = ida_mcp_modules
        api_core._globals_cache = None
        api_core.idautils.Names.return_value = [
            (0x1000, "sub_1000"),
            (0x2000, "g_data"),
            (0x3000, None),
        ]
        api_core.idaapi.get_func.side_effect = lambda ea: object() if ea == 0x1000 else None

        first = api_core.list_globals({"offset": 0, "count": 50, "filter": ""})
        second = api_core.list_globals({"offset": 0, "count": 50, "filter": ""})

        assert api_core.idautils.Names.call_count == 1
        assert first == second
        assert first[0]["data"] == [{"addr": "0x2000", "name": "g_data"}]

    def test_refresh_caches_rebuilds_all_caches(self, ida_mcp_modules):
        api_core, _ = ida_mcp_modules
        api_core._strings_cache = [("stale", "value")]
        api_core._funcs_cache = [{"addr": "0xdead", "name": "stale_func"}]
        api_core._globals_cache = [{"addr": "0xbeef", "name": "stale_global"}]

        api_core.idautils.Strings.return_value = [
            _FakeString(0x10, "a"),
            _FakeString(0x20, "b"),
        ]
        api_core.idautils.Functions.return_value = [0x1000]
        api_core.idautils.Names.return_value = [(0x2000, "g_value")]
        api_core.idaapi.get_func.return_value = None

        result = api_core.refresh_caches()

        assert result["strings"] == 2
        assert result["functions"] == 1
        assert result["globals"] == 1
        assert result["time_ms"] >= 0

    def test_refresh_caches_has_extended_timeout(self, ida_mcp_modules):
        api_core, _ = ida_mcp_modules

        assert getattr(api_core.refresh_caches, "__ida_mcp_timeout_sec__", None) == 120.0

    def test_func_query_builds_cache_once(self, ida_mcp_modules):
        api_core, _ = ida_mcp_modules
        api_core._funcs_cache = None
        api_core._funcs_query_cache = None
        api_core.idautils.Functions.return_value = [0x1000, 0x2000]
        api_core.ida_nalt.get_tinfo.return_value = False

        first = api_core.func_query({"offset": 0, "count": 50})
        second = api_core.func_query({"offset": 0, "count": 50})

        # Functions() iterated once (via the funcs cache); second call reuses it.
        assert api_core.idautils.Functions.call_count == 1
        assert first == second
        assert first[0]["data"][0]["addr"] == "0x1000"
        # size_int is stripped from output; has_type is resolved per-row.
        assert "size_int" not in first[0]["data"][0]
        assert first[0]["data"][0]["has_type"] is False

    def test_func_query_does_not_scan_types_when_unfiltered(self, ida_mcp_modules):
        """has_type must be resolved only for returned rows, not all functions."""
        api_core, _ = ida_mcp_modules
        api_core._funcs_cache = None
        api_core._funcs_query_cache = None
        api_core.idautils.Functions.return_value = list(range(0x1000, 0x1000 + 100))
        api_core.ida_nalt.get_tinfo.reset_mock()
        api_core.ida_nalt.get_tinfo.return_value = False

        api_core.func_query({"offset": 0, "count": 5})

        # Only the 5 returned rows get a get_tinfo call, not all 100 functions.
        assert api_core.ida_nalt.get_tinfo.call_count == 5

    def test_func_query_cache_invalidated_with_funcs_cache(self, ida_mcp_modules):
        api_core, _ = ida_mcp_modules
        api_core._funcs_query_cache = [{"addr": "0xdead", "name": "x",
                                        "size": "0x1", "size_int": 1}]
        api_core.invalidate_funcs_cache()
        assert api_core._funcs_query_cache is None

    def test_func_query_sort_does_not_mutate_cache(self, ida_mcp_modules):
        api_core, _ = ida_mcp_modules
        api_core._funcs_cache = None
        api_core._funcs_query_cache = None
        api_core.idautils.Functions.return_value = [0x2000, 0x1000]
        api_core.ida_nalt.get_tinfo.return_value = False

        api_core.func_query({"sort_by": "addr"})
        # Cache must remain in original Functions() order, not sorted order.
        assert [r["addr"] for r in api_core._funcs_query_cache] == ["0x2000", "0x1000"]


class TestApiModifyCacheInvalidation:
    def test_invalid_rename_returns_error_and_continues_silently(self, ida_mcp_modules):
        _, api_modify = ida_mcp_modules
        api = api_modify.idaapi
        api.SN_CHECK = 0
        api.SN_NOWARN = 256
        api.set_name.side_effect = [False, True]
        api.validate_name.return_value = "call_lambda_"
        result = api_modify.rename({"func": [
            {"addr": "0x1000", "name": "call<lambda>"},
            {"addr": "0x1010", "name": "valid_name"},
        ]})["func"]
        assert [row["ok"] for row in result] == [False, True]
        assert "call_lambda_" in result[0]["error"]
        assert [call.args for call in api.set_name.call_args_list] == [
            (0x1000, "call<lambda>", 256), (0x1010, "valid_name", 256)]

    def test_rename_invalidates_relevant_caches(self, ida_mcp_modules):
        _, api_modify = ida_mcp_modules
        api_modify.invalidate_funcs_cache = MagicMock()
        api_modify.invalidate_globals_cache = MagicMock()
        api_modify.parse_address = lambda _value: 0x1000
        api_modify.refresh_decompiler_ctext = MagicMock()
        api_modify.idaapi.SN_CHECK = 0
        api_modify.idaapi.BADADDR = -1
        api_modify.idaapi.get_flags.return_value = 0
        api_modify.idaapi.has_user_name.return_value = True
        api_modify.idaapi.set_name.return_value = True
        api_modify.idaapi.get_func.return_value = SimpleNamespace(start_ea=0x1000)
        api_modify.idaapi.get_name_ea.return_value = 0x2000
        api_modify.ida_bytes.get_item_head.return_value = 0x2000
        api_modify.ida_bytes.is_code.return_value = False

        result = api_modify.rename(
            {
                "func": {"addr": "0x1000", "name": "main"},
                "data": {"old": "g_old", "new": "g_new"},
            }
        )

        assert result["func"][0]["ok"] is True
        assert result["data"][0]["ok"] is True
        api_modify.invalidate_funcs_cache.assert_called_once()
        api_modify.invalidate_globals_cache.assert_called_once()

    def test_define_func_invalidates_caches_on_success(self, ida_mcp_modules):
        _, api_modify = ida_mcp_modules
        api_modify.invalidate_funcs_cache = MagicMock()
        api_modify.invalidate_globals_cache = MagicMock()
        api_modify.idaapi.BADADDR = -1
        api_modify.idaapi.is_loaded.return_value = True
        api_modify.parse_address = lambda value: -1 if value == "" else int(value, 0)
        api_modify.idaapi.get_func.side_effect = [
            None,
            SimpleNamespace(start_ea=0x1000, end_ea=0x1010),
        ]
        api_modify.ida_funcs.add_func.return_value = True

        result = api_modify.define_func({"addr": "0x1000"})

        assert result[0]["start"] == "0x1000"
        assert result[0]["end"] == "0x1010"
        api_modify.invalidate_funcs_cache.assert_called_once()
        api_modify.invalidate_globals_cache.assert_called_once()


def test_only_dismiss_current_known_warning(ida_mcp_modules, monkeypatch):
    core, _ = ida_mcp_modules
    app, dialog, label, ok, cancel = (MagicMock() for _ in range(5))
    widgets = MagicMock()
    widgets.QApplication.instance.return_value = app
    monkeypatch.setitem(sys.modules, "PySide6", types.SimpleNamespace(QtWidgets=widgets))
    app.topLevelWidgets.return_value = [dialog]
    app.activeModalWidget.return_value = dialog
    dialog.windowTitle.return_value = "Warning"
    label.text.return_value = "Decompilation failure:\ninvalid argument"
    ok.text.return_value, cancel.text.return_value = "OK", "Cancel"
    buttons = [ok]
    dialog.findChildren.side_effect = lambda cls: [label] if cls == widgets.QLabel else buttons
    row, = core._modal_dialogs("")["dialogs"]
    assert row["dismissible"]
    buttons.append(cancel)
    assert "error" in core._modal_dialogs(row["token"])
    buttons.pop()
    label.text.return_value = "Error: bad call add_dref(from=409458, to=40CE9C): no defined item at 'from'"
    assert core._modal_dialogs("")["dialogs"][0]["dismissible"]
    assert "error" in core._modal_dialogs(row["token"])
    label.text.return_value = "Internal error 51552 has occurred and further decompilation is impossible."
    internal, = core._modal_dialogs("")["dialogs"]
    assert not internal["dismissible"]
    assert "error" in core._modal_dialogs(internal["token"])
    ok.click.assert_not_called()
    label.text.return_value = "Overwrite database?"
    assert not core._modal_dialogs("")["dialogs"][0]["dismissible"]
    assert "error" in core._modal_dialogs(row["token"])
    ok.click.assert_not_called()
    label.text.return_value = "Decompilation failure:\ninvalid argument"
    assert core._modal_dialogs(row["token"], lambda: False)["dismissal"] == "not_started"
    ok.click.assert_not_called()
    assert core._modal_dialogs(row["token"])["dismissed"] == row["token"]
    ok.click.assert_called_once()
    cancel.click.assert_not_called()


def test_discard_after_reply_only(exit_session):
    import os
    from pathlib import Path
    core,server,path,reply,dbg,pro=exit_session
    Path(path).write_bytes(b"IDA2")
    flags=set()
    core.ida_loader.is_database_flag.side_effect=flags.__contains__
    core.ida_loader.set_database_flag.side_effect=lambda flag,on=True: flags.add(flag) if on else flags.discard(flag)
    r=core._save_and_schedule_exit(path,server,reply,False,os.getpid())
    assert r["mode"]=="discard"
    core.ida_loader.save_database.assert_not_called()
    callback,=core.ida_kernwin.execute_ui_requests.call_args.args[0]
    assert callback() and not flags
    reply.set_result(None)
    pro.qexit.side_effect=lambda code: flags.remove(core.ida_loader.DBFL_KILL)
    assert not callback() and not flags
    pro.qexit.assert_called_once_with(0)

@pytest.mark.parametrize("missing", ["module", "digest"])
def test_missing_metadata_blocks_gui_close_before_save(exit_session, missing):
    core, server, path, reply, dbg, pro = exit_session
    if missing=="module":
        core.ida_nalt.get_root_filename.return_value = None
    else:
        core.ida_nalt.retrieve_input_file_sha256.return_value = None
    with pytest.raises(core.IDAError,match="Saving was blocked"):
        core._save_and_schedule_exit(path,server,reply)
    core.ida_loader.save_database.assert_not_called()
    core.ida_kernwin.execute_ui_requests.assert_not_called()
    pro.qexit.assert_not_called()


@pytest.mark.parametrize("stage", ["rejected", "expired", "late", "in_progress", "success"])
def test_dialog_timeout_claim(ida_mcp_modules, monkeypatch, stage):
    core, _ = ida_mcp_modules
    now = [0.0]
    queued = []
    clicked = []
    monkeypatch.setattr(core, "time", SimpleNamespace(monotonic=lambda: now[0]))
    core.ida_kernwin.is_idaq.return_value = True

    def inspect(token, claim):
        if stage == "expired":
            now[0] = 2.1
        if claim():
            clicked.append(token)
            return {"dismissed": token}
        return {"error": "expired", "dismissal": "not_started"}

    def queue(items):
        queued.extend(items)
        if stage == "rejected":
            return False
        if stage == "late":
            now[0] = 2.1
        elif stage == "in_progress":
            # The dispatcher may still be inside a synchronous button handler.
            import threading
            thread = threading.Thread(target=items[0])
            thread.start()
            assert entered.wait(1)
            now[0] = 2.1
            threads.append(thread)
        else:
            items[0]()
        return True

    import threading
    entered, finish = threading.Event(), threading.Event()
    threads = []

    def dispatch(token, claim):
        result = inspect(token, claim)
        if stage == "in_progress":
            entered.set()
            finish.wait(3)
        return result

    monkeypatch.setattr(core, "_modal_dialogs", dispatch)
    core.ida_kernwin.execute_ui_requests.side_effect = queue
    try:
        result = core.instance_dialogs("token")
    finally:
        finish.set()
        for thread in threads:
            thread.join(2)
    if stage == "success":
        assert result == {"dismissed": "token"}
    elif stage == "in_progress":
        assert result["dismissal"] == "unconfirmed"
    else:
        assert result["dismissal"] == "not_started"
        now[0] = 0.1
        if stage in ("late", "rejected"):
            queued[0]()
    assert clicked == (["token"] if stage in ("success", "in_progress") else [])
