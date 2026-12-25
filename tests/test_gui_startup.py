"""Managed GUI recovery must never discard an unrelated or usable database."""

import json
import os
from pathlib import Path
import sys
import time
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from ida_multi_mcp import gui_startup as startup
from ida_multi_mcp.identity import EMPTY_SNAPSHOT_EXIT, snapshot_stamp
from ida_multi_mcp.tools import database as db


@pytest.mark.parametrize("reason", ["parent", "file", "stamp", "timeout", "malformed"])
def test_launch_scope(tmp_path, monkeypatch, reason):
    path = tmp_path / "copy.i64"
    path.write_bytes(b"IDA2")
    token = startup.launch_request(path, snapshot_stamp(path), time.monotonic() + 30)
    monkeypatch.setattr(os, "getppid", os.getpid)
    assert startup._matches(token, path)
    if reason == "parent":
        monkeypatch.setattr(os, "getppid", lambda: 0)
    elif reason == "file":
        path = tmp_path / "other.i64"
    elif reason == "stamp":
        path.write_bytes(b"IDA2replacement")
    elif reason == "timeout":
        token = startup.launch_request(path, snapshot_stamp(path), time.monotonic() - 1)
    else:
        token = "invalid"
    assert not startup._matches(token, path)


@pytest.mark.parametrize("guard", ["debugger", "temp", "module", "input", "digest", "root", "path", "empty"])
def test_only_completely_missing_root_qualifies(tmp_path, monkeypatch, guard):
    path = tmp_path / "data.i64"
    monkeypatch.setitem(sys.modules, "ida_dbg", SimpleNamespace(is_debugger_on=lambda: guard == "debugger"))
    monkeypatch.setitem(
        sys.modules,
        "ida_loader",
        SimpleNamespace(
            get_path=lambda _: str(path) if guard != "path" else "other.i64",
            is_database_flag=lambda _: guard == "temp",
            DBFL_TEMP=4,
            PATH_TYPE_IDB=1,
        ),
    )
    monkeypatch.setitem(
        sys.modules,
        "ida_nalt",
        SimpleNamespace(
            get_input_file_path=lambda: "file" if guard == "input" else None,
            get_root_filename=lambda: "name" if guard == "module" else None,
        ),
    )
    monkeypatch.setitem(
        sys.modules,
        "ida_netnode",
        SimpleNamespace(netnode=SimpleNamespace(exist=lambda name: name == "Root Node" and guard == "root")),
    )
    monkeypatch.setattr(startup, "read_input_fingerprint", lambda: guard == "digest")
    assert startup._empty_root(path) == (guard == "empty")


@pytest.mark.parametrize("event", ["late", "switched", "timeout", "server", "empty", "unreadable"])
def test_deferred_recheck(monkeypatch, tmp_path, event):
    path = tmp_path / "test.i64"
    path.write_bytes(b"IDA2")
    token = startup.launch_request(path, snapshot_stamp(path), time.monotonic() + 30)
    monkeypatch.setattr(os, "getppid", os.getpid)
    callbacks = []
    loader = SimpleNamespace(PATH_TYPE_IDB=1, get_path=lambda _: str(path))
    ui = SimpleNamespace(execute_ui_requests=lambda items: callbacks.extend(items) or True)
    api = SimpleNamespace(_discard_target=Mock(return_value=snapshot_stamp(path)), _exit_process=Mock())
    for name, obj in [("ida_kernwin", ui), ("ida_loader", loader), ("ida_multi_mcp.ida_mcp.api_core", api)]:
        monkeypatch.setitem(sys.modules, name, obj)
    monkeypatch.setattr(startup, "_empty_root", Mock(side_effect=[True, event != "late"]))
    plugin = SimpleNamespace(start_server=Mock(), mcp_server=None)
    assert startup.defer_empty_open(token, plugin)
    if event == "unreadable":
        api._discard_target.side_effect = OSError("file replaced")
    if event == "switched":
        plugin.startup_ticket = None
    if event == "server":
        plugin.mcp_server = object()
    if event == "timeout":
        monkeypatch.setattr(startup, "time", SimpleNamespace(monotonic=lambda: float("inf")))
    assert not callbacks[0]()
    if event == "empty":
        api._exit_process.assert_called_once_with(True, EMPTY_SNAPSHOT_EXIT)
    else:
        api._exit_process.assert_not_called()
    if event in ("late", "timeout", "unreadable", "empty"):
        plugin.start_server.assert_called_once()
    else:
        plugin.start_server.assert_not_called()


@pytest.mark.parametrize("event", ["other", "stamp", "sidecar", "exit", "limit", "short", "preexisting"])
def test_restart_is_owned_and_bounded(tmp_path, tmp_registry, monkeypatch, event):
    path = tmp_path / "test.i64"
    other = tmp_path / "other.i64"
    for p in (path, other):
        p.write_bytes(b"IDA2")
    exe = tmp_path / "ida.exe"
    calls = []

    def launch(argv, **opts):
        p = Path(argv[-1])
        assert json.loads(opts["env"][startup.OPEN_ENV])[1] == str(p)
        calls.append(p)
        code = 1 if event == "exit" else EMPTY_SNAPSHOT_EXIT
        if p == other or (event == "other" and calls.count(path) == 2):
            code = None
        return SimpleNamespace(pid=len(calls), poll=lambda: code)

    monkeypatch.setattr(db, "_pending", {})
    monkeypatch.setattr(db, "_opening", set())
    monkeypatch.setattr(db, "_ready", lambda reg, p, pid=None: {"ok": True, "pid": pid} if pid else None)
    monkeypatch.setattr(db, "subprocess", SimpleNamespace(Popen=launch, DEVNULL=-3))

    def backoff(delay):
        assert delay == db.EMPTY_SNAPSHOT_BACKOFF
        if event == "other":
            assert db._open(tmp_registry, other, exe, 10)["ok"]
            assert db._pending[path].pid == 1
        if event == "stamp":
            path.write_bytes(b"replacement")
        if event == "sidecar":
            path.with_suffix(".id0").touch()

    monkeypatch.setattr(db, "time", SimpleNamespace(monotonic=time.monotonic, sleep=backoff))
    if event == "preexisting":
        proc = SimpleNamespace(pid=33, poll=Mock(side_effect=[None, EMPTY_SNAPSHOT_EXIT]))
        db._pending[path] = proc
    if event == "sidecar":
        with pytest.raises(ValueError, match="sidecars"):
            db._open(tmp_registry, path, exe, 10)
    else:
        result = db._open(tmp_registry, path, exe, 1 if event == "short" else 10)
        if event == "other":
            assert result == {"ok": True, "pid": 3, "startup_retries": 1}
        else:
            assert "error" in result
    assert not db._opening
    assert calls.count(path) == dict(preexisting=0, limit=3, other=2).get(event, 1)


@pytest.mark.parametrize(
    "event", ["old_files", "batch", "undo", "revision", "file", "late_edit", "handoff_failed", "closed"]
)
def test_manual_restart_cancels_when_unsafe(tmp_path, monkeypatch, event):
    from ida_multi_mcp import manual_reopen

    path = tmp_path / "test.i64"
    path.write_bytes(b"IDA2")
    path.with_suffix(".id0").touch()
    since = time.time_ns() + 1_000_000_000 if event == "old_files" else 1
    queued = []
    loader = SimpleNamespace(PATH_TYPE_IDB=1, get_path=lambda _: str(path))
    ui = SimpleNamespace(
        cvar=SimpleNamespace(batch=event == "batch"),
        execute_ui_requests=lambda items: queued.extend(items) or True,
    )
    api = SimpleNamespace(_discard_target=lambda p, pid: snapshot_stamp(p), _exit_process=Mock())
    for name, obj in [("ida_kernwin", ui), ("ida_loader", loader), ("ida_multi_mcp.ida_mcp.api_core", api)]:
        monkeypatch.setitem(sys.modules, name, obj)
    monkeypatch.setattr(startup, "os", SimpleNamespace(name="nt", getpid=os.getpid))
    monkeypatch.setattr(startup, "_empty_root", lambda _: True)
    monkeypatch.setattr(startup, "_watch_edits", Mock())
    revision = [5, "edited" if event == "undo" else None, None]
    monkeypatch.setattr(startup, "_revision", lambda: tuple(revision))
    plugin = SimpleNamespace(start_server=Mock(), clear_startup=Mock(), mcp_server=None)
    helper = Mock()
    helper.poll.return_value = None

    def prepare(*args):
        if event == "handoff_failed":
            raise OSError("no helper")
        assert event == "late_edit"
        plugin.startup_ticket["edited"] = True
        return helper

    monkeypatch.setattr(manual_reopen, "prepare", prepare)
    armed = startup.defer_manual_open(plugin, since)
    if event in ("old_files", "batch", "undo"):
        assert not armed and not queued
    else:
        assert armed
        if event == "closed":
            plugin.startup_ticket = None
        if event == "file":
            path.write_bytes(b"changed")
        if event == "revision":
            revision[0] += 1
        assert queued[0]() is False
        assert plugin.start_server.call_count == int(event != "closed")
    api._exit_process.assert_not_called()
    if event == "late_edit":
        helper.kill.assert_called_once()


def test_manual_helper_rechecks_packed_file_and_sidecars(tmp_path):
    from ida_multi_mcp.manual_reopen import _can_reopen

    path = tmp_path / "test.i64"
    path.write_bytes(b"IDA2")
    stamp = snapshot_stamp(path)
    assert _can_reopen(path, stamp)
    for ext in (".id0", ".id1", ".id2", ".nam", ".til"):
        other = path.with_suffix(ext)
        other.touch()
        assert not _can_reopen(path, stamp)
        other.unlink()
    path.write_bytes(b"replacement")
    assert not _can_reopen(path, stamp)
