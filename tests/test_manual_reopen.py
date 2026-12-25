"""Manual GUI opens on disposable IDBs, including a real edit before the UI callback."""

# ruff: noqa: F401, F811
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time

import pytest

from ida_multi_mcp.registry import InstanceRegistry
from ida_multi_mcp.gui_startup import OPEN_ENV
from ida_multi_mcp.manual_reopen import REOPEN_ENV, REOPEN_EXIT
from test_gui_exit import Client, HEADLESS, build, database, pytestmark as live_mark

pytestmark = [live_mark, pytest.mark.skipif(HEADLESS, reason="requires an interactive GUI")]


@pytest.mark.parametrize("edit", ["none", "comment", "rename", "patch", "undo_comment", "early_comment"])
def test_manual_empty_root(build, tmp_path, edit):
    import psutil

    target = tmp_path / "ручное открытие.i64"
    with database(build("decomp_callsite"), create=True) as (c, _):
        ea = c.python("print(hex(next(idautils.Functions())))")
        assert c.call("idb_save", path=str(target))["ok"]
        expected = InstanceRegistry().get_instance(c.instance)["input_fingerprint"]
    before = hashlib.sha256(target.read_bytes()).digest()
    profile = Path(os.environ["MCP_TEST_DIALOG_DIR"])
    observed = profile / "armed"
    loader = profile / "plugins" / "ida_multi_mcp.py"
    # Fault injection is local to this profile. Keep the fault on the
    # replacement too, so a missing one-shot guard would cause a loop.
    with loader.open("a", encoding="utf-8") as stream:
        stream.write(f"""
import os
from pathlib import Path
import ida_bytes, ida_name
from ida_multi_mcp import gui_startup as gs
gs._empty_root = lambda p: True
if {edit!r} == 'early_comment':
    from ida_multi_mcp.plugin import ida_multi_mcp as plugin_module
    _original = plugin_module.UiHooks.database_inited
    def _early(self, *args):
        assert ida_bytes.set_cmt({ea}, 'manual edit', False)
        return _original(self, *args)
    plugin_module.UiHooks.database_inited = _early
_defer = gs.defer_manual_open
def _edit(plugin, since):
    armed = _defer(plugin, since)
    if armed:
        ea = {ea}
        edit = {edit!r}
        if edit in ('comment', 'undo_comment'):
            assert ida_bytes.set_cmt(ea, 'manual edit', False)
            if edit=='undo_comment':
                ida_bytes.set_cmt(ea, '', False)
        if edit=='rename':
            assert ida_name.set_name(ea, 'manual_name', ida_name.SN_NOWARN)
        if edit=='patch':
            assert ida_bytes.patch_byte(ea, ida_bytes.get_byte(ea)^1)
        with Path({str(observed)!r}).open('a') as log:
            print(os.getpid(), plugin.startup_ticket['edited'],file=log)
    return armed
gs.defer_manual_open = _edit
""")
    registry = InstanceRegistry()
    env = os.environ.copy()
    for key in (OPEN_ENV, REOPEN_ENV):
        env.pop(key, None)
    proc = subprocess.Popen([os.environ["IDA_GUI"], str(target)], cwd=target.parent, env=env)
    child = None
    try:
        until = time.monotonic() + 30
        while time.monotonic() < until:
            row = next(
                (
                    (iid, info)
                    for iid, info in registry.list_instances().items()
                    if info["idb_path"] == str(target)
                ),
                None,
            )
            if row:
                break
            time.sleep(0.1)
        assert row, (proc.poll(), observed.exists())
        iid, info = row
        child = psutil.Process(info["pid"])
        assert str(target) in child.cmdline()
        assert info["input_fingerprint"] == expected
        if edit == "early_comment":
            assert not observed.exists()
        else:
            assert observed.read_text().splitlines() == [f"{proc.pid} {edit != 'none'}"]
        if edit == "none":
            assert proc.wait(timeout=3) == REOPEN_EXIT
            assert child.pid != proc.pid
        else:
            assert child.pid == proc.pid and proc.poll() is None
        for pid in {proc.pid, child.pid}:
            events = (profile / f"{pid}.jsonl").read_text().splitlines()
            assert any(json.loads(line)["event"] == "attached" for line in events)
        live = Client(iid)
        assert live.python("import ida_kernwin as k\nprint(int(k.is_idaq()),int(k.cvar.batch))") == "1 0"
        if edit in ("comment", "early_comment"):
            assert live.python(f"print(idc.get_cmt({ea},0))") == "manual edit"
        if edit == "rename":
            assert live.python(f"print(idc.get_name({ea}))") == "manual_name"
        if edit == "patch":
            assert (
                live.python(f"import ida_bytes as b\nprint(b.get_original_byte({ea})^b.get_byte({ea}))")
                == "1"
            )
        assert live.call("ida_close", expected_path=str(target), expected_pid=child.pid, save=False)[
            "close_scheduled"
        ]
        assert child.wait(timeout=15) in (0, None)
        assert hashlib.sha256(target.read_bytes()).digest() == before
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=10)
        if child and child.is_running() and str(target) in child.cmdline():
            child.terminate()
            child.wait(timeout=10)
