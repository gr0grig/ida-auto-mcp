"""Opt-in save/exit regression for IDA_GUI and MSVC_X86_BIN on Windows."""
from contextlib import contextmanager
import os
from pathlib import Path
import shutil
import subprocess
import time

import pytest

from ida_multi_mcp.health import query_binary_identity
from ida_multi_mcp.registry import InstanceRegistry
from test_decomp_scan_gui import Client, build


pytestmark = pytest.mark.skipif(
    os.name != "nt" or not os.getenv("IDA_GUI") or not os.getenv("MSVC_X86_BIN"),
    reason="requires IDA_GUI and the x86 MSVC tools",
)


@contextmanager
def gui(target, *, create=False):
    # Only the initial PE loader needs automatic answers. Reopen IDBs with the
    # ordinary GUI and no dialog responder, so a save/quit prompt fails the test.
    si = subprocess.STARTUPINFO()
    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    si.wShowWindow = subprocess.SW_HIDE
    log = target.with_name(target.name + ".log")
    args = [os.environ["IDA_GUI"], "-L" + str(log)]
    if create:
        args.append("-A")
    proc = subprocess.Popen([*args, str(target)], cwd=target.parent, startupinfo=si)
    registry = InstanceRegistry()
    try:
        until = time.monotonic() + 60
        while time.monotonic() < until:
            assert proc.poll() is None
            # Registration can precede GUI readiness during a database switch.
            info = next(((k, v) for k, v in registry.list_instances().items()
                         if v["pid"] == proc.pid and v.get("input_fingerprint")), None)
            if info and query_binary_identity(info[1]["host"], info[1]["port"], timeout=2):
                iid = info[0]
                break
            time.sleep(0.2)
        else:
            pytest.fail(f"IDA did not register, see {log}")
        c = Client(iid)
        assert c.call("analysis_wait")["finished"]
        path = c.call("server_health")["idb_path"]
        assert Path(path).parent == target.parent
        if not create:
            assert Path(path) == target
            assert c.python("import ida_kernwin as k\nprint(int(k.cvar.batch))") == "0"
        yield c, Path(path)
        result = c.call("ida_close", expected_path=path)
        assert result["ok"] and result["close_scheduled"] and result["pid"] == proc.pid
        assert proc.wait(timeout=20) == 0
        assert registry.get_instance(iid) is None
    finally:
        if proc.poll() is None:
            # Failure cleanup is limited to this test's own disposable child.
            proc.terminate()
            proc.wait(timeout=10)


def test_gui_save_and_exit_without_dialogs(build, tmp_path):
    source = build("decomp_callsite")
    snapshot = tmp_path / "backup_тест.i64"
    checkpoint = tmp_path / "checkpoint.i64"
    with gui(source, create=True) as (c, path):
        ea = c.python("import idautils\nprint(hex(next(idautils.Functions())))")
        assert c.call("idb_save")["mode"] == "gui-in-place"
    assert path.is_file()
    read = f"import idc\nprint(idc.get_cmt({ea}, 0))"
    with gui(path) as (c, _):
        def annotate(text):
            c.python(f"import idc\nassert idc.set_cmt({ea}, {text!r}, 0)")

        assert not c.call_result("idb_save", path=str(tmp_path / "missing" / "bad.i64"))["ok"]
        annotate("first")
        assert c.call("idb_save")["ok"]
        shutil.copyfile(path, checkpoint)
        for text in ("initial snapshot", "копия"):
            annotate(text)
            saved = c.call("idb_save", path=str(snapshot))
            assert saved["ok"] and saved["mode"] == "copy" and snapshot.is_file()
        # A path to a different copy of the same input must never authorize exit.
        bad = c.server.router.route_request("tools/call", {
            "name": "ida_close", "arguments": {"instance_id": c.instance, "expected_path": str(snapshot)},
        })
        assert bad["isError"] and "mismatch" in bad["content"][0]["text"]
        assert Path(c.call("server_health")["idb_path"]) == path
        annotate("сохранено при выходе")

    with gui(path) as (main, _):
        assert main.python(read) == "сохранено при выходе"
        with gui(checkpoint) as (first, _):
            assert first.python(read) == "first"
        with gui(snapshot) as (copy, _):
            assert copy.python(read) == "копия"
        assert main.python(read) == "сохранено при выходе"
