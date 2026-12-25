"""Opt-in save/exit regression for IDA_GUI and MSVC_X86_BIN on Windows."""
# ruff: noqa: F401, F811  (shared pytest fixtures)
from contextlib import contextmanager
import os
from pathlib import Path
import shutil
import subprocess
import time

import pytest

from ida_multi_mcp.health import query_binary_identity
from ida_multi_mcp.registry import InstanceRegistry
from test_decomp_scan_gui import Client, build, HEADLESS, live_session


pytestmark = pytest.mark.skipif(
    os.name != "nt" or not (HEADLESS or os.getenv("IDA_GUI")) or not os.getenv("MSVC_X86_BIN"),
    reason="requires IDA_HEADLESS=1 or IDA_GUI and the x86 MSVC tools",
)


@contextmanager
def database(target, *, create=False, loader_batch=False):
    if HEADLESS:
        with live_session(target,load_exports=False) as c:
            path=Path(c.call("server_health")["idb_path"])
            assert path.parent==target.parent and (create or path==target)
            assert c.python("import ida_kernwin as k\nprint(int(k.is_idaq()))")=="0"
            yield c,path
        return
    # The cross-compiler fixtures can show processor-specific startup tips.
    # Return to interactive mode before the first tool under test. Lifecycle
    # tests still reopen existing IDBs without any automatic startup answers.
    si = subprocess.STARTUPINFO()
    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    si.wShowWindow = subprocess.SW_HIDE
    profile = Path(os.environ["MCP_TEST_DIALOG_DIR"])
    (profile / "stage").write_text("opening", encoding="utf-8")
    log = target.with_name(target.name + ".log")
    args = [os.environ["IDA_GUI"], "-L" + str(log)]
    if create or loader_batch:
        args.append("-A")
    proc = subprocess.Popen([*args, str(target)], cwd=target.parent, startupinfo=si)
    registry = InstanceRegistry()
    try:
        until = time.monotonic() + 60
        while time.monotonic() < until:
            assert proc.poll() is None
            # Registration can precede GUI readiness during a database switch.
            info = next(((k, v) for k, v in registry.list_instances().items()
                         if v["pid"] == proc.pid), None)
            if info and info[1].get("binary_name") == "unknown" and not info[1].get("input_fingerprint"):
                pytest.fail(f"GUI opened an incomplete IDB without input identity. No save attempted. See {log}")
            if info and info[1].get("input_fingerprint") and query_binary_identity(
                info[1]["host"], info[1]["port"], timeout=2
            ):
                iid = info[0]
                break
            time.sleep(0.2)
        else:
            pytest.fail(f"IDA did not register, see {log}")
        c = Client(iid)
        assert c.call("analysis_wait")["finished"]
        path = c.call("server_health")["idb_path"]
        assert Path(path).parent == target.parent
        import json
        events = (profile / f"{proc.pid}.jsonl").read_text(encoding="utf-8").splitlines()
        assert any(json.loads(row)["event"] == "attached" for row in events), "GUI observer did not start"
        if not create:
            assert Path(path) == target
        if create or loader_batch:
            c.python("import idc\nidc.batch(0)")
        assert c.python("import ida_kernwin as k\nprint(int(k.is_idaq()), int(k.cvar.batch))") == "1 0"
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


@pytest.mark.skipif(HEADLESS, reason="GUI save and exit needs an interactive process")
def test_gui_save_and_exit_without_dialogs(build, tmp_path):
    source = build("decomp_callsite")
    snapshot = tmp_path / "backup_тест.i64"
    checkpoint = tmp_path / "checkpoint.i64"
    with database(source, create=True) as (c, path):
        ea = c.python("import idautils\nprint(hex(next(idautils.Functions())))")
        assert c.call("idb_save")["mode"] == "gui-in-place"
    assert path.is_file()
    read = f"import idc\nprint(idc.get_cmt({ea}, 0))"
    with database(path) as (c, _):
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

    with database(path) as (main, _):
        assert main.python(read) == "сохранено при выходе"
        with database(checkpoint) as (first, _):
            assert first.python(read) == "first"
        with database(snapshot) as (copy, _):
            assert copy.python(read) == "копия"
        assert main.python(read) == "сохранено при выходе"


@pytest.mark.skipif(os.getenv("IDA_HEADLESS") != "1", reason="requires idalib")
def test_retry_incomplete_snapshot(build, tmp_path):
    """Force two empty identities while using real headless IDA opens and closes."""
    import sys

    snapshot = tmp_path / "копия.i64"
    with database(build("decomp_callsite"), create=True) as (c, _):
        addr = c.python("print(hex(next(idautils.Functions())))")
        c.python(f"assert ida_name.set_name({addr}, 'marker_after_retry', ida_name.SN_NOWARN)")
        assert c.call("idb_save", path=str(snapshot))["ok"]
    before = snapshot.read_bytes()
    script = """
import sys
from pathlib import Path
from unittest.mock import patch
import idapro
import ida_name, ida_nalt
from ida_multi_mcp.idalib_worker import _open_verified
from ida_multi_mcp.identity import read_input_fingerprint

idapro.enable_console_messages(False)
root = ida_nalt.get_root_filename
with patch.object(idapro, 'open_database', wraps=idapro.open_database) as opener:
    def after_two(fn):
        return lambda: fn() if opener.call_count >= 3 else None
    with patch.object(ida_nalt, 'get_root_filename', after_two(root)), patch(
        'ida_multi_mcp.identity.read_input_fingerprint', after_two(read_input_fingerprint)
    ):
        _open_verified(idapro, Path(sys.argv[1]))
    assert 3 <= opener.call_count <= 4
try:
    assert root() == 'decomp_callsite.dll' and read_input_fingerprint()
    assert ida_name.get_name(int(sys.argv[2], 16)) == 'marker_after_retry'
finally:
    idapro.close_database(save=False)
"""
    result = subprocess.run(
        [sys.executable, "-c", script, str(snapshot), addr], timeout=45,
        env=os.environ.copy(),
        capture_output=True, stdin=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW,
    )
    assert result.returncode == 0, (result.stdout + result.stderr)[-1500:]
    assert snapshot.read_bytes() == before
