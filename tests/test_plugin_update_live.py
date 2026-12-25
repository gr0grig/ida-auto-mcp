"""Opt-in live update checks. All code and update state belong to this temporary profile."""
import json
import os
from pathlib import Path
import shutil
import time

import pytest

from ida_multi_mcp import __version__
from test_decomp_scan_gui import build as build, live_session, HEADLESS, pytestmark  # noqa: F401


@pytest.fixture
def isolated_package(tmp_path, monkeypatch):
    folder = tmp_path / "package"
    root = folder / "ida_multi_mcp"
    src = Path(__file__).resolve().parents[1] / "src" / "ida_multi_mcp"
    shutil.copytree(src, root, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    # Installation discovery in the child must never select the user's real update directory.
    bootstrap = root / "_release.py"
    bootstrap.write_text(bootstrap.read_text("utf-8").replace(
        'Path.home() / ".ida-mcp"', 'Path(__file__).parent.parent / "test-state"'), encoding="utf-8")
    monkeypatch.setenv("PYTHONPATH", str(folder), prepend=os.pathsep)
    # An editable .pth file may put the developer checkout ahead of PYTHONPATH.
    if HEADLESS:
        monkeypatch.chdir(folder)
    else:
        loader = Path(os.environ["IDAUSR"]) / "plugins" / "ida_multi_mcp.py"
        loader.write_text(f"import sys\nsys.path.insert(0, {str(folder)!r})\n" +
                          loader.read_text("utf-8"), encoding="utf-8")
    return root


def test_swap_worker_without_closing_database(build, isolated_package):
    from scripts.dump_tool_schemas import fetch_schemas
    root = isolated_package
    with live_session(build("decomp_callsite"), load_exports=False) as c:
        initial = c.call("server_health")
        assert initial["plugin_version"] == __version__
        schema = {t["name"]: t for t in fetch_schemas(c.instance)}
        disk = json.loads((root / "ida_tool_schemas.json").read_text("utf-8"))
        for item in disk:
            if item["name"] in ("plugin_update", "server_health"):
                assert item == schema[item["name"]]
        context = c.call("py_context", action="create")["context_id"]
        c.call("py_eval", code="marker = 777", context_id=context)
        source = root / "ida_mcp" / "api_core.py"
        code = source.read_text("utf-8")
        source.write_text(code.replace('"plugin_version":', '"reloaded_marker": 987, "plugin_version":'), encoding="utf-8")
        for _ in range(2):
            assert c.call("plugin_update", action="reload")["status"] == "reloaded"
            health = c.call("server_health")
            assert health.get("reloaded_marker") == 987, (health, list(root.parent.iterdir()))
            assert health["idb_path"] == initial["idb_path"]
            assert c.call("py_eval", code="print(marker)", context_id=context)["stdout"].strip() == "777"
        source.write_text("raise RuntimeError('invalid test generation')\n", encoding="utf-8")
        response = c.server.router.route_request("tools/call", {
            "name": "plugin_update", "arguments": {"instance_id": c.instance, "action": "reload"}})
        assert "invalid test generation" in str(response)
        assert c.call("server_health")["reloaded_marker"] == 987
        assert c.call("idb_save")["ok"]


def emulate_older_install(root):
    init = root / "__init__.py"
    init.write_text(init.read_text("utf-8").replace(f'__version__ = "{__version__}"',
                                                   '__version__ = "0.98"'), encoding="utf-8")


@pytest.mark.skipif(not os.getenv("IDA_UPDATE_NETWORK"), reason="explicit GitHub publication test")
def test_github_install_and_reopen(build, isolated_package):
    root = isolated_package
    emulate_older_install(root)
    target = build("decomp_callsite")
    with live_session(target, load_exports=False) as c:
        before = c.call("server_health")
        assert before["plugin_version"] == "0.98"
        assert c.call("plugin_update")["status"] == "available"
        assert not list(root.parent.rglob("current.json"))
        result = c.call("plugin_update", action="install")
        assert result["status"] == "updated" and result["running_version"] == __version__, result
        assert result["restart_server"] is True
        assert c.call("server_health")["idb_path"] == before["idb_path"]
        assert c.call("plugin_update", action="install")["status"] == "current"
        assert c.call("idb_save")["ok"]
    assert len(list(root.parent.rglob("current.json"))) == 1
    with live_session(Path(before["idb_path"]), load_exports=False) as c:
        assert c.call("server_health")["plugin_version"] == __version__
        assert c.call("plugin_update", action="reload")["running_version"] == __version__


@pytest.mark.skipif(HEADLESS or not os.getenv("IDA_UPDATE_NETWORK"), reason="interactive GitHub update")
def test_menu_update_messages(request, build, isolated_package):
    from ida_multi_mcp.plugin.update_menu import ACTION
    from test_gui_exit import database

    emulate_older_install(isolated_package)
    request.node.expected_update_messages = [
        f"ida-auto-mcp updated to {__version__}. The tools in this IDA session are ready."
        "\nRestart the central MCP server to load its new code.",
        f"ida-auto-mcp {__version__} is already up to date.",
    ]
    with database(build("decomp_callsite"), create=True) as (c, path):
        assert c.call("server_health")["plugin_version"] == "0.98"
        pid = c.server.registry.get_instance(c.instance)["pid"]
        log = Path(os.environ["MCP_TEST_DIALOG_DIR"]) / f"{pid}.jsonl"
        for index, expected in enumerate(request.node.expected_update_messages):
            assert c.python(f"print(int(ida_kernwin.process_ui_action({ACTION!r})))") == "1"
            deadline = time.monotonic() + 40
            while time.monotonic() < deadline:
                rows = [json.loads(row) for row in log.read_text("utf-8").splitlines()]
                dialogs = [row for row in rows if row["event"] == "dialog"]
                if len(dialogs) > index:
                    assert expected in dialogs[index]["labels"], dialogs
                    assert not dialogs[index]["modal"], dialogs
                    break
                tail = path.parent / "decomp_callsite.dll.log"
                details = tail.read_text("utf-8", errors="replace") if tail.exists() else ""
                assert "cannot show result window" not in details, details[-600:]
                time.sleep(.15)
            else:
                pytest.fail(f"No update dialog. Observed {rows}")
            assert c.call("server_health")["plugin_version"] == __version__
        assert c.call("server_health")["idb_path"] == str(path)


@pytest.mark.skipif(not HEADLESS, reason="headless worker policy")
def test_reload_keeps_unsafe_tools_disabled(build, isolated_package):
    from ida_multi_mcp.idalib_manager import IdalibManager
    from ida_multi_mcp.registry import InstanceRegistry
    from test_decomp_scan_gui import Client

    manager = IdalibManager(InstanceRegistry())
    session = manager.spawn_session(str(build("decomp_callsite")), unsafe=False)
    instance = session["instance_id"]
    try:
        c = Client(instance)
        assert c.call("analysis_wait")["finished"]
        for _ in range(2):
            assert c.call("plugin_update", action="reload")["status"] == "reloaded"
            result = c.server.router.route_request("tools/call", {
                "name": "py_eval", "arguments": {"instance_id": instance, "code": "1"}})
            assert result["isError"] and "py_eval" in str(result), result
            assert c.call("server_health")["status"] == "ok"
    finally:
        assert manager.close_session(instance)["ok"]


@pytest.mark.skipif(not HEADLESS, reason="independent headless workers")
def test_reload_only_selected_instance(build, isolated_package):
    first, second = build("decomp_callsite"), build("insn_query_chunks")
    with live_session(first, load_exports=False) as a, live_session(second, load_exports=False) as b:
        source = isolated_package / "ida_mcp" / "api_core.py"
        code = source.read_text("utf-8")
        source.write_text(code.replace('"plugin_version":', '"reloaded_marker": 321, "plugin_version":'), encoding="utf-8")
        assert a.instance != b.instance
        assert a.call("plugin_update", action="reload")["status"] == "reloaded"
        assert a.call("server_health")["reloaded_marker"] == 321
        assert "reloaded_marker" not in b.call("server_health")
        assert b.call("idb_save")["ok"]
