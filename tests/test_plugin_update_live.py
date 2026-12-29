"""Opt-in live update checks. All code and update state belong to this temporary profile."""
import json
import os
from pathlib import Path
import shutil
import time

import pytest

from ida_auto_mcp import __version__
from test_decomp_scan_gui import build as build, live_session, HEADLESS, pytestmark  # noqa: F401


@pytest.fixture
def package_path(tmp_path, monkeypatch):
    folder = tmp_path / "package"
    root = folder / "ida_auto_mcp"
    folder.mkdir()
    return configure_imports(folder, root, monkeypatch)


@pytest.fixture
def isolated_package(package_path):
    root = package_path
    src = Path(__file__).resolve().parents[1] / "src" / "ida_auto_mcp"
    shutil.copytree(src, root, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    return isolate_update_state(root)


def isolate_update_state(root):
    # IDA itself needs the original Windows profile. Redirect only the plugin's
    # state location in the disposable base installation.
    bootstrap = root / "_release.py"
    source = bootstrap.read_text("utf-8")
    assert 'Path.home() / ".ida-mcp"' in source
    bootstrap.write_text(source.replace('Path.home() / ".ida-mcp"',
                                        'Path(__file__).parent.parent / "test-state"'), encoding="utf-8")
    return root


def configure_imports(folder, root, monkeypatch):
    monkeypatch.setenv("PYTHONPATH", str(folder), prepend=os.pathsep)
    # An editable .pth file may put the developer checkout ahead of PYTHONPATH.
    if HEADLESS:
        monkeypatch.chdir(folder)
    else:
        loader = Path(os.environ["IDAUSR"]) / "plugins" / "ida_auto_mcp.py"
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
            if os.name == "nt":
                status = c.call("cache_control", action="status", scope="database")
                assert status["availability"]["eligible_now"], status
            assert health["idb_path"] == initial["idb_path"]
            assert c.call("py_eval", code="print(marker)", context_id=context)["stdout"].strip() == "777"
        source.write_text("raise RuntimeError('invalid test generation')\n", encoding="utf-8")
        response = c.server.router.route_request("tools/call", {
            "name": "plugin_update", "arguments": {"instance_id": c.instance, "action": "reload"}})
        assert "invalid test generation" in str(response)
        assert c.call("server_health")["reloaded_marker"] == 987
        assert c.call("idb_save")["ok"]


@pytest.fixture
def previous_release(package_path):
    """Run the actual 0.99 GitHub payload with a disposable per-user update store."""
    import hashlib
    from urllib.request import urlopen
    from ida_auto_mcp import updater

    with urlopen(f"{updater.RELEASES}/download/v0.99/{updater.ASSET}", timeout=40) as response:
        payload = response.read(updater.MAX_ARCHIVE + 1)
    assert hashlib.sha256(payload).hexdigest() == "21909fddd995926cca38a990a64db4cb4dabfb304c5f75cea8435a59a4966f81"
    info, files = updater._read_release(payload, "0.0", True)
    assert info["version"] == "0.99"
    root = package_path
    for name, data in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    published, contents = updater._read_release(updater._download(), "0.99", True)
    assert contents and updater.version_key(published["version"]) > updater.version_key("0.99")
    return isolate_update_state(root), published["version"]


def assert_worker_version(c, expected):
    from scripts.dump_tool_schemas import fetch_schemas
    health = c.call("server_health")
    assert health["plugin_version"] == expected
    tools = {t["name"] for t in fetch_schemas(c.instance)}
    assert ("saved_local_names" in tools) == (expected != "0.99")
    if expected != "0.99":
        addr = c.python("print(hex(ida_funcs.getn_func(0).start_ea))")
        assert "names" in c.call("saved_local_names", addr=addr)
    return health


@pytest.mark.skipif(not os.getenv("IDA_UPDATE_NETWORK"), reason="explicit GitHub publication test")
def test_github_install_and_reopen(build, previous_release):
    root, published = previous_release
    target = build("decomp_callsite")
    with live_session(target, load_exports=False) as c:
        before = assert_worker_version(c, "0.99")
        pid = c.server.registry.get_instance(c.instance)["pid"]
        assert c.call("plugin_update")["status"] == "available"
        assert not list(root.parent.rglob("current.json"))
        result = c.call("plugin_update", action="install")
        assert result["status"] == "updated" and result["running_version"] == published, result
        assert result["restart_server"] is True
        assert assert_worker_version(c, published)["idb_path"] == before["idb_path"]
        assert c.server.registry.get_instance(c.instance)["pid"] == pid
        assert c.call("plugin_update", action="install")["status"] == "current"
        assert c.call("idb_save")["ok"]
    assert len(list(root.parent.rglob("current.json"))) == 1
    with live_session(Path(before["idb_path"]), load_exports=False) as c:
        assert_worker_version(c, published)
        assert c.call("plugin_update", action="reload")["running_version"] == published


@pytest.mark.skipif(HEADLESS or not os.getenv("IDA_UPDATE_NETWORK"), reason="interactive GitHub update")
def test_menu_update_messages(request, build, previous_release):
    check_menu_update(request, build, "0.99", previous_release[1])


def check_menu_update(request, build, initial, published):
    from ida_auto_mcp.plugin.update_menu import ACTION
    from test_gui_exit import database

    request.node.expected_update_messages = [
        f"ida-auto-mcp updated to {published}. The tools in this IDA session are ready."
        "\nRestart the central MCP server to load its new code.",
        f"ida-auto-mcp {published} is already up to date.",
    ]
    with database(build("decomp_callsite"), create=True) as (c, path):
        assert_worker_version(c, initial)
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
            assert_worker_version(c, published)
            assert c.server.registry.get_instance(c.instance)["pid"] == pid
        assert c.call("server_health")["idb_path"] == str(path)


@pytest.mark.skipif(not HEADLESS, reason="headless worker policy")
def test_reload_keeps_unsafe_tools_disabled(build, isolated_package):
    from ida_auto_mcp.idalib_manager import IdalibManager
    from ida_auto_mcp.registry import InstanceRegistry
    from test_decomp_scan_gui import Client

    manager = IdalibManager(InstanceRegistry())
    session = manager.spawn_session(str(build("decomp_callsite")), unsafe=False)
    assert "instance_id" in session, session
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


@pytest.fixture
def local_release(package_path):
    """Test the actual candidate ZIP against the last stable bootstrap, offline."""
    import io
    import subprocess
    import zipfile
    from scripts.prepare_update import ROOT, PACKAGE, build_archive, render

    root = package_path
    payload = subprocess.check_output(
        ["git", "archive", "--format=zip", "v1.0", PACKAGE], cwd=ROOT
    )
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        for item in archive.infolist():
            if item.is_dir():
                continue
            assert item.filename.startswith(PACKAGE)
            dst = root / item.filename.removeprefix(PACKAGE)
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(archive.read(item))
    isolate_update_state(root)
    manifest, text = render()
    assert manifest.read_text("utf-8") == text
    asset = build_archive(root.parent, text)
    # Replace only the download source. Keep 1.0 parsing, checksums, staging,
    # publication and the actual worker replacement path intact.
    with (root / "updater.py").open("a", encoding="utf-8") as handle:
        handle.write(f"\n\ndef _download():\n    return Path({str(asset)!r}).read_bytes()\n")
    return root, __version__


@pytest.mark.skipif(not os.getenv("IDA_UPDATE_LOCAL"), reason="requires local v1.0 tag")
def test_local_release_install(build, local_release):
    root, expected = local_release
    with live_session(build("decomp_callsite"), load_exports=False) as c:
        before = assert_worker_version(c, "1.0")
        pid = c.server.registry.get_instance(c.instance)["pid"]
        ctx = c.call("py_context", action="create")["context_id"]
        c.call("py_eval", code="marker = 777", context_id=ctx)
        assert c.call("plugin_update")["status"] == "available"
        assert not list(root.parent.rglob("current.json"))
        update = c.call("plugin_update", action="install")
        assert update["status"] == "updated" and update["running_version"] == expected, update
        assert assert_worker_version(c, expected)["idb_path"] == before["idb_path"]
        assert c.server.registry.get_instance(c.instance)["pid"] == pid
        assert c.call("py_eval", code="print(marker)", context_id=ctx)["stdout"].strip() == "777"
        assert c.call("plugin_update", action="install")["status"] == "current"
        addr = c.python("print(hex(ida_funcs.getn_func(0).start_ea))")
        assert c.call("pseudocode_check", addrs=[addr], timeout_sec=120)["checked"] == 1
        assert not c.call("decomp_scan", addrs=[addr], timeout_sec=120)["errors"]
        copy = Path(before["idb_path"]).with_name("test-update.i64")
        result = c.call("idb_save", path=str(copy), verify_decompilation="all", timeout_sec=120)
        assert result["ok"] and result["verification"]["opens"] == 2
        assert c.call("idb_save")["ok"]
    assert len(list(root.parent.rglob("current.json"))) == 1
    with live_session(Path(before["idb_path"]), load_exports=False) as c:
        assert_worker_version(c, expected)
        assert c.call("plugin_update", action="reload")["running_version"] == expected


@pytest.mark.skipif(HEADLESS or not os.getenv("IDA_UPDATE_LOCAL"), reason="GUI and local v1.0 tag")
def test_local_release_menu(request, build, local_release):
    check_menu_update(request, build, "1.0", local_release[1])


@pytest.mark.skipif(not os.getenv("IDA_CACHE_PREVIOUS_PACKAGE"), reason="requires local historical runtime")
def test_cache_upgrade_in_place(build, package_path, monkeypatch, tmp_path):
    from ida_auto_mcp import updater
    old = Path(os.environ["IDA_CACHE_PREVIOUS_PACKAGE"])
    root = package_path
    shutil.copytree(old, root, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    isolate_update_state(root)
    monkeypatch.setenv("IDA_AUTO_MCP_REUSE_DIR", str(tmp_path / "reuse"))
    with live_session(build("decomp_scan"), load_exports=False) as c:
        info = c.server.registry.get_instance(c.instance)
        old_version = info["plugin_version"]
        assert old_version != __version__
        folder = root.parent / "test-state" / "updates" / updater.update_dir(root).name
        folder.mkdir(parents=True)
        archive = Path(os.environ["IDA_CACHE_TEST_ARCHIVE"])
        manifest, files = updater._read_release(archive.read_bytes(), old_version, True)
        assert manifest["version"] == __version__
        updater._stage(folder, manifest, files)
        updater._publish(folder, manifest)
        result = c.call("plugin_update", action="reload")
        assert result["running_version"] == __version__, result
        if HEADLESS:
            # The first dispatch after a swap must bind a fresh publication.
            # Never reuse the previous runtime's generation for this call.
            assert c.call("server_health")["plugin_version"] == __version__
            assert c.call("cache_control", action="status")["availability"]["eligible_now"]

        def read():
            return c.call("list_funcs", queries={"count": 5})
        assert read() == read()
        status = c.call("cache_control", action="status")
        print(status)
        assert status["availability"]["eligible_now"]
        assert status["process_counts"]["ram_hits"] >= 1
        assert c.server.registry.get_instance(c.instance)["pid"] == info["pid"]
