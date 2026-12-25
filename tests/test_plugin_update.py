"""Offline release checks. No IDA, GitHub or changes to the installed runtime."""
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
import tomllib

import pytest

import ida_multi_mcp as package
from ida_multi_mcp import _release, hot_reload, updater
from ida_multi_mcp.plugin import update_menu

def metadata(files, version="1.124"):
    lines = ['[project]', 'name = "ida-auto-mcp"', f'version = "{version}"', '[tool.ida-auto-mcp.files]']
    for name, value in files.items():
        lines.append(f'{json.dumps(name)} = "{hashlib.sha256(value).hexdigest()}"')
    return ("\n".join(lines) + "\n").encode()


def source_url(name, data):
    return updater.SOURCE + name + "?sha256=" + hashlib.sha256(data).hexdigest()


@pytest.fixture
def distribution(tmp_path, monkeypatch):
    folder = tmp_path / "test"
    monkeypatch.setattr(_release, "update_dir", lambda base: folder)
    monkeypatch.setattr(updater, "update_dir", lambda base: folder)
    monkeypatch.setattr(package, "BASE_VERSION", "0.98")
    files = {k: b"" for k in ("ida_mcp/__init__.py", "ida_mcp/api_core.py", "plugin/ida_multi_mcp.py",
                               "server.py", "recovery-guide.md", "_release.py", "updater.py", "hot_reload.py",
                               "__main__.py", "idalib_worker.py")}
    files["__init__.py"] = b'__version__ = "1.124"\n'
    files["ida_tool_schemas.json"] = json.dumps([
        dict(name=name) for name in ("plugin_update", "server_health", "idb_save")]).encode()
    responses = {updater.PROJECT: metadata(files)}
    responses.update({source_url(k, v): v for k, v in files.items()})
    monkeypatch.setattr(package, "BASE_PACKAGE", tmp_path / "base")
    monkeypatch.setattr(updater, "_download", lambda url, limit: responses[url])
    return SimpleNamespace(version="0.98"), folder, responses


def test_version_and_catalogue():
    project = Path(__file__).resolve().parents[1]
    metadata = tomllib.loads((project / "pyproject.toml").read_text("utf-8"))
    assert metadata["project"]["version"] == package.BASE_VERSION
    versions = ["0.99", "1.0", "1.1", "1.10", "1.124", "1.4356"]
    assert sorted(reversed(versions), key=_release.version_key) == versions


@pytest.mark.parametrize("value", ["01.1", "1", "1.0.0", 1.0, "0.98rc1", "-1.0", "1.02"])
def test_malformed_version(value):
    with pytest.raises(ValueError):
        _release.version_key(value)


@pytest.mark.parametrize("name", ["../x.py", "drive:x.py", "a\\b.py", "/root.py", "CON.py", "worker.dll"])
def test_unsafe_path(name):
    with pytest.raises(ValueError):
        updater._project(metadata({name: b""}))


def test_duplicates_and_limits(monkeypatch, tmp_path):
    with pytest.raises(ValueError):
        updater._project(metadata({"A.py": b"", "a.py": b""}))
    monkeypatch.setattr(updater, "MAX_CONTENT", 2)
    monkeypatch.setattr(updater, "_download", lambda *args: b"123")
    with pytest.raises(ValueError, match="too large"):
        updater._read_files(tmp_path, {"x.py": hashlib.sha256(b"123").hexdigest()})


def test_main_only_fetches_changed_package_files(distribution, monkeypatch):
    _, _, responses = distribution
    base = package.BASE_PACKAGE
    base.mkdir()
    source = b'__version__ = "1.124"\n'
    (base / "__init__.py").write_bytes(source.replace(b"\n", b"\r\n"))
    requests = []

    def download(url, limit):
        requests.append(url)
        return responses[url]

    monkeypatch.setattr(updater, "_download", download)
    info, files = updater.prepare("check")
    assert info["version"] == "1.124" and files is None
    assert requests == ["https://raw.githubusercontent.com/gr0grig/ida-auto-mcp/main/pyproject.toml"]
    requests.clear()
    info, files = updater.prepare("install")
    assert files["__init__.py"] == source and source_url("__init__.py", source) not in requests
    assert requests[0] == updater.PROJECT and len(requests) == len(files)
    assert all(url.startswith(updater.MAIN + "/src/ida_multi_mcp/") for url in requests[1:])


def test_checked_in_file_hashes_match_the_runtime():
    import runpy
    script = Path(__file__).resolve().parents[1] / "scripts" / "prepare_update.py"
    # The source archive should also be testable on a machine without Git.
    version, files = updater._project((script.parents[1] / "pyproject.toml").read_bytes())
    path, expected = runpy.run_path(str(script))["render"]("src/ida_multi_mcp/" + name for name in files)
    assert path.read_text("utf-8") == expected
    assert version == package.BASE_VERSION and "updater.py" in files
    assert len(files) > 100


def test_bad_digest_and_unknown_action_do_not_install(distribution):
    _, folder, responses = distribution
    responses[source_url("server.py", b"")] = b"unexpected content"
    with pytest.raises(ValueError, match="checksum"):
        updater.prepare("install")
    with pytest.raises(ValueError, match="check, install or reload"):
        updater.prepare("https://example.com")
    assert not folder.exists()


def test_check_install_and_shared_runtime(distribution, monkeypatch):
    server, folder, responses = distribution
    check = updater.apply("check", updater.prepare("check"), server)
    assert check["status"] == "available" and not folder.exists()
    other = SimpleNamespace(version="0.98")

    def activate(target, path, version, *, publish, **kwargs):
        assert (path / "server.py").is_file()
        if publish:
            publish()
        target.version = version

    monkeypatch.setattr(hot_reload, "activate", activate)
    result = updater.apply("install", updater.prepare("install"), server)
    assert result["status"] == "updated" and server.version == "1.124"
    assert other.version == "0.98" and (folder / "current.json").is_file()
    for url in list(responses):
        if url != updater.PROJECT:
            del responses[url]
    assert updater.apply("install", updater.prepare("install"), server)["status"] == "current"
    assert updater.apply("check", updater.prepare("check"), other)["status"] == "reload_required"
    responses.clear()
    assert updater.apply("reload", updater.prepare("reload"), other)["status"] == "reloaded"
    assert other.version == server.version
    assert _release.installed(package.BASE_PACKAGE, "1.4356") == ("1.4356", package.BASE_PACKAGE)


def test_failed_load_keeps_previous_selection(distribution, monkeypatch):
    server, folder, _ = distribution
    def fail(*args, **kwargs):
        raise ImportError("bad candidate")
    monkeypatch.setattr(hot_reload, "activate", fail)
    with pytest.raises(ImportError):
        updater.apply("install", updater.prepare("install"), server)
    assert server.version == "0.98" and not (folder / "current.json").exists()


def test_menu_status_text():
    assert "already up to date" in update_menu.message(dict(status="current", running_version="1.1"))
    result = update_menu.message(dict(status="updated", running_version="1.124", restart_server=True))
    assert "updated to 1.124" in result and "Restart" in result


def test_unknown_project_and_invalid_digests_are_rejected(distribution):
    _, _, responses = distribution
    project = responses[updater.PROJECT]
    for before, after in [(b"ida-auto-mcp", b"other-app"), (b"[tool.ida-auto-mcp.files]", b"[unrelated]"),
                          (hashlib.sha256(b"").hexdigest().encode(), b"invalid")]:
        responses[updater.PROJECT] = project.replace(before, after)
        with pytest.raises(ValueError):
            updater.prepare("install")


@pytest.mark.parametrize("busy", [True, False])
def test_busy_worker_or_failed_publication_never_switches_tools(monkeypatch, busy):
    import sys
    import threading

    old_tools = SimpleNamespace(methods={"server_health": object()})
    http = SimpleNamespace(ORIGINAL_TOOLS=old_tools.methods.copy())
    previous = SimpleNamespace(api_core=SimpleNamespace(_SERVER_START_TIME=123),
                               api_python=SimpleNamespace(_PY_CONTEXTS={}, _PY_CONTEXT_SCOPE=None),
                               http=http)
    monkeypatch.setitem(sys.modules, "ida_multi_mcp.ida_mcp", previous)
    live = SimpleNamespace(dispatch_lock=threading.Lock(), active_dispatches=2 if busy else 1,
                           version="0.99", tools=old_tools, allow_unsafe=False)
    fresh = SimpleNamespace(tools=SimpleNamespace(methods=dict.fromkeys(
        ("server_health", "plugin_update", "ida_close", "idb_save"))), _mcp_tools_list=lambda: [])
    candidate = SimpleNamespace(rpc=SimpleNamespace(MCP_SERVER=fresh), MCP_UNSAFE=set(),
                                api_core=SimpleNamespace(reset_caches=lambda: None),
                                api_python=SimpleNamespace(clear_python_contexts=lambda: None))
    monkeypatch.setattr(hot_reload, "_load", lambda name, path: candidate)

    def publish():
        assert not busy
        raise PermissionError("locked selection")

    with pytest.raises(RuntimeError if busy else PermissionError, match="busy" if busy else "locked selection"):
        hot_reload.activate(live, Path(), "1.0", from_request=True, publish=publish)
    assert live.tools is old_tools and live.version == "0.99"
    assert http.ORIGINAL_TOOLS == old_tools.methods


def test_newer_install_wins_during_download(distribution, monkeypatch):
    server, folder, _ = distribution
    pending = updater.prepare("install")
    # Another process finished installing a newer publication before activation.
    info = dict(format=1, version="1.4356", sha256="1" * 64)
    newer = folder / info["sha256"]
    (newer / "ida_mcp").mkdir(parents=True)
    (newer / "ida_mcp/api_core.py").touch()
    (newer / "server.py").touch()
    updater._publish(folder, info)

    def activate(target, path, version, *, publish, **options):
        assert path == newer and publish is None
        target.version = version

    monkeypatch.setattr(hot_reload, "activate", activate)
    result = updater.apply("install", pending, server)
    assert result["running_version"] == "1.4356"
    assert not (folder / pending[0]["sha256"]).exists()
