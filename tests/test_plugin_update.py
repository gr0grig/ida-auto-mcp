"""Offline release checks. No IDA, GitHub or changes to the installed runtime."""
import hashlib
import io
import zipfile
import json
from pathlib import Path
from types import SimpleNamespace
import tomllib

import pytest

import ida_auto_mcp as package
from ida_auto_mcp import _release, hot_reload, updater
from ida_auto_mcp.plugin import update_menu

def metadata(files, version="1.124"):
    lines = ['[project]', 'name = "ida-auto-mcp"', f'version = "{version}"', '[tool.ida-auto-mcp.files]']
    for name, value in files.items():
        lines.append(f'{json.dumps(name)} = "{hashlib.sha256(value).hexdigest()}"')
    return ("\n".join(lines) + "\n").encode()


def archive(files, *, manifest=None, extra=()):
    result = io.BytesIO()
    with zipfile.ZipFile(result, "w") as bundle:
        bundle.writestr("pyproject.toml", manifest or metadata(files))
        for name, value in files.items():
            bundle.writestr(updater.PREFIX + name, value)
        for name in extra:
            bundle.writestr(name, b"")
    return result.getvalue()


@pytest.fixture
def distribution(tmp_path, monkeypatch):
    folder = tmp_path / "test"
    monkeypatch.setattr(_release, "update_dir", lambda base: folder)
    monkeypatch.setattr(updater, "update_dir", lambda base: folder)
    monkeypatch.setattr(package, "BASE_VERSION", "0.98")
    files = {k: b"" for k in ("ida_mcp/__init__.py", "ida_mcp/api_core.py", "plugin/ida_auto_mcp.py",
                               "server.py", "recovery-guide.md", "_release.py", "updater.py", "hot_reload.py",
                               "__main__.py", "idalib_worker.py")}
    files["__init__.py"] = b'__version__ = "1.124"\n'
    files["ida_tool_schemas.json"] = json.dumps([
        dict(name=name) for name in ("plugin_update", "server_health", "idb_save")]).encode()
    responses = {"files": files}
    monkeypatch.setattr(package, "BASE_PACKAGE", tmp_path / "base")
    monkeypatch.setattr(updater, "_download", lambda: archive(**responses))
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


def test_duplicates_and_limits(monkeypatch, distribution):
    _, _, responses = distribution
    with pytest.raises(ValueError):
        updater._project(metadata({"A.py": b"", "a.py": b""}))
    with pytest.warns(UserWarning):
        duplicate = archive(responses["files"], extra=["pyproject.toml"])
    with pytest.raises(ValueError, match="Duplicate"):
        updater._read_release(duplicate, "0.98", True)
    responses["extra"] = ["../outside.py"]
    with pytest.raises(ValueError, match="manifest"):
        updater.prepare("install")
    responses.pop("extra")
    monkeypatch.setattr(updater, "MAX_CONTENT", 2)
    with pytest.raises(ValueError, match="too large"):
        updater.prepare("install")


def test_only_latest_asset_requested(monkeypatch):
    requests = []

    class Opener:
        def open(self, request, timeout):
            requests.append(request.full_url)
            return io.BytesIO(archive({"a.py": b""}))

    monkeypatch.setattr(updater, "build_opener", lambda handler: Opener())
    info, files = updater.prepare("check")
    assert info["version"] == "1.124" and files is None
    assert requests == ["https://github.com/gr0grig/ida-auto-mcp/releases/latest/download/ida-auto-mcp.zip"]
    updater.prepare("reload")
    assert len(requests) == 1
    monkeypatch.setattr(updater, "MAX_ARCHIVE", 10)
    with pytest.raises(ValueError, match="download limit"):
        updater.prepare("install")


def test_same_version_and_older_release_are_not_installed(distribution, monkeypatch):
    _, folder, _ = distribution
    for current in ("1.124", "1.4356"):
        monkeypatch.setattr(package, "BASE_VERSION", current)
        server = SimpleNamespace(version=current)
        info, files = updater.prepare("install")
        assert files is None
        result = updater.apply("install", (info, files), server)
        assert result["status"] == "current" and result["running_version"] == current
        assert not (folder / "current.json").exists()


def test_not_a_zip_or_missing_release(monkeypatch):
    from urllib.error import HTTPError

    monkeypatch.setattr(updater, "build_opener", lambda handler: SimpleNamespace(
        open=lambda *a, **k: io.BytesIO(b"not an archive")))
    with pytest.raises(ValueError, match="Invalid GitHub release"):
        updater.prepare("install")

    def missing(*a, **kw):
        raise HTTPError(updater.LATEST, 404, "missing", {}, None)

    monkeypatch.setattr(updater, "build_opener", lambda handler: SimpleNamespace(open=missing))
    with pytest.raises(ValueError, match="No stable"):
        updater.prepare("check")


def test_asset_redirects_are_limited_to_github():
    from urllib.request import Request

    redirect = updater._ReleaseRedirect().redirect_request
    for url in ["http://github.com/download", "https://example.org/download",
                "https://github.com/other/project/releases/download/v1.0/ida-auto-mcp.zip"]:
        with pytest.raises(ValueError):
            redirect(Request(updater.LATEST), None, 302, "", {}, url)
    url = updater.RELEASES + "/download/v1.124/" + updater.ASSET
    assert redirect(Request(updater.LATEST), None, 302, "", {}, url).full_url == url


def test_checked_in_file_hashes_match_the_runtime(tmp_path):
    import runpy
    script = Path(__file__).resolve().parents[1] / "scripts" / "prepare_update.py"
    # The source archive should also be testable on a machine without Git.
    version, files = updater._project((script.parents[1] / "pyproject.toml").read_bytes())
    path, expected = runpy.run_path(str(script))["render"]("src/ida_auto_mcp/" + name for name in files)
    assert path.read_text("utf-8") == expected
    assert version == package.BASE_VERSION and "updater.py" in files
    assert len(files) > 100
    build = runpy.run_path(str(script))["build_archive"]
    asset = build(tmp_path, expected)
    assert asset.name == updater.ASSET and asset.stat().st_size <= updater.MAX_ARCHIVE
    info, payload = updater._read_release(asset.read_bytes(), "0.0", True)
    assert info["version"] == version and payload.keys() == files.keys()
    assert build(tmp_path / "again", expected).read_bytes() == asset.read_bytes()


def test_bad_digest_and_unknown_action_do_not_install(distribution):
    _, folder, responses = distribution
    responses["manifest"] = metadata(responses["files"])
    responses["files"]["server.py"] = b"unexpected content"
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
    project = metadata(responses["files"])
    for before, after in [(b"ida-auto-mcp", b"other-app"), (b"[tool.ida-auto-mcp.files]", b"[unrelated]"),
                          (hashlib.sha256(b"").hexdigest().encode(), b"invalid")]:
        responses["manifest"] = project.replace(before, after)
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
    monkeypatch.setitem(sys.modules, "ida_auto_mcp.ida_mcp", previous)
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
