"""Exercise central commands via the same JSON-RPC entry point as stdio."""

import os
import sys
import threading
from pathlib import Path

from ida_auto_mcp import updater
from ida_auto_mcp.cache import get_cache

import pytest

from ida_auto_mcp import __version__
from ida_auto_mcp.server import IdaAutoMcpServer


@pytest.fixture
def central(tmp_path):
    srv = IdaAutoMcpServer(str(tmp_path / "instances.json"))
    srv.central.folder = tmp_path / "updates"
    srv.central.folder.mkdir()
    srv.prepare()
    yield srv
    if srv.central.runtime:
        srv.central.runtime.close()


def rpc(srv, method, params, rid=1):
    reply = srv.server.registry.dispatch(dict(jsonrpc="2.0", method=method, id=rid, params=params))
    assert "error" not in reply, reply
    return reply["result"]


def call(srv, name, **args):
    return rpc(srv, "tools/call", dict(name=name, arguments=args))["structuredContent"]


def test_status_passive(central, monkeypatch):
    s = central
    monkeypatch.setattr(
        s.router, "route_request", lambda *a, **kw: pytest.fail("worker contacted"), raising=False
    )
    assert "server_status" in {i["name"] for i in rpc(s, "tools/list", {})["tools"]}
    iid = s.registry.register(os.getpid(), 32223, "example.i64", plugin_version="1.11")
    old = s.registry.register(os.getpid(), 32224, "legacy.i64")
    status = call(s, "server_status")
    assert status["server_pid"] == os.getpid()
    assert status["running_version"] == status["installed_version"] == __version__
    assert status["workers"][iid]["version"] == "1.11"
    assert status["workers"][old]["version"] is None
    s.central.observe(iid, s.registry.peek_instances()[iid], dict(plugin_version="1.20"))
    assert call(s, "server_status", instance_id=iid)["workers"] == {
        iid: dict(version="1.20", pid=os.getpid(), source="observed", type="gui")
    }
    s.registry.unregister(iid)
    assert "error" in call(s, "server_status", instance_id=iid)
    assert s.registry.register(os.getpid(), 32223, "example.i64", plugin_version="1.21") == iid
    assert call(s, "server_status")["workers"][iid]["version"] == "1.21"
    assert "error" in call(s, "server_status", instance_id=4)


def stage(srv, version="2.101", patch=None):
    root = Path(__file__).resolve().parents[1]
    _, names = updater._project((root / "pyproject.toml").read_bytes())
    files = {key: (root / "src/ida_auto_mcp" / key).read_bytes() for key in names}
    files["__init__.py"] = files["__init__.py"].replace(f'"{__version__}"'.encode(), f'"{version}"'.encode())
    files["recovery-guide.md"] += f"\nLive guide {version}\n".encode()
    files["server.py"] += b'\nSTATUS = dict(STATUS, description="Live status")\n'
    if patch:
        patch(files)
    info = dict(format=1, version=version, sha256=updater.digest_files(files))
    path = updater._stage(srv.central.folder, info, files)
    updater._publish(srv.central.folder, info)
    return path


def test_manual_and_auto(central):
    s = central
    manager = s.idalib_manager
    ref = get_cache().store("still available", tool_name="example", instance_id="id")
    s._tool_cache["custom_ext"] = {"name": "custom_ext", "inputSchema": {"type": "object"}}
    s._extension_names.add("custom_ext")
    stage(s)
    assert call(s, "server_status")["update_available"]
    assert call(s, "server_update", action="check")["status"] == "available"
    assert call(s, "server_update", path="C:/bad").get("error")
    changed = call(s, "server_update")
    assert changed["status"] == "updated", changed
    assert changed["previous_version"] == __version__
    assert s.central.owner.idalib_manager is manager
    assert s.central.owner.read_views is s.read_views
    assert s.central.owner.server.stdio_client is s.server.stdio_client
    tools = {i["name"]: i for i in rpc(s, "tools/list", {})["tools"]}
    assert "custom_ext" in tools
    assert tools["server_status"]["description"] == "Live status"
    assert call(s, "get_cached_output", cache_id=ref)["chunk"] == "still available"
    first = s.central.runtime.prefix
    assert call(s, "server_update")["status"] == "current"
    stage(s, "2.102")
    init = rpc(s, "initialize", dict(protocolVersion="2025-03-26", capabilities={}, clientInfo={}))
    assert init["serverInfo"]["version"] == "2.102"
    assert "Live guide 2.102" in init["instructions"]
    assert first not in sys.modules
    assert call(s, "server_status")["generation"] == 2
    stage(s, "2.99")
    assert call(s, "server_update")["status"] == "ahead"
    assert call(s, "server_status")["running_version"] == "2.102"


@pytest.mark.parametrize("reason", ["digest", "import", "abi", "catalogue"])
def test_failed_update_keeps_host(central, reason):
    s = central

    def damage(files):
        if reason == "import":
            files["server.py"] += b'\nraise RuntimeError("bad candidate")\n'
        if reason == "abi":
            files["server.py"] += b"\nCENTRAL_ABI=10\n"
        if reason == "catalogue":
            files["ida_tool_schemas.json"] = b"[]"

    path = stage(s, patch=damage)
    if reason == "digest":
        (path / "server.py").write_bytes(b"")
    previous = set(sys.modules)
    failed = call(s, "server_update")
    assert failed["status"] == "failed" and failed["error"]
    assert not [k for k in set(sys.modules) - previous if k.startswith("_ida_auto_live_")]
    assert call(s, "server_status")["last_error"] == failed["error"]
    assert s.central.owner is s
    assert rpc(s, "ping", {}) == {}
    stage(s, "2.102")
    assert rpc(s, "ping", {}) == {}
    status = call(s, "server_status")
    assert status["running_version"] == "2.102" and status["last_error"] is None, status


def test_busy_call_finishes_on_original_generation(central):
    s = central
    started, release = threading.Event(), threading.Event()

    def blocked():
        started.set()
        assert release.wait(10)
        return s.server.version

    s.server.registry.methods["blocked"] = blocked
    results = []
    t = threading.Thread(target=lambda: results.append(rpc(s, "blocked", {}, 7)))
    t.start()
    try:
        assert started.wait(5)
        stage(s)
        assert call(s, "server_update")["status"] == "deferred"
        assert call(s, "server_status")["active_requests"] == 1
    finally:
        release.set()
        t.join(10)
    assert results == [__version__]
    rpc(s, "ping", {})
    assert call(s, "server_status")["running_version"] == "2.101"


def test_invalid_pointer_and_changed_selection(central, monkeypatch):
    from ida_auto_mcp.central_runtime import Generation

    s = central
    (s.central.folder / "current.json").write_bytes(b"not json")
    assert call(s, "server_status")["last_error"]
    assert call(s, "server_update")["status"] == "failed"
    assert rpc(s, "ping", {}) == {}
    stage(s)
    original = Generation.prepare

    def changed(self, control):
        candidate = original(self, control)
        stage(s, "2.103")
        return candidate

    with monkeypatch.context() as m:
        m.setattr(Generation, "prepare", changed)
        assert "changed" in call(s, "server_update")["error"]
    assert s.central.owner is s
    assert call(s, "server_update")["running_version"] == "2.103"


def test_failed_auto_no_retry_until_manual(central, monkeypatch):
    from ida_auto_mcp.central_runtime import Generation

    s = central
    stage(s)
    tries = []

    def broken(*args):
        tries.append(1)
        raise SystemExit(2)

    with monkeypatch.context() as m:
        m.setattr(Generation, "prepare", broken)
        for _ in range(3):
            assert rpc(s, "ping", {}) == {}
        assert tries == [1]
        assert "SystemExit" in call(s, "server_status")["last_error"]
    assert call(s, "server_update")["status"] == "updated"


def test_live_upgrade_from_pre_batch_registry(central, monkeypatch):
    s = central
    iid = s.registry.register(os.getpid(), 32223, "example.i64", plugin_version="1.66")
    original = s.registry
    # A host up to 1.67 pins the original class while the new generation owns health.py.
    monkeypatch.delattr(type(original), "expire_dead")
    stage(s)
    assert call(s, "server_update")["status"] == "updated"
    assert s.central.owner.registry is original
    assert iid in str(call(s, "list_instances"))
    assert call(s, "server_status")["workers"][iid]["version"] == "1.66"


def test_discovery_before_initialize(central):
    result = rpc(central, "server/discover", {"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}})
    init = rpc(central, "initialize", dict(protocolVersion="2025-06-18", capabilities={}, clientInfo={}))
    assert init["protocolVersion"] in result["supportedVersions"]
    assert result["capabilities"] == init["capabilities"]
    assert result["_meta"]["io.modelcontextprotocol/serverInfo"] == init["serverInfo"]
    assert result["instructions"] == init["instructions"]


def test_health_retry_and_passive_stale_status(central, monkeypatch):
    from unittest.mock import Mock
    from ida_auto_mcp import health, router

    fp = dict(algorithm="sha256", digest="b8" * 32)
    iid = central.registry.register(os.getpid(), 32223, "example.i64", binary_name="fixture", input_fingerprint=fp)
    request = dict(name="server_health", arguments=dict(instance_id=iid))
    forward = Mock(return_value={"ok": True})
    monkeypatch.setattr(central.router, "_send_request", forward)
    check = Mock(return_value=None)
    monkeypatch.setattr(router, "query_binary_identity", check)
    monkeypatch.setattr(health, "is_process_alive", lambda pid: False)
    status = call(central, "server_status")
    assert iid in status["stale_workers"] and iid not in status["workers"]
    check.assert_not_called()
    assert central.router.route_request("tools/call", request)["reason"] == "instance_unavailable"
    monkeypatch.setattr(health, "is_process_alive", lambda pid: True)
    identity = dict(module="fixture", input_fingerprint=fp)
    # The control listener probe is diagnostic only and cannot authorize dispatch.
    check.side_effect = [None, identity, dict(identity, module="wrong"), None, None, identity]
    assert central.router.route_request("tools/call", request)["reason"] == "identity_mismatch"
    forward.assert_not_called()
    assert central.router.route_request("tools/call", request)["ok"]
    forward.assert_called_once()
