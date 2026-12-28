"""Exercise central commands via the same JSON-RPC entry point as stdio."""

import os

import pytest

from ida_auto_mcp import __version__
from ida_auto_mcp.server import IdaAutoMcpServer


@pytest.fixture
def central(tmp_path):
    srv = IdaAutoMcpServer(str(tmp_path / "instances.json"))
    srv.central.folder = tmp_path / "updates"
    srv.central.folder.mkdir()
    srv.prepare()
    return srv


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
