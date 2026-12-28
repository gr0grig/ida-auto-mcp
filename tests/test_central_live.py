"""Two real shared stdio clients, one owned headless IDA database."""

from contextlib import contextmanager
import json
from multiprocessing import Pipe
import os
import threading
import time

import pytest

from ida_auto_mcp import __version__
from ida_auto_mcp.shared import _serve_client
from test_central_update import central as central, stage
from test_decomp_scan_gui import build as build


class Client:
    def __init__(self, pipe):
        self.pipe = pipe
        self.events = []

    def send(self, name, **args):
        self.pipe.send_bytes(
            json.dumps(
                dict(jsonrpc="2.0", method="tools/call", id=4, params=dict(name=name, arguments=args))
            ).encode()
        )

    def receive(self):
        while self.pipe.poll(30):
            msg = json.loads(self.pipe.recv_bytes())
            if "id" not in msg:
                self.events.append(msg["method"])
                continue
            assert "error" not in msg, msg
            assert msg["id"] == 4
            return msg["result"]
        pytest.fail("No shared server response")

    def call(self, name, **args):
        self.send(name, **args)
        result = self.receive()
        assert not result.get("isError"), result
        return result["structuredContent"]


@contextmanager
def connection(srv):
    pipe, other = Pipe()
    thread = threading.Thread(target=_serve_client, args=(srv.server, other), daemon=True)
    thread.start()
    try:
        client = Client(pipe)
        pipe.send_bytes(
            json.dumps(
                dict(
                    jsonrpc="2.0",
                    method="initialize",
                    id=4,
                    params=dict(protocolVersion="2025-03-26", capabilities={}, clientInfo={"name": "test"}),
                )
            ).encode()
        )
        init = client.receive()
        assert init["capabilities"]["tools"]["listChanged"]
        assert init["serverInfo"]["version"] == srv.server.version
        yield client
    finally:
        pipe.close()
        thread.join(10)
        assert not thread.is_alive()


def test_shared_clients_keep_ids_and_get_one_notification(central):
    with connection(central) as a, connection(central) as b:
        stage(central)
        assert a.call("server_update")["status"] == "updated"
        for c in (a, b):
            for _ in range(2):
                assert c.call("server_status")["running_version"] == "2.101"
            assert c.events == ["notifications/tools/list_changed"]
        with connection(central) as new:
            assert new.call("server_status")["generation"] == 1
            assert not new.events


@pytest.mark.skipif(
    os.environ.get("IDA_HEADLESS") != "1" or not os.environ.get("MSVC_X86_BIN"),
    reason="requires headless IDA and MSVC",
)
def test_shared_live_database(central, build, tmp_path):
    s = central
    manager = s.idalib_manager
    session = manager.spawn_session(str(build("decomp_scan")), unsafe=True)
    assert "instance_id" in session, session
    iid = session["instance_id"]
    target = dict(instance_id=iid)
    try:
        with connection(s) as a, connection(s) as b:
            before = a.call("server_status")
            row = before["workers"][iid]
            assert row["version"] == __version__ and row["pid"] == session["pid"], row
            assert a.call("analysis_wait", **target, timeout_sec=60)["finished"]
            health = a.call("server_health", **target)
            assert health["plugin_version"] == __version__
            assert b.call("server_status")["workers"][iid]["source"] == "observed"
            functions = a.call("list_funcs", **target, queries={"count": 5})
            assert functions["result"][0]["data"]
            context = a.call("py_context", action="create", **target)["context_id"]
            code = """import time
live_marker=7654321
end=time.monotonic()+2
while time.monotonic()<end:
    pass
print(live_marker)"""
            a.send("py_eval", **target, context_id=context, code=code)
            limit = time.monotonic() + 5
            while b.call("server_status")["active_requests"] != 1:
                assert time.monotonic() < limit and not a.pipe.poll(), a.receive()
                time.sleep(0.02)
            stage(s)
            assert b.call("server_update")["status"] == "deferred"
            assert b.call("server_status")["active_requests"] == 1
            reply = a.receive()
            assert "7654321" in reply["structuredContent"]["stdout"], reply
            assert b.call("server_update")["status"] == "updated"
            assert a.call("server_status")["server_pid"] == before["server_pid"]
            assert b.call("server_status")["running_version"] == "2.101"
            assert a.call("idalib_status", **target)["pid"] == session["pid"]
            assert a.call("list_funcs", **target, queries={"count": 5}) == functions
            damaged = stage(s, "2.102")
            (damaged / "server.py").write_bytes(b"bad")
            b.send("server_update")
            assert b.receive()["isError"]
            assert a.call("server_status")["running_version"] == "2.101"
            stage(s, "2.103")
            result = b.call("py_eval", **target, context_id=context, code="print(live_marker)")
            assert "7654321" in result["stdout"]
            after = a.call("server_health", **target)
            for key in ("idb_path", "module", "plugin_version", "ida_version"):
                assert after[key] == health[key]
            assert b.call("server_status")["running_version"] == "2.103"
            assert b.call("idalib_status", **target)["alive"]
            assert s.central.owner.idalib_manager is manager
            print(
                "IDA",
                health["ida_version"],
                "worker",
                session["pid"],
                "central",
                before["server_pid"],
                "context preserved",
            )
    finally:
        assert manager.close_session(iid).get("ok")


def test_shared_cancel_after_update(central, monkeypatch):
    from ida_auto_mcp.vendor.zeromcp.jsonrpc import get_current_cancel_event
    import sys

    stage(central)
    with connection(central) as a, connection(central) as b:
        module = sys.modules[type(central.central.owner).__module__]
        assert module.__name__.startswith("_ida_auto_live_")
        ready = threading.Barrier(3)
        release = threading.Event()

        def hold(args):
            event = get_current_cancel_event()
            ready.wait(5)
            if args["instance_id"] == "first":
                event.wait(5)
            else:
                release.wait(5)
            return {"cancelled": event.is_set()}

        monkeypatch.setattr(module.idalib_tools, "idalib_status", hold)
        a.send("idalib_status", instance_id="first")
        b.send("idalib_status", instance_id="second")
        ready.wait(5)
        try:
            a.pipe.send_bytes(
                b'{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":4}}'
            )
            assert a.pipe.poll(5)
            reply = json.loads(a.pipe.recv_bytes())
            assert reply["id"] == 4 and reply["error"]["code"] == -32800, reply
        finally:
            release.set()
        assert b.receive()["structuredContent"] == {"cancelled": False}
        assert a.call("server_status")["generation"] == 1
