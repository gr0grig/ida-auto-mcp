"""Tests for router.py — Request routing with mock HTTP."""

import json
import time
from unittest.mock import patch, MagicMock

import pytest

from ida_auto_mcp.registry import InstanceRegistry
from ida_auto_mcp.router import InstanceRouter

FP = {"algorithm": "sha256", "digest": "a" * 64}


@pytest.fixture
def router_env(tmp_path):
    """Return (registry, router, instance_id) with one registered instance."""
    reg = InstanceRegistry(str(tmp_path / "inst.json"))
    iid = reg.register(
        pid=42, port=7000, idb_path="/test.i64",
        binary_name="test.exe", host="127.0.0.1", input_fingerprint=FP,
    )
    router = InstanceRouter(reg)
    return reg, router, iid


class TestMissingInstanceId:
    def test_close_never_auto_selects(self, router_env):
        _, router, _ = router_env
        with patch.object(router, "_send_request") as send:
            result = router.route_request("tools/call", {"name": "ida_close", "arguments": {}})
            assert "instance_id" in result["error"]
            send.assert_not_called()

    def test_close_rejects_managed_workers(self, router_env):
        reg, router, _ = router_env
        iid = reg.register(pid=43, port=7001, idb_path="/worker.i64", type="idalib")
        with patch.object(router, "_send_request") as send:
            result = router.route_request("tools/call", {
                "name": "ida_close", "arguments": {"instance_id": iid, "expected_path": "/worker.i64"},
            })
            assert "idalib_close" in result["hint"]
            send.assert_not_called()

    def test_auto_selects_single_instance(self, router_env):
        """With 1 instance, missing instance_id should auto-select (not error)."""
        reg, router, iid = router_env
        resp = router.route_request("tools/call", {"arguments": {}})
        # Should NOT get "Missing instance_id" — may get connection error instead
        if "error" in resp:
            assert "instance_id" not in str(resp["error"]).lower()

    def test_error_with_multiple_instances(self, tmp_path):
        """With 2+ instances, missing instance_id should error."""
        reg = InstanceRegistry(str(tmp_path / "inst.json"))
        reg.register(pid=42, port=7000, idb_path="/a.i64",
                     binary_name="a.exe", host="127.0.0.1")
        reg.register(pid=43, port=7001, idb_path="/b.i64",
                     binary_name="b.exe", host="127.0.0.1")
        router = InstanceRouter(reg)
        resp = router.route_request("tools/call", {"arguments": {}})
        assert "error" in resp
        assert "instance_id" in resp["error"]


class TestNonexistentInstance:
    def test_nonexistent_instance_error(self, router_env):
        _, router, _ = router_env
        resp = router.route_request("tools/call",
                                    {"arguments": {"instance_id": "nope"}})
        assert "error" in resp
        assert "not found" in resp["error"]


class TestExpiredInstance:
    def test_expired_with_reason_and_replacements(self, router_env):
        reg, router, iid = router_env
        # Register a replacement then expire the original
        iid2 = reg.register(pid=43, port=7001, idb_path="/test2.i64",
                            binary_name="test.exe", host="127.0.0.1")
        reg.expire_instance(iid, reason="binary_changed", replaced_by=iid2)
        resp = router.route_request("tools/call",
                                    {"arguments": {"instance_id": iid}})
        assert "error" in resp
        assert resp["reason"] == "binary_changed"
        assert any(r["id"] == iid2 for r in resp.get("replacements", []))


class TestBinaryPathVerification:
    def _mock_metadata(self, module_name):
        return {"module": module_name, "input_fingerprint": FP}

    def test_match(self, router_env):
        _, router, iid = router_env
        with patch("ida_auto_mcp.router.query_binary_identity",
                   return_value=self._mock_metadata("test.exe")):
            result = router._verify_binary_path(
                iid, {"binary_name": "test.exe", "host": "127.0.0.1", "port": 7000, "input_fingerprint": FP})
        assert result is True

    def test_mismatch(self, router_env):
        _, router, iid = router_env
        with patch("ida_auto_mcp.router.query_binary_identity",
                   return_value=self._mock_metadata("other.exe")):
            result = router._verify_binary_path(
                iid, {"binary_name": "test.exe", "host": "127.0.0.1", "port": 7000, "input_fingerprint": FP})
        assert result is False

    def test_query_fails_returns_false(self, router_env):
        """When identity cannot be verified, do not forward requests."""
        _, router, iid = router_env
        with patch("ida_auto_mcp.router.query_binary_identity",
                   return_value=None):
            result = router._verify_binary_path(
                iid, {"binary_name": "test.exe", "host": "127.0.0.1", "port": 7000, "input_fingerprint": FP})
        assert result is False


class TestVerificationCache:
    def test_cache_hit(self, router_env):
        _, router, iid = router_env
        with patch("ida_auto_mcp.router.query_binary_identity",
                   return_value={"module": "test.exe", "input_fingerprint": FP}) as mock_query:
            info = {"binary_name": "test.exe", "host": "127.0.0.1", "port": 7000, "input_fingerprint": FP}
            router._verify_binary_path(iid, info)
            router._verify_binary_path(iid, info)
            assert mock_query.call_count == 1  # cached

    def test_cache_expiry(self, router_env):
        _, router, iid = router_env
        router._cache_timeout = 0  # expire immediately
        with patch("ida_auto_mcp.router.query_binary_identity",
                   return_value={"module": "test.exe", "input_fingerprint": FP}) as mock_query:
            info = {"binary_name": "test.exe", "host": "127.0.0.1", "port": 7000, "input_fingerprint": FP}
            router._verify_binary_path(iid, info)
            time.sleep(0.01)
            router._verify_binary_path(iid, info)
            assert mock_query.call_count == 2  # cache expired

    def test_failed_identity_read_stays_blocked(self, router_env):
        """Failed queries must not grant a window of unchecked routing."""
        _, router, iid = router_env
        info = {"binary_name": "test.exe", "host": "127.0.0.1", "port": 7000, "input_fingerprint": FP}
        with patch("ida_auto_mcp.router.query_binary_identity",
                   return_value=None):
            first = router._verify_binary_path(iid, info)
            second = router._verify_binary_path(iid, info)
        assert first is False
        assert second is False


class TestSendRequest:
    def test_strips_instance_id(self, router_env):
        _, router, iid = router_env
        response_data = json.dumps({
            "jsonrpc": "2.0",
            "result": {"data": "ok"},
            "id": 1,
        }).encode()

        mock_response = MagicMock()
        mock_response.read.return_value = response_data
        mock_conn = MagicMock()
        mock_conn.getresponse.return_value = mock_response

        with patch("ida_auto_mcp.router.query_binary_identity",
                   return_value={"module": "test.exe", "input_fingerprint": FP}):
            with patch("http.client.HTTPConnection", return_value=mock_conn):
                resp = router.route_request("tools/call", {
                    "arguments": {"instance_id": iid, "addr": "0x1000"}
                })

        assert resp == {"data": "ok"}
        # Verify instance_id was stripped from the forwarded request
        call_args = mock_conn.request.call_args
        body = json.loads(call_args[0][2])
        assert "instance_id" not in body["params"]["arguments"]

    def test_ssrf_blocked(self, router_env):
        _, router, _ = router_env
        resp = router._send_request(
            {"host": "10.0.0.1", "port": 80}, "tools/call", {})
        assert "error" in resp
        assert "refused" in resp["error"]

    def test_connection_failure(self, router_env):
        _, router, iid = router_env
        with patch("ida_auto_mcp.router.query_binary_identity",
                   return_value={"module": "test.exe", "input_fingerprint": FP}):
            with patch("http.client.HTTPConnection",
                       side_effect=ConnectionRefusedError):
                resp = router.route_request("tools/call", {
                    "arguments": {"instance_id": iid}
                })
        assert "error" in resp

    def test_connection_closed_on_error(self, router_env):
        """The socket must be released even when the request raises."""
        _, router, _ = router_env
        mock_conn = MagicMock()
        mock_conn.request.side_effect = OSError("boom")
        with patch("http.client.HTTPConnection", return_value=mock_conn):
            resp = router._send_request(
                {"host": "127.0.0.1", "port": 7000}, "tools/call", {})
        assert "error" in resp
        mock_conn.close.assert_called_once()

    @pytest.mark.parametrize("phase", ["connect", "send", "response", "body", "decode"])
    def test_transport_failure_reports_delivery_stage(self, router_env, phase):
        _, router, _ = router_env
        conn = MagicMock()
        if phase == "decode":
            conn.getresponse.return_value.read.return_value = b"incomplete JSON"
        else:
            failing_call = {"connect": conn.connect, "send": conn.request,
                            "response": conn.getresponse, "body": conn.getresponse.return_value.read}[phase]
            failing_call.side_effect = TimeoutError("private endpoint details")
        with patch("http.client.HTTPConnection", return_value=conn):
            result = router._send_request({"port": 7000}, "tools/call", {"name": "idb_save"})
        assert result["phase"] == ("response" if phase in ("body", "decode") else phase)
        assert "private" not in result["error"]
        if phase == "connect":
            conn.request.assert_not_called()
            assert "hint" not in result and "request_id" not in result
        else:
            conn.request.assert_called_once()
            assert result["request_id"] == json.loads(conn.request.call_args.args[2])["id"]
            assert result["operation_id"] in result["request_id"]
            assert "Verify" in result["hint"]
        conn.close.assert_called_once()

    def test_connection_closed_on_success(self, router_env):
        _, router, _ = router_env
        mock_response = MagicMock()
        mock_response.read.return_value = json.dumps({"result": {"ok": True}}).encode()
        mock_conn = MagicMock()
        mock_conn.getresponse.return_value = mock_response
        with patch("http.client.HTTPConnection", return_value=mock_conn):
            resp = router._send_request(
                {"host": "127.0.0.1", "port": 7000}, "tools/call", {})
        assert resp == {"ok": True}
        mock_conn.close.assert_called_once()


def test_discard_missing_metadata(router_env,tmp_path):
    reg,router,_=router_env
    path=str(tmp_path/"discard.i64")
    iid=reg.register(pid=44,port=7002,idb_path=path,binary_name="unknown",type="gui")
    kw=dict(instance_id=iid,expected_path=path,expected_pid=44,save=False)
    def route(**changes):
        return router.route_request("tools/call",dict(name="ida_close",arguments=dict(kw,**changes)))
    with patch.object(router,"_send_request",return_value={"sent":True}):
        assert route()["sent"]
        assert route(save=True)["reason"]=="registration_missing_identity"
        assert "error" in route(expected_pid=45)
        assert "error" in route(expected_path=path+"x")
        with patch.object(router,"_identity_error",return_value="loaded_identity_missing"):
            assert route()["sent"]
        with patch.object(router,"_identity_error",return_value="identity_mismatch"):
            assert route()["reason"]=="identity_mismatch"


def test_missing_identity_status_requires_exact_listener(router_env):
    reg,router,_=router_env
    iid=reg.register(pid=45,port=7004,idb_path="/broken.i64",binary_name="unknown")
    def route(name):
        return router.route_request("tools/call",dict(name=name,arguments=dict(instance_id=iid)))
    listener={"pid":45,"idb_path":"/broken.i64","input_fingerprint":None}
    with patch("ida_auto_mcp.router.query_binary_identity",return_value=listener),patch.object(router,"_send_request",return_value={"sent":True}):
        assert route("operation_status")["sent"]
        assert route("cancel_operation")["reason"]=="registration_missing_identity"
        listener["pid"]=46
        assert route("operation_status")["reason"]=="registration_missing_identity"


@pytest.mark.parametrize("stage", ["identity","connect","response"])
def test_protected_native_deadline_does_not_replay(router_env,stage):
    import threading
    _,router,_=router_env
    conn=MagicMock()
    release,closed,cancel=threading.Event(),threading.Event(),threading.Event()
    stalled = conn.connect if stage=="connect" else conn.getresponse
    stalled.side_effect=lambda:release.wait(5)
    conn.close.side_effect=closed.set
    args=dict(name="set_type",arguments=dict(edits=json.dumps(dict(preserve_locals=True)),timeout_sec=1))
    def identity(*args,**kwargs):
        if stage=="identity":
            release.wait(5)
    with patch.object(router,"_identity_error",side_effect=identity),patch("http.client.HTTPConnection",return_value=conn),patch.object(router,"_send_cancellation",
                                                                         side_effect=lambda *a:cancel.set()) as signal:
        start=time.monotonic()
        try:
            response=router.route_request("tools/call",args)
            assert time.monotonic()-start<1.5
            assert response["timed_out"] and response["pending"] == (stage=="response")
            if stage=="response":
                assert response["applied"] is None and cancel.wait(1)
                sent=json.loads(conn.request.call_args.args[2])
                assert signal.call_args.args[2]==sent["id"]==response["request_id"]
                assert response["operation_id"] in sent["id"]
            else:
                assert response["applied"] is False
        finally:
            release.set()
            if stage!="identity":
                assert closed.wait(2)
        assert conn.request.call_count==int(stage=="response")


def test_idle_list_socket_exclusive_and_bounded(router_env):
    import socket

    _, router, _ = router_env
    left, right = socket.socketpair()
    with left, right:
        conn = MagicMock(sock=left)
        router._park_list_connection("worker", conn)
        assert router._take_list_connection("worker") is conn
        assert router._take_list_connection("worker") is None
        router._park_list_connection("worker", conn)
        assert router._take_list_connection("other") is None
        conn.close.assert_called_once()
        replacement = MagicMock(sock=left)
        router._park_list_connection("worker", replacement)
        right.close()
        assert router._take_list_connection("worker") is None
        replacement.close.assert_called_once()


def test_list_transport_registration_and_scope(router_env):
    reg, router, iid = router_env
    info = dict(reg.get_instance(iid), type="idalib")

    def key(method="tools/call", name="list_funcs", **changes):
        with patch.object(router, "_exchange") as exchange:
            router._send_request(dict(info, **changes), method, {"name": name})
            return exchange.call_args.args[-1]

    original = key()
    assert original and original == key()
    for change in (dict(pid=43), dict(port=7002), dict(registered_at="new"),
                   dict(idb_path="/other.i64"), dict(input_fingerprint=dict(FP, digest="b"*64))):
        assert key(**change) != original
    assert key(type="gui") is None and key(input_fingerprint=None) is None
    assert key(method="resources/read") is None
    for name in ("idb_save", "pseudocode_check", "decomp_scan", "rename", "cancel_operation"):
        assert key(name=name) is None


@pytest.mark.parametrize("failure", ["wrong_id", "disconnect", "legacy", "cancelled"])
def test_list_transport_never_replays_or_keeps_failed_connections(router_env, failure):
    from ida_auto_mcp.router import RequestCancelledError
    import threading

    reg, router, iid = router_env
    info = dict(reg.get_instance(iid), type="idalib")
    conn = MagicMock()
    reply = conn.getresponse.return_value
    reply.status = 200
    reply.will_close = False
    reply.getheader.return_value = None if failure == "legacy" else "list_funcs"
    event = threading.Event()

    def respond():
        if failure == "disconnect":
            raise ConnectionResetError()
        if failure == "cancelled":
            event.set()
        return json.dumps({"id": "wrong" if failure == "wrong_id" else "abc", "result": {"ok": True}}).encode()

    reply.read.side_effect = respond
    with patch.object(router, "_take_list_connection", return_value=conn):
        def send():
            return router._send_request(info, "tools/call", {"name": "list_funcs"}, ("abc", event))
        if failure == "cancelled":
            with pytest.raises(RequestCancelledError):
                send()
        elif failure == "legacy":
            assert send() == {"ok": True}
        else:
            assert send()["phase"] == "response"
    conn.request.assert_called_once()
    conn.close.assert_called_once()
    assert router._idle_list is None


@pytest.mark.parametrize("seconds", [1, 120, 900])
def test_py_eval_explicit_timeout_cancels_only_sent_request(router_env, seconds):
    _, router, _ = router_env
    conn = MagicMock()
    conn.getresponse.side_effect = TimeoutError("private endpoint")
    params = {"name": "py_eval", "arguments": {"timeout_sec": seconds, "code": "print(1)"}}
    with patch("http.client.HTTPConnection", return_value=conn) as create, \
            patch.object(router, "_send_cancellation") as cancel:
        result = router._send_request({"port": 7000}, "tools/call", params)
    assert create.call_args.kwargs["timeout"] == seconds + 5
    conn.request.assert_called_once()
    request_id = json.loads(conn.request.call_args.args[2])["id"]
    cancel.assert_called_once_with("127.0.0.1", 7000, request_id, reason="py_eval transport timeout")
    assert result["operation_id"] == request_id.removeprefix("ida-auto-")
    assert result["timed_out"] and result["applied"] is None
    assert "operation_status" in result["hint"] and "private" not in str(result)
    conn.close.assert_called_once()


@pytest.mark.parametrize("name,seconds,expected", [
    ("idb_save", 10, 300), ("idb_save", 3600, 3660), ("set_type", 1, 300),
    ("py_eval", None, 300), ("py_eval", True, 300), ("py_eval", 901, 300),
])
def test_py_eval_timeout_excludes_other_calls(router_env, name, seconds, expected):
    _, router, _ = router_env
    conn = MagicMock()
    conn.getresponse.side_effect = TimeoutError()
    args = {} if seconds is None else {"timeout_sec": seconds}
    with patch("http.client.HTTPConnection", return_value=conn) as create, \
            patch.object(router, "_send_cancellation") as cancel:
        router._send_request({"port": 7000}, "tools/call", {"name": name, "arguments": args})
    assert create.call_args.kwargs["timeout"] == expected
    cancel.assert_not_called()


def test_py_eval_silent_worker_receives_exact_cancellation(router_env):
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    _, router, _ = router_env
    received = []
    release = threading.Event()

    class Worker(BaseHTTPRequestHandler):
        def do_POST(self):
            payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            received.append(payload)
            if payload["method"] == "tools/call":
                release.wait(12)
                return
            self.send_response(204)
            self.end_headers()
            release.set()

    with ThreadingHTTPServer(("127.0.0.1", 0), Worker) as httpd:
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            result = router._send_request({"port": httpd.server_port}, "tools/call",
                                          {"name": "py_eval", "arguments": {"timeout_sec": 1, "code": "pass"}})
            assert result["timed_out"] and result["phase"] == "response"
            request, cancel = received
            assert cancel["method"] == "notifications/cancelled"
            assert cancel["params"]["requestId"] == request["id"] == result["request_id"]
            assert cancel["params"]["reason"] == "py_eval transport timeout"
        finally:
            release.set()
            httpd.shutdown()
            thread.join(2)
