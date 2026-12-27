"""Real MCP round trips. IDA and log files live under the temporary profile."""

import json
from pathlib import Path

from test_decomp_scan_gui import build as build, live_session, pytestmark as pytestmark


def test_debug_logging_real_worker(build):
    with live_session(build("decomp_callsite")) as c:

        def call(idx, tool, **args):
            frame = dict(
                jsonrpc="2.0",
                id=idx,
                method="tools/call",
                params=dict(name=tool, arguments=dict(instance_id=c.instance, **args)),
            )
            response = c.server.server.registry.dispatch(json.dumps(frame).encode())
            return frame, response

        def setting(idx, **args):
            return call(idx, "debug_logs", **args)[1]["result"]["structuredContent"]

        initial = setting(0)
        assert not initial["enabled"]
        path = Path(initial["file"])
        assert not path.exists()
        assert setting(1, action="enable", level="full")["enabled"]

        expected = []

        def checked(idx, tool, **args):
            req, resp = call(idx, tool, **args)
            expected.extend((req, resp))
            return resp["result"]

        text = "Проверка UTF-8 🔎"
        r = checked(2, "py_eval", code=f"print('{text}' * 10000)", max_output_chars=0)
        assert r["structuredContent"]["stdout"].strip() == text * 10000
        assert checked(3, "server_health")["structuredContent"]["plugin_version"]
        assert checked(4, "py_eval", code="raise ValueError('controlled error')")["structuredContent"][
            "stderr"
        ]
        result = checked(5, "py_eval", code="print('Ж'*40000)", max_output_chars=1200)
        cache = result["content"][0]["text"].split("\ncache_id: ", 1)[1].splitlines()[0]
        req = dict(
            jsonrpc="2.0",
            id=6,
            method="tools/call",
            params=dict(
                name="get_cached_output",
                arguments=dict(cache_id=cache, offset=0, size=0),
            ),
        )
        resp = c.server.server.registry.dispatch(req)
        assert "Ж" * 40000 in resp["result"]["structuredContent"]["chunk"]
        expected.extend((req, resp))
        events = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        assert [e["payload"] for e in events] == expected
        assert all(e["instances"] == [c.instance] for e in events)
        assert events[5]["failed"]
        assert not setting(7, action="disable")["enabled"]
        saved = path.read_bytes()
        assert call(8, "server_health")[1]["result"]["structuredContent"]["plugin_version"]
        assert path.read_bytes() == saved


def test_legacy_and_central_calls_share_policy_without_duplicate_payloads(build):
    import http.client
    import uuid

    from test_debug_logs import policy, request, rows, send

    with live_session(build("decomp_callsite")) as c:
        s = c.server
        info = s.registry.get_instance(c.instance)
        addr = c.exports["one_value"]

        def legacy(name, **args):
            frame = request(name, "ida-auto-" + uuid.uuid4().hex, **args)
            conn = http.client.HTTPConnection(info["host"], info["port"], timeout=60)
            try:
                conn.request("POST", "/mcp", json.dumps(frame), {"Content-Type": "application/json"})
                reply = json.loads(conn.getresponse().read())
            finally:
                conn.close()
            assert frame["id"] == reply["id"]
            return frame, reply

        def worker_events():
            return [r for r in rows(s) if r.get("source") == "worker"]

        legacy("server_health")
        assert not rows(s)
        policy(s, action="enable", scope="global", level="full")
        pair = legacy("decompile", addr=addr, timeout_sec=60)
        assert pair[1]["result"]["structuredContent"]["code"]
        records = worker_events()
        assert [r["payload"] for r in records] == list(pair)
        assert records[0]["call"] == records[1]["call"]
        assert all(r["instances"] == [c.instance] and r["client"] is None for r in records)

        modern = request("decompile", 24, instance_id=c.instance, addr=addr, timeout_sec=60)
        response = send(s, modern)
        assert response["result"]["structuredContent"]["code"]
        assert worker_events() == records
        assert [r["payload"] for r in rows(s) if not r.get("source")] == [modern, response]

        policy(s, action="disable", instance_id=c.instance)
        assert legacy("server_health")[1]["result"]["structuredContent"]["status"] == "ok"
        assert worker_events() == records
        policy(s, action="enable", instance_id=c.instance, level="errors")
        legacy("server_health")
        legacy("nonexistent_observer_test")
        tail = worker_events()[len(records):]
        assert len(tail) == 1 and tail[0]["failed"] and "payload" not in tail[0]
        policy(s, action="inherit", instance_id=c.instance)
        pair = legacy("server_health")
        assert [r["payload"] for r in worker_events()[-2:]] == list(pair)
        policy(s, action="disable", scope="global")
        count = len(rows(s))
        legacy("server_health")
        assert len(rows(s)) == count
