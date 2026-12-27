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
