"""Live IDALib transport checks. Run with IDA_LIST_BENCH=1 for the timing matrix."""

import hashlib
import http.client
import json
import os
import statistics
import time

import pytest

from ida_auto_mcp import __version__
from test_reuse_bench import build as build, source, live_session

pytestmark = pytest.mark.skipif(
    os.name != "nt"
    or os.getenv("IDA_HEADLESS") != "1"
    or not os.getenv("MSVC_X86_BIN"),
    reason="requires isolated Windows IDALib",
)


def test_live_list_without_cache(build, tmp_path, monkeypatch):
    folder = tmp_path / "reuse"
    monkeypatch.setenv("IDA_AUTO_MCP_REUSE_DIR", str(folder))
    with live_session(build("decomp_scan")) as c:
        sent = []
        original = http.client.HTTPConnection.request

        def observe(conn, method, url, body=None, *args, **kwargs):
            payload = json.loads(body) if body else {}
            if payload.get("params", {}).get("name") == "list_funcs":
                sent.append((conn, payload["id"]))
            return original(conn, method, url, body, *args, **kwargs)

        monkeypatch.setattr(http.client.HTTPConnection, "request", observe)

        def rows(**query):
            result = c.call(
                "list_funcs", queries=dict(count=100, **query), max_output_chars=0
            )
            return result[0]["data"]

        before = rows()
        assert rows() == before and not folder.exists()
        assert len(sent) == 2 and sent[0][0] is sent[1][0]
        assert sent[0][1] != sent[1][1]
        assert (
            c.call("cache_control", action="configure", enabled=False)["settings"][
                "enabled"
            ]
            is False
        )
        ea = c.exports["raw_record"]
        c.python(f"assert ida_name.set_name({ea},'knownFunction',ida_name.SN_NOWARN)")
        assert c.call("analysis_wait")["finished"]
        after = rows()
        assert after != before
        expected = [item for item in after if item["name"] == "knownFunction"]
        assert len(expected) == 1 and int(expected[0]["addr"], 16) == int(ea, 16)
        assert rows(filter="knownFunction") == expected
        assert len(sent) == 4 and len({id(conn) for conn, _ in sent}) == 1
        # Simulate eviction between calls. A fresh connection must send a new request.
        sent[-1][0].close()
        assert rows() == after and len(sent) == 5
        assert sent[-1][0] is not sent[-2][0]
        assert not c.call("cache_control", action="stats")["disk_entries"]


@pytest.mark.skipif(os.getenv("IDA_LIST_BENCH") != "1", reason="opt-in timing workload")
@pytest.mark.parametrize("size", [48, 512])
def test_list_bench(build, tmp_path, monkeypatch, size):
    # Use this same file and test_reuse_bench.source with each archived runtime.
    monkeypatch.setenv("IDA_AUTO_MCP_REUSE_DIR", str(tmp_path / "reuse"))
    with live_session(source(build, tmp_path, "A", size), load_exports=False) as c:
        call = c.server.server.registry.methods["tools/call"]
        connect = http.client.HTTPConnection.connect
        opens = []

        def observe(conn):
            start = time.perf_counter_ns()
            connect(conn)
            opens.append((time.perf_counter_ns() - start) / 1e6)

        monkeypatch.setattr(http.client.HTTPConnection, "connect", observe)
        opts = dict(queries={"count": 100}, instance_id=c.instance, max_output_chars=0)
        if os.getenv("IDA_LIST_EXPLICIT") and __version__ != "1.52":
            assert not c.call("cache_control", action="configure", enabled=False)[
                "settings"
            ]["enabled"]
        times = []
        for i in range(161):
            start = time.perf_counter_ns()
            reply = call(name="list_funcs", arguments=opts)
            elapsed = (time.perf_counter_ns() - start) / 1e6
            assert not reply["isError"]
            result = reply["structuredContent"]
            if not i:
                ref = result
                assert len(ref[0]["data"]) == min(size + 1, 100)
                assert {row["name"].lstrip("_") for row in ref[0]["data"]} == {
                    f"record{k}" for k in range(min(size, 100))
                } | ({"extraA"} if size < 100 else set())
                cold = elapsed
                opens.clear()
            else:
                assert result == ref
                times.append(elapsed)

        print(
            json.dumps(
                dict(
                    version=__version__,
                    size=size,
                    cold=cold,
                    n=len(times),
                    median=statistics.median(times),
                    mean=statistics.mean(times),
                    p95=sorted(times)[151],
                    connects=len(opens),
                    connect_ms=sum(opens),
                    result=hashlib.sha256(
                        json.dumps(ref, sort_keys=True).encode()
                    ).hexdigest(),
                )
            )
        )
