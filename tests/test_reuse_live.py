import os
import pytest

from test_decomp_scan_gui import build as build, live_session
from ida_auto_mcp.read_generation import current

pytestmark = pytest.mark.skipif(
    os.name != "nt" or os.getenv("IDA_HEADLESS") != "1" or not os.getenv("MSVC_X86_BIN"),
    reason="Windows IDALib generation tests",
)


@pytest.fixture(autouse=True)
def private_storage(tmp_path, monkeypatch):
    monkeypatch.setenv("IDA_AUTO_MCP_REUSE_DIR", str(tmp_path / "reuse"))


def test_generation(build):
    with live_session(build("decomp_scan")) as c:
        info = c.server.registry.get_instance(c.instance)
        opts = dict(queries={"count": 100})

        def read():
            return current(info, "list_funcs")

        c.call("list_funcs", **opts)
        first = read()
        assert first, info
        assert not current(dict(info, type="gui"), "list_funcs")
        assert not current(info, "pseudocode_check")
        c.call("list_funcs", **opts)
        assert read() == first
        c.python("pass")
        assert read() != first
        before = read()
        c.python(f"assert idc.set_cmt({c.exports['raw_record']},'manual',0)")
        c.call("analysis_wait")
        assert read() and before != read()
    assert not read()


def test_cache_routing(build, monkeypatch):
    from ida_auto_mcp.server import IdaAutoMcpServer

    with live_session(build("decomp_scan")) as c:
        config = c.call("cache_control", action="status")
        assert config["settings"]["enabled"]
        router = c.server.router
        original = router._send_request
        sent = []

        def spy(info, method, params, *rest):
            sent.append(params.get("name"))
            return original(info, method, params, *rest)

        monkeypatch.setattr(router, "_send_request", spy)

        def read():
            return c.call("list_funcs", queries={"count": 100}, max_output_chars=0)

        first = read()
        assert first == read()
        stats = c.call("cache_control", action="stats")
        assert stats["availability"]["eligible_now"] and stats["availability"]["reason"] == "ready"
        assert "list_funcs" in stats["availability"]["eligible_tools"]
        assert sent.count("list_funcs") == 1, (sent, stats)
        assert stats["process_counts"]["ram_hits"] == 1
        import time
        from ida_auto_mcp.read_generation import MAX_AGE
        time.sleep(MAX_AGE + 0.1)
        assert c.call("cache_control", action="status")["availability"]["reason"] == "marker_expired"
        assert first == read()
        refreshed = c.call("cache_control", action="stats")
        assert refreshed["process_counts"]["ram_hits"] == 2 and sent.count("list_funcs") == 1
        other = IdaAutoMcpServer()
        c.server = other
        assert first == read()
        assert c.call("cache_control", action="stats")["process_counts"]["disk_hits"] == 1
        c.call("cache_control", action="verify")
        assert read() == first == read()
        assert c.call("cache_control", action="stats")["process_counts"]["verified"] == 1
        ea = c.exports["raw_record"]
        c.python(f"assert ida_name.set_name({ea},'knownFunction',ida_name.SN_NOWARN)")
        c.call("analysis_wait")
        assert read() != first and "knownFunction" in str(read())
        c.call("cache_control", action="configure", verify=False, disk_mb=0)
        assert read() == read()
        assert not c.call("cache_control", action="stats")["disk_entries"]
        c.call("cache_control", action="stop")
        assert not c.call("cache_control", action="status")["settings"]["enabled"]


def test_detached_views(build):
    from test_bulk_evidence_live import reject

    with live_session(build("decomp_scan")) as c:
        c.call("cache_control", action="configure", enabled=True)
        addr = c.exports["raw_record"]
        args = dict(tool="function_observation", params=dict(addr=addr), max_output_chars=0)
        first = c.call("cache_read", **args)
        assert first["result"]["passes"] == 1
        assert first["result"]["lines"] == c.call("cache_read", path=["lines"], **args)["result"]
        assert c.call("cache_read", **args, if_digest=first["digest"])["unchanged"]
        assert c.call("cache_read", **args, fresh=True)["result"] == first["result"]
        c.python(f"assert ida_name.set_name({addr},'renamedEntry',ida_name.SN_NOWARN)")
        c.call("analysis_wait")
        delta = c.call("cache_read", **args, since_revision=first["result_id"])
        assert delta["replace"] and not delta["unchanged"]
        assert first["result"] == c.call("cache_read", **args, result_id=first["result_id"])["result"]
        reject(c, "cache_read", tool="py_eval", params={"code": "pass"})
        reject(c, "cache_read", tool="pseudocode_check", params={"addrs": addr})
        c.call("cache_control", action="clear")
        reject(c, "cache_read", **args, result_id=first["result_id"])


def test_foreign_server_and_interleaved_edits(build):
    import json
    import subprocess
    import sys

    with live_session(build("decomp_scan")) as c:
        config = dict(action="configure", enabled=True)
        c.call("cache_control", **config)
        first = c.call("list_funcs", queries={"count": 100}, max_output_chars=0)
        code = """
import json,sys
from ida_auto_mcp.server import IdaAutoMcpServer
s=IdaAutoMcpServer()
def call(name,**args):
    return s.server.registry.methods['tools/call'](name=name,arguments=dict(args,instance_id=sys.argv[1]))['structuredContent']
data=call('list_funcs',queries={'count':100},max_output_chars=0)
print(json.dumps([data,call('cache_control',action='stats')['process_counts']]))
"""
        raw = subprocess.check_output([sys.executable, "-B", "-c", code, c.instance], timeout=30)
        data, stats = json.loads(raw.decode().splitlines()[-1])
        assert first == data and stats.get("disk_hits") == 1, stats
        addr = c.exports["raw_record"]
        for i in range(6):
            name = f"verifiedName{i}"
            c.python(f"assert ida_name.set_name({addr},'{name}',ida_name.SN_NOWARN)")
            c.call("analysis_wait")
            args = dict(tool="list_funcs", params=dict(queries={"count": 100}))
            observed = c.call("cache_read", **args)
            assert name in str(observed["result"])
            assert c.call("cache_read", **args, if_digest=observed["digest"])["unchanged"]
            assert c.call("cache_read", **args, fresh=True)["result"] == observed["result"]
        c.call("cache_control", action="stop")


def test_distinct_workers_share_only_verified_payloads(build, tmp_path):
    import shutil

    binary = build("decomp_scan")
    second = tmp_path / "second" / binary.name
    second.parent.mkdir()
    shutil.copyfile(binary, second)
    for index, target in enumerate((binary, second)):
        with live_session(target) as c:
            if not index:
                c.call("cache_control", action="configure", scope="global", compress=False, memory_mb=0)
            c.call("analysis_wait")
            c.call("server_health")
            def read():
                return c.call("list_funcs", queries={"count": 100}, max_output_chars=0)
            result = read()
            assert read() == result
            stats = c.call("cache_control", action="stats", scope="global")
            if not index:
                original = result
                assert stats["disk_entries"] == 1, stats
                continue
            assert result == original
            assert stats["disk_entries"] == 2, stats
            counts = stats["process_counts"]
            assert counts["shared_payload_writes"] and counts["shared_payload_reads"], stats
            print("shared bytes", counts["disk_bytes_saved"], flush=True)
            addr = c.exports["raw_record"]
            c.python(f"assert ida_name.set_name({addr},'secondOnlyName',ida_name.SN_NOWARN)")
            c.call("analysis_wait")
            assert "secondOnlyName" in str(read()) and "secondOnlyName" not in str(original)
