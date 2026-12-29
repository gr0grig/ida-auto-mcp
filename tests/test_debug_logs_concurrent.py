"""Two real workers, two stdio clients, one private registry."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
from pathlib import Path
import subprocess
import sys
import threading

import pytest

from test_decomp_scan_gui import HEADLESS, build as build, live_session, pytestmark as pytestmark


@pytest.mark.parametrize("shared", [False, True])
def test_concurrent_ida_sessions(build, tmp_path, shared):
    if not HEADLESS:
        pytest.skip("Uses two disposable IDA Library processes")
    binaries = [build("decomp_callsite"), build("decomp_callbacks")]
    with ExitStack() as stack:
        clients = [stack.enter_context(live_session(path)) for path in binaries]
        s = clients[0].server
        ids = [c.instance for c in clients]
        assert len({s.registry.get_instance(i)["pid"] for i in ids}) == 2

        def configure(**args):
            if shared:
                from test_debug_logs import request

                frame = request("debug_logs", **args)
                reply = subprocess.run(
                    cmd + ["--connect", descriptor],
                    input=json.dumps(frame).encode() + b"\n",
                    capture_output=True,
                    timeout=20,
                    check=True,
                )
                result = json.loads(reply.stdout)["result"]
                assert result["structuredContent"]["server_pid"] == host.pid
            else:
                result = s.server.registry.methods["tools/call"](name="debug_logs", arguments=args)
            assert not result["isError"], result
            return Path(result["structuredContent"]["directory"])

        cmd = [sys.executable, "-B", "-m", "ida_auto_mcp"]
        descriptor = str(tmp_path / "host.json")
        registry = ["--registry", s.registry.registry_path]
        if shared:
            host = stack.enter_context(
                subprocess.Popen(
                    cmd + registry + ["--shared", descriptor],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
            )

            def stop():
                _, err = host.communicate(b"stop\n", timeout=10)
                assert not host.returncode, err

            stack.callback(stop)

        directory = configure(scope="global", action="enable", level="full")

        def run_pair(phase):
            barrier = threading.Barrier(2)

            def invoke(idx):
                marker = f"agent_{phase}_{idx}"
                code = f"""started=time.monotonic()
while time.monotonic()-started < 1.5:
    pass
print('{marker}', idc.get_root_filename(), started, time.monotonic())"""
                frames = [
                    dict(
                        jsonrpc="2.0",
                        id=0,
                        method="initialize",
                        params=dict(
                            protocolVersion="2024-11-05",
                            capabilities={},
                            clientInfo=dict(name=marker, version="1"),
                        ),
                    ),
                    dict(
                        jsonrpc="2.0",
                        id=1,
                        method="tools/call",
                        params=dict(
                            name="py_eval", arguments=dict(code=code, instance_id=ids[idx], timeout_sec=15)
                        ),
                    ),
                ]
                barrier.wait(timeout=10)
                result = subprocess.run(
                    cmd + (["--connect", descriptor] if shared else registry),
                    input=b"".join(json.dumps(m).encode() + b"\n" for m in frames),
                    timeout=30,
                    capture_output=True,
                )
                assert not result.returncode, result.stderr
                messages = [json.loads(line) for line in result.stdout.splitlines()]
                assert [m["id"] for m in messages] == [0, 1], messages
                out = messages[1]["result"]["structuredContent"]
                assert not out["stderr"], out
                who, name, start, end = out["stdout"].split()
                assert who == marker and name == Path(binaries[idx]).name
                return float(start), float(end), frames, messages

            with ThreadPoolExecutor(2) as pool:
                results = list(pool.map(invoke, [0, 1]))
            assert max(row[0] for row in results) < min(row[1] for row in results), "IDA work did not overlap"
            logs = {}
            for path in directory.glob("*/*.jsonl"):
                events = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
                client = events[0]["client"]
                assert {r["client"] for r in events} == {client}
                assert {r["session"] for r in events} == {path.stem}
                if client is None:
                    assert shared and all(r["tool"] == "debug_logs" for r in events)
                    continue
                assert client not in logs
                logs[client] = events
            for idx, (_, _, requests, replies) in enumerate(results):
                events = logs[f"agent_{phase}_{idx}"]
                tools = [r for r in events if r["tool"] == "py_eval"]
                if phase == 1 and idx == 1:
                    assert not tools
                else:
                    assert [r["payload"] for r in tools] == [requests[1], replies[1]]
                    assert all(r["instances"] == [ids[idx]] for r in tools)
                    assert tools[0]["call"] == tools[1]["call"]
                    assert tools[0]["database_ids"] == tools[1]["database_ids"]
                    assert len(tools[0]["database_ids"][0]) == 64
            assert len(logs) == 2 * (phase + 1)

        run_pair(0)
        configure(action="disable", instance_id=ids[1])
        run_pair(1)
        configure(scope="global", action="disable")


def test_real_database_reopened_with_saved_policy(build, tmp_path):
    from test_debug_logs import policy
    from ida_auto_mcp.server import IdaAutoMcpServer

    if not HEADLESS:
        pytest.skip("Uses disposable IDA Library processes")
    packed = tmp_path / "reopened.i64"
    with live_session(build("decomp_callsite")) as c:
        assert c.call("idb_save", path=str(packed))["ok"]
    with live_session(packed) as c:
        pid = c.server.registry.get_instance(c.instance)["pid"]
        policy(c.server, scope="global", action="enable", level="errors")
        status = c.call("debug_logs", action="enable", level="full")
        assert Path(status["idb_path"]) == packed
        assert c.call("idb_save", path=str(tmp_path / "copy.i64"), verify_decompilation="sample")["ok"]
        saved = [json.loads(line) for line in Path(status["file"]).read_bytes().splitlines()]
        save, = [r for r in saved if r["tool"] == "idb_save" and r["event"] == "response"]
        assert save["save_integrity"]["verified"] is True
        assert save["database_ids"][0]
    offline = IdaAutoMcpServer()
    assert policy(offline, idb_path=str(packed))["level"] == "full"
    with live_session(packed) as c:
        assert c.server.registry.get_instance(c.instance)["pid"] != pid
        state = c.call("debug_logs")
        assert state["level"] == "full" and state["global_level"] == "errors"
        assert not state["inherited"] and state["session_id"] != status["session_id"]
        assert c.python("print('after_restart')") == "after_restart"
        path = Path(state["file"])
        assert "after_restart" in path.read_text(encoding="utf-8")
        fresh = [json.loads(line) for line in path.read_bytes().splitlines()]
        assert fresh[-1]["database_ids"] == save["database_ids"]
        policy(offline, action="disable", idb_path=str(packed))
        before = path.read_bytes()
        assert c.python("print('not_logged')") == "not_logged"
        assert before == path.read_bytes()
    with live_session(packed) as c:
        assert c.call("debug_logs")["level"] == "off"
        assert c.call("debug_logs", action="inherit")["level"] == "errors"
        policy(c.server, action="disable", scope="global")


def test_save_warning_survives_compact_snapshot(build, tmp_path):
    with live_session(build("decomp_callsite")) as c:
        status = c.call("debug_logs", action="enable", level="full")
        c.python("""
import ida_bytes as b, ida_typeinf as ti, ida_nalt as n, ida_segment
ea=0x50000000
assert ida_segment.add_segm(0,ea,ea+4096,'test_data','DATA')
b.put_bytes(ea,b'test'+bytes(1))
assert b.create_strlit(ea,5,n.STRTYPE_C)
assert n.set_tinfo(ea,ti.tinfo_t(ti.BTF_UINT32))
""")
        out = c.call("idb_save", path=str(tmp_path / "snapshot.i64"), verify_decompilation="sample",
                     max_output_chars=256, timeout_sec=120)
        assert out["ok"] and out["truncated"] and out["integrity_warning"]
        assert out["verification"]["ok"] is True
        assert out["verification"]["decompilation"]["ok"] is True
        events = [json.loads(line) for line in Path(status["file"]).read_bytes().splitlines()]
        row, = [e for e in events if e["tool"] == "idb_save" and e["event"] == "response"]
        assert row["failed"] is False and row["warning"] is True
        report = row["save_integrity"]
        assert report["verified"] and report["warning"] and report["complete"]
        assert report["unresolved"] >= 1
        assert report["mismatches"] == report["explained"] + report["unresolved"]
