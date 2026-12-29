"""Verify JSON-RPC traffic and persistent logging policy without a live IDA."""

from concurrent.futures import ThreadPoolExecutor
import io
import json
import subprocess
import sys
import threading
from unittest.mock import Mock

import pytest

from ida_auto_mcp.server import IdaAutoMcpServer


def request(name, seq=1, **args):
    return dict(
        jsonrpc="2.0",
        id=seq,
        method="tools/call",
        params=dict(name=name, arguments=args),
    )


def send(s, msg):
    return s.server.registry.dispatch(msg)


def policy(s, **args):
    reply = send(s, request("debug_logs", **args))["result"]
    assert not reply["isError"], reply
    return reply["structuredContent"]


def rows(s):
    return [
        json.loads(line)
        for path in s.debug_logs.root.glob("*/*.jsonl")
        for line in path.read_text(encoding="utf-8").splitlines()
    ]


@pytest.fixture
def setup(populated_registry):
    server = IdaAutoMcpServer(populated_registry.registry_path)
    server.prepare()
    server.router.route_request = Mock(return_value=dict(structuredContent={"ok": True}, content=[]))
    a, b, _ = populated_registry.list_instances()
    return server, a, b


def test_default_and_validation(setup):
    s, a, _ = setup
    assert "debug_logs" in s._tool_cache
    assert policy(s)["level"] == "off"
    assert policy(s, instance_id=a)["inherited"]
    send(s, request("server_health", instance_id=a))
    for args in [
        dict(action="enable"),
        dict(action="inherit", scope="global"),
        dict(action="enable", scope="global", instance_id=a),
        dict(action="enable", instance_id="bogus"),
        dict(action="enable", instance_id=a, level="off"),
        dict(action="enable", scope="global", path="test"),
        dict(action="enable", scope="instance"),
        dict(instance_id=""),
    ]:
        assert send(s, request("debug_logs", **args))["result"]["isError"]
    assert not s.debug_logs.root.exists() and not s.debug_logs.config.exists()


def test_override_inheritance_and_global_off(setup):
    s, a, b = setup
    peer = IdaAutoMcpServer(s.registry.registry_path)
    peer.prepare()
    peer.router.route_request = s.router.route_request
    policy(s, action="enable", instance_id=a, level="full")
    for iid in (a, b):
        send(peer, request("server_health", instance_id=iid))
    assert [(r["event"], r["instances"]) for r in rows(s)] == [
        ("request", [a]),
        ("response", [a]),
    ]
    policy(peer, action="disable", instance_id=b)
    policy(s, action="enable", scope="global", level="full")
    assert policy(s, instance_id=b)["level"] == "off"
    before = len(rows(s))
    send(s, request("server_health", instance_id=b))
    assert len(rows(s)) == before
    assert policy(s, action="inherit", instance_id=b)["level"] == "full"
    send(peer, request("server_health", instance_id=b))
    assert any(r["instances"] == [b] and r["tool"] == "server_health" for r in rows(s))
    assert not policy(s, action="disable", scope="global")["overrides"]
    before = len(rows(s))
    for iid in (a, b):
        send(peer, request("server_health", instance_id=iid))
    assert len(rows(s)) == before and not policy(peer, instance_id=a)["enabled"]


@pytest.mark.parametrize("level", ["errors", "normal", "full"])
def test_levels_and_complete_payload(setup, level):
    s, a, _ = setup
    sig = "секрет🌍" * 30000
    reply = {
        "content": [{"type": "text", "text": sig}],
        "structuredContent": {"stdout": sig},
    }
    s.router.route_request = Mock(side_effect=[reply, {"error": sig}])
    policy(s, action="enable", instance_id=a, level=level)
    messages = [request("py_eval", i, instance_id=a, code=sig, max_output_chars=0) for i in [3, 4]]
    replies = [send(s, m) for m in messages]
    records = rows(s)
    if level == "full":
        assert [r["payload"] for r in records] == [
            messages[0],
            replies[0],
            messages[1],
            replies[1],
        ]
        assert records[0]["call"] == records[1]["call"] != records[2]["call"]
    else:
        assert len(records) == (1 if level == "errors" else 2)
        assert not any("payload" in r for r in records)
        assert "секрет" not in json.dumps(records, ensure_ascii=False)
    assert records[-1]["failed"] and records[-1]["duration_ms"] >= 0


def test_connection_and_wire_fidelity(tmp_registry):
    s = IdaAutoMcpServer(tmp_registry.registry_path)
    s.prepare()
    policy(s, action="enable", scope="global", level="full")

    def run(i):
        messages = [
            dict(
                jsonrpc="2.0",
                id=0,
                method="initialize",
                params=dict(
                    clientInfo=dict(name=f"agent{i}", version="1"),
                    capabilities={},
                    protocolVersion="2024-11-05",
                ),
            ),
            dict(jsonrpc="2.0", method="notifications/initialized"),
            dict(jsonrpc="2.0", method="tools/list", id="1"),
            dict(jsonrpc="2.0", method="absent", id=1),
        ]
        out = io.BytesIO()
        s.server.stdio(
            io.BytesIO(b"".join(json.dumps(m).encode() + b"\n" for m in messages)),
            out,
            drain=True,
        )
        return messages, [json.loads(m) for m in out.getvalue().splitlines()]

    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(run, [0, 1]))
    paths = list(s.debug_logs.root.glob("*/*.jsonl"))
    assert len(paths) == 2
    for p in paths:
        recorded = [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines()]
        who = recorded[0]["client"]
        assert {r["client"] for r in recorded} == {who}
        assert {r["session"] for r in recorded} == {p.stem}
        messages, replies = results[int(who[-1])]
        for kind, expected in [("request", messages), ("response", replies)]:
            data = [r["payload"] for r in recorded if r["event"] == kind]
            assert len(data) == len(expected) and all(m in data for m in expected)


def test_disable_in_flight_and_storage_error(setup, monkeypatch):
    s, a, _ = setup
    policy(s, instance_id=a, action="enable", level="full")
    started = threading.Event()
    release = threading.Event()

    def delayed(*args):
        started.set()
        assert release.wait(5)
        return {"content": [], "structuredContent": {"value": "later"}}

    s.router.route_request = Mock(side_effect=delayed)
    with ThreadPoolExecutor(1) as pool:
        f = pool.submit(send, s, request("server_health", seq=9, instance_id=a))
        assert started.wait(5) and rows(s)[0]["event"] == "request"
        policy(s, action="disable", scope="global")
        count = len(rows(s))
        release.set()
        assert f.result()["result"]["structuredContent"]["value"] == "later"
        assert len(rows(s)) == count
    policy(s, instance_id=a, action="enable", level="full")
    monkeypatch.setattr(s.debug_logs, "_write", Mock(side_effect=OSError("disk full")))
    assert not send(s, request("server_health", instance_id=a))["result"]["isError"]
    assert s.router.route_request.call_count == 2
    assert "disk full" in policy(s)["last_log_error"]


def test_shared_clients_preserve_ids_and_isolate_logs(tmp_registry, tmp_path):
    s = IdaAutoMcpServer(tmp_registry.registry_path)
    policy(s, action="enable", scope="global", level="full")
    descriptor = tmp_path / "host.json"
    cmd = [sys.executable, "-B", "-m", "ida_auto_mcp"]

    def invoke(client):
        messages = [
            dict(
                jsonrpc="2.0",
                id=1,
                method="initialize",
                params=dict(
                    protocolVersion="2024-11-05",
                    capabilities={},
                    clientInfo=dict(name=client, version="1"),
                ),
            ),
            request("get_instructions", seq="1", offset=1),
            dict(
                jsonrpc="2.0",
                method="notifications/cancelled",
                params=dict(requestId=999),
            ),
        ]
        run = subprocess.run(
            cmd + ["--connect", str(descriptor)],
            timeout=25,
            capture_output=True,
            input=b"".join(json.dumps(m).encode() + b"\n" for m in messages),
        )
        assert not run.returncode, run.stderr
        return messages, [json.loads(line) for line in run.stdout.splitlines()]

    with subprocess.Popen(
        cmd + ["--shared", str(descriptor), "--registry", str(tmp_registry.registry_path)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as proc:
        try:
            with ThreadPoolExecutor(2) as pool:
                results = dict(zip(["alpha", "beta"], pool.map(invoke, ["alpha", "beta"])))
        finally:
            _, err = proc.communicate(b"stop\n", timeout=10)
            assert not proc.returncode, err
    logs = list(s.debug_logs.root.glob("*/*.jsonl"))
    assert len(logs) == 2
    for log in logs:
        events = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
        client = events[0]["client"]
        messages, replies = results.pop(client)
        assert len(replies) == 2
        for kind, expected in [("request", messages), ("response", replies)]:
            data = [r["payload"] for r in events if r["event"] == kind]
            assert len(data) == len(expected) and all(m in data for m in expected)
    assert not results


def test_multi_target_and_cached_results_obey_opt_out(setup, monkeypatch):
    from ida_auto_mcp.cache import get_cache
    from ida_auto_mcp.tools import build_match, similarity

    s, a, b = setup
    policy(s, action="enable", scope="global", level="full")
    policy(s, action="disable", instance_id=b)
    monkeypatch.setitem(build_match._plans, "plan", {"source": a, "target": b})
    monkeypatch.setattr(similarity, "dispatch", lambda *args: {"payload": "private"})
    before = len(rows(s))
    send(s, request("transfer_functions", action="review", plan_id="plan"))
    send(s, request("transfer_functions", source_instance=a, target_instance=b))
    send(s, request("compare_functions", a={"instance_id": b}, b={"instance_id": a}))
    private_id = get_cache().store("private", "py_eval", b)
    send(s, request("get_cached_output", cache_id=private_id))
    assert len(rows(s)) == before
    public_id = get_cache().store("visible", "py_eval", a)
    send(s, request("get_cached_output", cache_id=public_id))
    assert rows(s)[-1]["payload"]["result"]["structuredContent"]["chunk"] == "visible"


def test_cancel_is_traced_and_other_instance_policy_does_not_drop_reply(setup):
    s, a, b = setup
    policy(s, action="enable", instance_id=a, level="full")
    started = threading.Event()
    release = threading.Event()

    def delayed(*args):
        started.set()
        assert release.wait(5)
        return {"content": [], "structuredContent": {"value": "done"}}

    s.router.route_request = Mock(side_effect=delayed)
    with ThreadPoolExecutor(1) as pool:
        future = pool.submit(send, s, request("server_health", seq=702, instance_id=a))
        assert started.wait(5)
        policy(s, action="enable", instance_id=b, level="normal")
        notice = dict(jsonrpc="2.0", method="notifications/cancelled", params=dict(requestId=702))
        assert send(s, notice) is None
        release.set()
        reply = future.result()
        assert reply["error"]["code"] == -32800
        assert s.router.route_request.call_count == 1
        events = rows(s)
        assert [r["event"] for r in events] == ["request", "request", "response"]
        assert events[1]["payload"] == notice and events[2]["payload"] == reply
        assert not s.debug_logs.pending


def test_excluded_cancellation_and_damaged_settings(setup):
    s, a, _ = setup
    policy(s, action="enable", scope="global", level="full")
    policy(s, action="disable", instance_id=a)
    before = len(rows(s))
    started = threading.Event()
    release = threading.Event()

    def delayed(*args):
        started.set()
        assert release.wait(5)
        return {"content": [], "structuredContent": {}}

    s.router.route_request = Mock(side_effect=delayed)
    with ThreadPoolExecutor(1) as pool:
        future = pool.submit(send, s, request("server_health", seq=710, instance_id=a))
        assert started.wait(5)
        send(s, dict(jsonrpc="2.0", method="notifications/cancelled", params=dict(requestId=710)))
        release.set()
        assert future.result()["error"]["code"] == -32800
    assert len(rows(s)) == before
    s.debug_logs.config.write_text("invalid", encoding="utf-8")
    assert not policy(s, action="disable", scope="global")["enabled"]
    assert not s.debug_logs.config.exists()
    assert len(rows(s)) == before


@pytest.mark.parametrize("level", ["normal", "full", "errors"])
def test_save_layout_warning_is_separate_from_failures(setup, level):
    s, a, _ = setup
    policy(s, action="enable", instance_id=a, level=level)
    body = dict(ok=True, path="/tmp/backup_other.i64", integrity_warning="private text",
                data_integrity=dict(complete=True, checked=42239, mismatches=3800,
                                    examples=[{"addr": "0x123"}]))
    s.router.route_request = Mock(return_value=dict(structuredContent=body, content=[]))
    send(s, request("idb_save", instance_id=a))
    logs = rows(s)
    if level == "errors":
        assert not logs
        return
    assert logs[-1]["failed"] is False
    assert logs[-1]["warning"] is True
    assert logs[-1]["save_integrity"] == dict(complete=True, checked=42239, mismatches=3800, warning=True)
    if level == "normal":
        assert "database_ids" not in logs[-1]
        assert "private text" not in json.dumps(logs)
    else:
        assert logs[-1]["database_ids"] == logs[0]["database_ids"]
        assert "save_integrity" not in logs[0]


def test_full_log_uses_registered_paths_in_target_order(setup):
    import hashlib
    import os
    s, a, b = setup
    policy(s, action="enable", scope="global", level="full")
    instances = s.registry.peek_instances()
    def digest(i):
        path = os.path.normcase(os.path.abspath(instances[i]["idb_path"]))
        return hashlib.sha256(path.encode()).hexdigest()
    send(s, request("compare_functions", a={"instance_id": b}, b={"instance_id": a}))
    assert digest(a) != digest(b)
    assert rows(s)[-1]["database_ids"] == [digest(b), digest(a)]
    send(s, request("server_health", instance_id="unknown"))
    assert rows(s)[-1]["database_ids"] == [None]


@pytest.mark.parametrize("verified", [True, False, None])
@pytest.mark.parametrize("unresolved", [0, 997])
def test_compact_save_checks_are_independent(setup, verified, unresolved):
    from ida_auto_mcp.server import _write_summary

    s, a, _ = setup
    policy(s, action="enable", instance_id=a, level="normal")
    report = dict(checked=8798, complete=True, mismatches=1002, explained=1002-unresolved,
                  unresolved=unresolved)
    body = dict(ok=verified is not False, data_integrity=report)
    if verified is not None:
        body["verification"] = dict(ok=verified, details="private verification data")
    if unresolved:
        body["integrity_warning"] = "private layout warning"
    compact = _write_summary("idb_save", body, 256, "cache")
    s.router.route_request = Mock(return_value=dict(structuredContent=compact, content=[]))
    send(s, request("idb_save", instance_id=a))
    row = rows(s)[-1]
    expected = dict(report)
    if verified is not None:
        expected["verified"] = verified
    if unresolved:
        expected["warning"] = True
    assert row["save_integrity"] == expected
    assert bool(row.get("warning")) == bool(unresolved)
    assert row["failed"] == (verified is False)
    assert "private" not in json.dumps(row)
