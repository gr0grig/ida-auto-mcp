"""Cross-client policy, transport and storage regressions for debug_logs."""

import io
import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock

import pytest

from ida_auto_mcp.cache import get_cache
from ida_auto_mcp.filelock import FileLock
from ida_auto_mcp.tools import debug_logs, similarity
from test_debug_logs import policy, request, rows, send, setup as setup


@pytest.mark.parametrize("shape", ["positional", "string", "both"])
def test_wire_variants_obey_exclusion(setup, shape):
    s, a, _ = setup
    policy(s, action="enable", scope="global", level="full")
    policy(s, action="disable", instance_id=a)
    before = len(rows(s))
    msg = request("py_eval", instance_id=a, code="print('private')")
    params = msg["params"]
    if shape != "positional":
        params["arguments"] = json.dumps(params["arguments"])
    if shape != "string":
        msg["params"] = list(params.values())
    assert not send(s, msg)["result"]["isError"]
    assert s.router.route_request.call_args.args[1]["arguments"]["instance_id"] == a
    assert len(rows(s)) == before


@pytest.mark.parametrize("scope", ["instances", "all"])
def test_similarity_gallery_obeys_exclusion(setup, monkeypatch, scope):
    s, a, b = setup
    policy(s, action="enable", scope="global", level="full")
    policy(s, action="disable", instance_id=b)
    monkeypatch.setattr(similarity, "dispatch", lambda *args: {"detail": "protected gallery"})
    before = len(rows(s))
    r = send(s, request("similar_functions", instance_id=a, scope=scope, instances=[b], func="f"))
    assert not r["result"]["isError"]
    assert len(rows(s)) == before


def test_cache_after_worker_close(setup):
    s, a, _ = setup
    policy(s, action="enable", scope="global", level="full")
    policy(s, action="disable", instance_id=a)
    key = get_cache().store("not for the log", "py_eval", a)
    before = len(rows(s))
    assert s.registry.unregister(a)
    out = send(s, request("get_cached_output", cache_id=key))
    assert out["result"]["structuredContent"]["chunk"] == "not for the log"
    assert len(rows(s)) == before


def test_implicit_worker_cache_keeps_original_owner(setup):
    s, a, _ = setup
    for other in set(s.registry.list_instances()) - {a}:
        s.registry.unregister(other)
    policy(s, action="enable", scope="global", level="full")
    policy(s, action="disable", instance_id=a)
    s.router.route_request.return_value = {"structuredContent": {"stdout": "private" * 1000}, "content": []}
    before = len(rows(s))
    reply = send(s, request("py_eval", code="print('private')", max_output_chars=1024))
    key = reply["result"]["content"][0]["text"].split("\ncache_id: ", 1)[1].splitlines()[0]
    s.registry.register(pid=234, port=2345, idb_path="/tmp/another.i64")
    out = send(s, request("get_cached_output", cache_id=key))
    assert "private" in out["result"]["structuredContent"]["chunk"]
    assert len(rows(s)) == before


def test_unicode_jsonl_and_invalid_frames(setup):
    s, _, _ = setup
    policy(s, action="enable", scope="global", level="full")
    frame = request("get_instructions", seq="строка\u2028два\u0085три\u2029четыре")
    result = send(s, frame)
    assert rows(s)[0]["payload"] == frame and rows(s)[1]["payload"] == result
    bad = send(s, b"{")
    assert rows(s)[-1]["payload"] == bad


@pytest.mark.parametrize(
    "body",
    [
        {"local": [{"ok": False, "error": "hidden"}]},
        {"errors": [{"addr": "0x10", "error": "timeout"}]},
        {"result": [{"stderr": "exception"}]},
        {"failed": 2, "total": 3},
    ],
)
def test_error_summaries_do_not_hide_partial_failures(setup, body):
    s, a, _ = setup
    policy(s, action="enable", instance_id=a, level="errors")
    s.router.route_request.return_value = {"structuredContent": body, "content": []}
    send(s, request("rename", instance_id=a))
    assert len(rows(s)) == 1 and rows(s)[0]["failed"]


def test_log_busy_does_not_stall_dispatch(setup):
    s, a, _ = setup
    policy(s, action="enable", instance_id=a, level="full")
    with FileLock(s.debug_logs.lock):
        t = time.monotonic()
        result = send(s, request("server_health", instance_id=a))
        elapsed = time.monotonic() - t
    assert elapsed < 1.0, elapsed
    assert not result["result"]["isError"] and s.router.route_request.call_count == 1
    assert len(rows(s)) == 2 and "last_log_error" not in policy(s)


def test_short_write_and_disk_full_recovery(setup, monkeypatch):
    s, a, _ = setup
    policy(s, action="enable", instance_id=a, level="full")
    send(s, request("server_health", seq=1, instance_id=a))
    original = os.write
    calls = 0

    def flaky(fd, buf):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("disk full")
        return original(fd, buf[:17])

    with monkeypatch.context() as m:
        m.setattr(debug_logs.os, "write", flaky)
        send(s, request("server_health", seq=2, instance_id=a))
        send(s, request("server_health", seq=3, instance_id=a))
    assert s.router.route_request.call_count == 3
    assert [r["payload"]["id"] for r in rows(s)] == [1, 1, 3, 3]
    assert "disk full" in policy(s)["last_log_error"]


def test_concurrent_large_records_do_not_interleave(setup):
    s, a, b = setup
    policy(s, action="enable", scope="global", level="full")

    def invoke(n):
        iid = (a, b)[n % 2]
        return send(s, request("py_eval", seq=n, instance_id=iid, code=f"client{n}" + "Ж" * 40000))

    with ThreadPoolExecutor(12) as pool:
        replies = list(pool.map(invoke, range(60)))
    logs = rows(s)
    assert len(logs) == 120 and len({r["call"] for r in logs}) == 60
    for i, reply in enumerate(replies):
        req, out = [r for r in logs if r["payload"]["id"] == i]
        assert req["event"] == "request" and out["event"] == "response"
        assert req["call"] == out["call"] and out["payload"] == reply
        assert req["payload"]["params"]["arguments"]["code"] == f"client{i}" + "Ж" * 40000


def test_queued_cancel_is_not_global(setup):
    s, a, b = setup
    policy(s, action="enable", scope="global", level="full")
    policy(s, action="disable", instance_id=b)
    first, release = threading.Event(), threading.Event()

    def delayed(*args):
        first.set()
        assert release.wait(5)
        return {"content": [], "structuredContent": {"value": "done"}}

    s.router.route_request = Mock(side_effect=delayed)
    todo = [
        request("server_health", seq=721, instance_id=a),
        request("server_health", seq=722, instance_id=b),
        dict(jsonrpc="2.0", method="notifications/cancelled", params=[722, "excluded"]),
    ]

    class Stream:
        def readline(self, limit):
            if len(todo) == 2:
                assert first.wait(5)
            if not todo:
                release.set()
                return b""
            return json.dumps(todo.pop(0)).encode() + b"\n"

    buf = io.BytesIO()
    s.server.stdio(Stream(), buf, max_workers=1, drain=True)
    by_id = {m["id"]: m for m in map(json.loads, buf.getvalue().splitlines())}
    assert "result" in by_id[721] and by_id[722]["error"]["code"] == -32800
    assert s.router.route_request.call_count == 1
    assert not any(
        e["method"] == "notifications/cancelled" or b in e["instances"]
        for e in rows(s)
        if e["tool"] != "debug_logs"
    )


def test_competing_processes_preserve_configuration(setup):
    import subprocess
    import sys

    s, _, _ = setup
    for i in range(5):
        s.registry.register(pid=500 + i, port=6500 + i, idb_path=f"/tmp/{i}.i64")
    ids = list(s.registry.list_instances())
    expected = {iid: ("full" if i % 2 else "normal") for i, iid in enumerate(ids)}
    barrier = threading.Barrier(len(ids))

    def invoke(iid):
        command = [sys.executable, "-B", "-m", "ida_auto_mcp", "--registry", str(s.registry.registry_path)]
        message = request("debug_logs", action="enable", instance_id=iid, level=expected[iid])
        barrier.wait(15)
        result = subprocess.run(
            command, input=json.dumps(message).encode() + b"\n", capture_output=True, timeout=25
        )
        assert not result.returncode, result.stderr
        assert json.loads(result.stdout)["result"]["structuredContent"]["ok"], result.stdout

    with ThreadPoolExecutor(len(ids)) as pool:
        list(pool.map(invoke, ids))
    assert policy(s)["overrides"] == expected


@pytest.mark.parametrize("action", ["enable", "disable"])
def test_settings_survive_short_windows_sharing_conflict(setup, monkeypatch, action):
    s, a, _ = setup
    policy(s, action="enable", scope="global", level="normal")
    op = "replace" if action == "enable" else "unlink"
    original = getattr(os, op)
    failures = []

    def transient(*args, **kwargs):
        if str(args[-1]) == str(s.debug_logs.config) and not failures:
            failures.append(True)
            error = PermissionError("sharing conflict")
            error.winerror = 32
            raise error
        return original(*args, **kwargs)

    with monkeypatch.context() as m:
        m.setattr(os, op, transient)
        args = {"instance_id": a, "level": "full"} if action == "enable" else {"scope": "global"}
        policy(s, action=action, **args)
    assert failures
    assert policy(s, instance_id=a)["level"] == ("full" if action == "enable" else "off")


@pytest.mark.parametrize("restart", ["global", "default", "database"])
def test_no_old_reply_after_global_restart(setup, restart):
    s, a, _ = setup
    policy(s, action="enable", scope="global", level="full")
    started, release = threading.Event(), threading.Event()

    def delayed(*args):
        started.set()
        assert release.wait(5)
        return {"content": [], "structuredContent": {"value": "old reply"}}

    s.router.route_request = Mock(side_effect=delayed)
    with ThreadPoolExecutor(1) as pool:
        future = pool.submit(send, s, request("server_health", seq=1337, instance_id=a))
        assert started.wait(5)
        if restart == "database":
            policy(s, action="disable", instance_id=a)
            policy(s, action="inherit", instance_id=a)
        else:
            if restart == "default":
                policy(s, action="enable", instance_id=setup[2], level="normal")
            policy(s, action="disable", scope="global", keep_overrides=restart == "default")
            policy(s, action="enable", scope="global", level="full")
        release.set()
        assert future.result()["result"]["structuredContent"]["value"] == "old reply"
    assert [r["event"] for r in rows(s) if r["tool"] == "server_health"] == ["request"]


def test_unrelated_instance_is_not_credited_for_public_metadata(setup):
    s, a, _ = setup
    policy(s, action="enable", instance_id=a, level="normal")
    send(s, dict(jsonrpc="2.0", id=3, method="ping", params={"arguments": {"instance_id": a}}))
    assert not rows(s)


def test_invalid_database_key_fails_closed(setup):
    s, a, _ = setup
    policy(s, action="enable", scope="global", level="full")
    policy(s, action="disable", instance_id=a)
    path = s.debug_logs.config
    data = json.loads(path.read_bytes())
    data["databases"][""] = "full"
    path.write_text(json.dumps(data), encoding="utf-8")
    before = len(rows(s))
    send(s, request("py_eval", instance_id=a, code="secret"))
    assert len(rows(s)) == before
    assert not policy(s, scope="global", action="disable")["enabled"]


def test_slow_session_cannot_block_writes_by_other_clients(setup, monkeypatch):
    s, a, b = setup
    policy(s, action="enable", scope="global", level="full")
    blocked, release = threading.Event(), threading.Event()
    original = os.write

    def stalled(fd, data):
        if b'"id":407' in bytes(data):
            blocked.set()
            assert release.wait(5)
        return original(fd, data)

    def client(seq, iid):
        buf = io.BytesIO()
        frame = request("server_health", seq=seq, instance_id=iid)
        s.server.stdio(io.BytesIO(json.dumps(frame).encode() + b"\n"), buf, drain=True)
        return json.loads(buf.getvalue())

    with ThreadPoolExecutor(2) as pool:
        monkeypatch.setattr(os, "write", stalled)
        slow = pool.submit(client, 407, a)
        try:
            assert blocked.wait(5)
            fast = pool.submit(client, 408, b)
            assert fast.result(timeout=2)["id"] == 408
        finally:
            release.set()
        assert slow.result()["id"] == 407
    assert len(rows(s)) == 4


def test_reopen_and_closed_database_policy(setup, tmp_path):
    from ida_auto_mcp.server import IdaAutoMcpServer

    s, a, _ = setup
    name = "Моя база.i64"
    file = tmp_path / "dir" / name
    first = s.registry.register(pid=820, port=6060, idb_path=str(file))
    policy(s, action="enable", scope="global", level="errors")
    status = policy(s, action="enable", instance_id=first, level="full")
    assert status["settings_file"] == str(s.debug_logs.config)
    assert s.registry.unregister(first)
    peer = IdaAutoMcpServer(s.registry.registry_path)
    assert policy(peer, idb_path=str(file))["level"] == "full"
    second = peer.registry.register(pid=821, port=6061, idb_path=str(file.parent / ".." / "dir" / name))
    other = peer.registry.register(pid=822, port=6062, idb_path=str(tmp_path / name))
    assert policy(peer, instance_id=second)["level"] == "full"
    assert policy(peer, instance_id=other)["level"] == "errors"
    assert policy(s, action="disable", scope="global", keep_overrides=True)["databases"] == {
        status["idb_path"]: "full"
    }
    assert policy(peer, instance_id=second)["level"] == "full"
    assert policy(peer, instance_id=other)["level"] == "off"
    assert policy(peer, action="inherit", idb_path=str(file))["inherited"]
    assert policy(s, instance_id=second)["level"] == "off"
    for args in [
        dict(instance_id=a, idb_path=str(file)),
        dict(idb_path=name),
        dict(idb_path=""),
        dict(idb_path=None),
        dict(scope="global", keep_overrides="true"),
        dict(instance_id=a, keep_overrides=True),
    ]:
        assert send(s, request("debug_logs", action="disable", **args))["result"]["isError"]


@pytest.mark.parametrize("iteration", range(3))
def test_concurrent_database_updates_and_readers(setup, tmp_path, iteration):
    s, _, _ = setup
    paths = [str(tmp_path / str(i) / "same.i64") for i in range(12)]
    policy(s, action="enable", scope="global", level="normal")
    barrier = threading.Barrier(len(paths) + 3)
    done = threading.Event()

    def change(i):
        barrier.wait(10)
        for j in range(4):
            args = dict(action="enable", level=("full", "normal", "errors")[(i + j) % 3])
            if i < len(paths):
                args.update(idb_path=paths[i])
            else:
                args.update(scope="global")
            result = s.debug_logs.configure(args, None)
            assert result["ok"], result

    def read():
        barrier.wait(10)
        count = 0
        while not done.is_set():
            state = s.debug_logs.configure({}, None)
            assert state["ok"], state
            assert state["level"] in ("normal", "errors", "full")
            count += 1
            time.sleep(0.001)
        return count

    with ThreadPoolExecutor(len(paths) + 3) as pool:
        readers = [pool.submit(read) for _ in range(2)]
        try:
            list(pool.map(change, range(len(paths) + 1)))
        finally:
            done.set()
        assert all(r.result() > 0 for r in readers)
    result = policy(s)
    assert result["level"] == "full"
    assert result["databases"] == {
        os.path.normcase(p): ("full", "normal", "errors")[i % 3] for i, p in enumerate(paths)
    }


def test_failed_settings_publish_preserves_previous_snapshot(setup, monkeypatch):
    s, a, b = setup
    policy(s, action="disable", instance_id=a)
    path = s.debug_logs.config
    old = path.read_bytes()
    names = set(path.parent.iterdir())
    with monkeypatch.context() as m:
        m.setattr(os, "fsync", Mock(side_effect=OSError("disk full")))
        result = s.debug_logs.configure(dict(action="disable", instance_id=b), None)
    assert not result["ok"] and "disk full" in result["error"]
    assert path.read_bytes() == old and set(path.parent.iterdir()) == names
    assert policy(s, instance_id=b)["inherited"]


def test_reader_retries_transient_access_error(setup, monkeypatch):
    s, a, _ = setup
    policy(s, action="enable", instance_id=a, level="full")
    path = s.debug_logs.config
    s.debug_logs._snapshot = None
    original = type(path).read_bytes
    errors = []

    def transient(self):
        if self == path and len(errors) < 2:
            errors.append(True)
            error = PermissionError("sharing violation")
            error.winerror = 32
            raise error
        return original(self)

    monkeypatch.setattr(type(path), "read_bytes", transient)
    send(s, request("server_health", instance_id=a))
    assert len(errors) == 2 and len(rows(s)) == 2
    assert s.router.route_request.call_count == 1


def test_database_policy_follows_cached_response_after_close(setup):
    s, a, b = setup
    policy(s, action="enable", instance_id=a, level="full")
    policy(s, action="disable", instance_id=b)
    s.router.route_request.return_value = {"structuredContent": {"stdout": "z" * 4000}, "content": []}
    reply = send(s, request("py_eval", instance_id=a, code="print('z'*4000)", max_output_chars=1024))
    key = reply["result"]["content"][0]["text"].split("\ncache_id: ", 1)[1].splitlines()[0]
    assert s.registry.unregister(a)
    send(s, request("get_cached_output", cache_id=key))
    assert [r["event"] for r in rows(s) if r["tool"] == "get_cached_output"] == ["request", "response"]


def test_shared_server_reads_once_then_observes_external_changes(setup, monkeypatch):
    from ida_auto_mcp.server import IdaAutoMcpServer

    s, a, _ = setup
    peer = IdaAutoMcpServer(s.registry.registry_path)
    policy(peer, action="enable", instance_id=a, level="full")
    load = Mock(wraps=s.debug_logs._load)
    monkeypatch.setattr(s.debug_logs, "_load", load)
    with ThreadPoolExecutor(6) as pool:
        list(pool.map(lambda i: send(s, request("server_health", seq=100 + i, instance_id=a)), range(20)))
    assert load.call_count == 1 and len(rows(s)) == 40
    policy(peer, action="disable", instance_id=a)
    before = len(rows(s))
    send(s, request("server_health", instance_id=a))
    assert load.call_count == 2 and len(rows(s)) == before


def test_shared_cancel_same_request_id_keeps_other_database_running(setup):
    from multiprocessing import Pipe
    from ida_auto_mcp import shared
    from ida_auto_mcp.vendor.zeromcp.jsonrpc import get_current_cancel_event

    s, a, b = setup
    policy(s, action="enable", scope="global", level="full")
    barrier = threading.Barrier(3)
    release = threading.Event()

    def delayed(method, params):
        event = get_current_cancel_event()
        barrier.wait(8)
        if params["arguments"]["instance_id"] == a:
            assert event.wait(8)
        else:
            assert release.wait(8)
        return {"structuredContent": {"cancelled": event.is_set()}, "content": []}

    s.router.route_request = delayed
    notice = {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": [42, "stop one"]}
    with ThreadPoolExecutor(2) as pool:
        pipes = [Pipe(), Pipe()]
        workers = [pool.submit(shared._serve_client, s.server, remote) for _, remote in pipes]
        first, second = [local for local, _ in pipes]
        try:
            for conn, iid in ((first, a), (second, b)):
                conn.send_bytes(json.dumps(request("server_health", seq=42, instance_id=iid)).encode())
            barrier.wait(8)
            first.send_bytes(json.dumps(notice).encode())
            assert first.poll(8)
            assert json.loads(first.recv_bytes())["error"]["code"] == -32800
            release.set()
            assert second.poll(8)
            assert json.loads(second.recv_bytes())["result"]["structuredContent"] == {"cancelled": False}
            for conn in [first, second]:
                conn.send_bytes(b"")
                assert conn.poll(8) and conn.recv_bytes() == b""
        finally:
            release.set()
            first.close()
            second.close()
        for worker in workers:
            worker.result(timeout=8)
    events = rows(s)
    assert len(events) == 5
    for db in [a, b]:
        group = [r for r in events if r["instances"] == [db]]
        assert len({r["session"] for r in group}) == 1
        assert [r["payload"] for r in group if r["method"] == notice["method"]] == (
            [notice] if db == a else []
        )
        assert [r["payload"]["id"] for r in group if r["tool"] == "server_health"] == [42, 42]


def test_central_host_settings_survive_restart_and_parallel_clients(setup, tmp_path):
    import subprocess
    import sys
    from ida_auto_mcp.shared import _connect

    s, a, b = setup
    # On Windows a venv launcher may own the Popen PID. Capture the PID
    # inside the same interpreter that runs the actual server entry point.
    cmd = [sys.executable, "-B", "-c",
           "import os, runpy; print(os.getpid(), flush=True); "
           "runpy.run_module('ida_auto_mcp', run_name='__main__', alter_sys=True)"]
    descriptor = tmp_path / "host.json"
    registry = str(s.registry.registry_path)
    for phase in (0, 1):
        with subprocess.Popen(
            cmd + ["--registry", registry, "--shared", str(descriptor)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ) as host:
            try:
                server_pid = int(host.stdout.readline())
                assert server_pid > 0 and server_pid != os.getpid()
                barrier = threading.Barrier(3)

                def client(item):
                    with _connect(descriptor, timeout=10) as conn:
                        barrier.wait(10)
                        if phase:
                            args = {"instance_id": item} if item else {}
                        elif not item:
                            args = dict(action="enable", scope="global", level="normal")
                        elif item == a:
                            args = dict(action="enable", instance_id=a, level="full")
                        else:
                            args = dict(action="disable", instance_id=b)
                        conn.send_bytes(json.dumps(request("debug_logs", **args)).encode())
                        assert conn.poll(10)
                        status = json.loads(conn.recv_bytes())["result"]["structuredContent"]
                        assert status["server_pid"] == server_pid and status["ok"]
                        conn.send_bytes(b"")
                        assert conn.poll(10) and conn.recv_bytes() == b""
                        return status

                with ThreadPoolExecutor(3) as pool:
                    states = list(pool.map(client, [None, a, b]))
                assert len({r["session_id"] for r in states}) == 3
                assert [r["level"] for r in states] == ["normal", "full", "off"]
                if phase:
                    assert states[0]["overrides"] == {a: "full", b: "off"}
                    assert all(r["global_level"] == "normal" for r in states)
            finally:
                _, err = host.communicate(b"stop\n", timeout=10)
                assert not host.returncode, err
        assert not descriptor.exists()


def test_detached_cache_never_adopts_an_unrelated_sole_worker(setup):
    s, a, b = setup
    policy(s, action="enable", scope="global", level="full")
    policy(s, action="disable", instance_id=a)
    key = get_cache().store("not for a different database", "py_eval", "unknown")
    for iid in set(s.registry.list_instances()) - {b}:
        s.registry.unregister(iid)
    before = len(rows(s))
    reply = send(s, request("get_cached_output", cache_id=key))
    assert reply["result"]["structuredContent"]["chunk"] == "not for a different database"
    assert len(rows(s)) == before


def test_identical_key_consistent_across_competing_servers(setup, tmp_path):
    from ida_auto_mcp.server import IdaAutoMcpServer

    s, a, _ = setup
    servers = [s] + [IdaAutoMcpServer(s.registry.registry_path) for _ in range(5)]
    barrier = threading.Barrier(len(servers))
    status = policy(s, instance_id=a)

    def change(pair):
        i, server = pair
        barrier.wait(10)
        for turn in range(6):
            target = {"instance_id": a} if i % 2 else {"idb_path": status["idb_path"]}
            result = server.debug_logs.configure(
                dict(action="enable", level=("full", "normal", "errors")[(turn + i) % 3], **target), None
            )
            assert result["ok"], result
            assert server.debug_logs.configure({"instance_id": a}, None)["ok"]

    with ThreadPoolExecutor(len(servers)) as pool:
        list(pool.map(change, enumerate(servers)))
    saved = json.loads(s.debug_logs.config.read_bytes())
    assert list(saved["databases"]) == [status["idb_path"]]
    final = saved["databases"][status["idb_path"]]
    assert all(policy(server, instance_id=a)["level"] == final for server in servers)


@pytest.mark.parametrize("target", ["explicit", "implicit"])
def test_locked_registry_logs_the_actual_routing_failure(setup, monkeypatch, target):
    from ida_auto_mcp.router import InstanceRouter
    from ida_auto_mcp.filelock import FileLockTimeout

    s, a, _ = setup
    s.router = InstanceRouter(s.registry)
    policy(s, action="enable", scope="global", level="full")
    message = request("py_eval", seq=43, code="x=1", **({"instance_id": a} if target == "explicit" else {}))
    blocked = []

    def contention(lock):
        assert lock.lock_path == s.registry.lock_path
        blocked.append(True)
        raise FileLockTimeout("registry unavailable")

    with monkeypatch.context() as m:
        m.setattr(s.registry, "_cached_data", None)
        m.setattr(s.registry, "_load", Mock(side_effect=OSError("test read failure")))
        m.setattr(FileLock, "acquire", contention)
        reply = send(s, message)
    assert reply["result"]["structuredContent"]["reason"] == "lock_timeout"
    assert [r["payload"] for r in rows(s)] == [message, reply]
    assert rows(s)[1]["failed"] and not s.debug_logs.last_error
    assert len(blocked) == 1


@pytest.mark.parametrize("target", ["explicit", "implicit", "gallery"])
def test_unreadable_registry_does_not_expose_excluded_calls(setup, monkeypatch, target):
    s, a, _ = setup
    policy(s, action="enable", scope="global", level="full")
    policy(s, action="disable", instance_id=a)
    before = rows(s)
    message = request("py_eval", code="hidden", **({"instance_id": a} if target == "explicit" else {}))
    if target == "gallery":
        message = request("similar_functions", scope="all", instance_id=a)
        monkeypatch.setattr(similarity, "dispatch", lambda *args: {"private": "hidden"})
    with monkeypatch.context() as m:
        m.setattr(s.registry, "_cached_data", None)
        m.setattr(s.registry, "_load", Mock(side_effect=OSError("test read failure")))
        # Simulate a successful route despite unavailable diagnostic metadata.
        m.setattr(s.registry, "get_active", lambda: a)
        result = send(s, message)
    assert "result" in result and not result["result"]["isError"], result
    assert rows(s) == before and not s.debug_logs.last_error


def test_global_settings_remain_available_when_registry_is_busy(setup, monkeypatch):
    s, _, _ = setup
    with monkeypatch.context() as m:
        m.setattr(s.registry, "_cached_data", None)
        m.setattr(s.registry, "_load", Mock(side_effect=OSError("test read failure")))
        enabled = policy(s, action="enable", scope="global", level="full")
        assert enabled["registry_unavailable"] and enabled["level"] == "full"
        assert not policy(s, action="disable", scope="global")["enabled"]
    assert not s.debug_logs.config.exists()


def test_worker_uses_unique_local_owner_and_never_replays(setup, monkeypatch):
    s, a, b = setup
    policy(s, scope="global", action="enable", level="full")
    policy(s, action="disable", instance_id=a)
    instances = s.registry.list_instances()
    owners = {i: dict(instances[i], pid=os.getpid(), port=12345) for i in (a, b)}
    monkeypatch.setattr(s.registry, "peek_instances", lambda: owners)
    observer = debug_logs.WorkerDebugLogs(s.registry, 12345)
    reply = dict(jsonrpc="2.0", id=1, result={})
    dispatch = Mock(return_value=reply)
    invoke = observer.wrap(dispatch, None)
    frame = request("decompile", instance_id=b, addr="sensitive")
    before = len(rows(s))
    assert invoke(frame) is reply  # ambiguous
    owners[b]["pid"] += 1
    assert invoke(frame) is reply  # excluded even with forged instance_id
    owners[a]["port"] += 1
    assert invoke(frame) is reply  # unregistered
    owners[b]["pid"] = os.getpid()
    assert invoke(dict(jsonrpc="2.0", id=1, method="ping")) is reply
    assert len(rows(s)) == before
    assert invoke(frame) is reply
    assert [r["instances"] for r in rows(s) if r.get("source")] == [[b], [b]]
    monkeypatch.setattr(observer, "_write", Mock(side_effect=OSError("disk full")))
    assert invoke(frame) is reply
    assert observer.last_error == "disk full"
    assert dispatch.call_count == 6 and not observer.pending


@pytest.mark.parametrize("attempts", [2, 3, 4])
def test_successful_snapshot_retry_preserves_history_without_failure(setup, attempts):
    s, target, _ = setup
    policy(s, action="enable", instance_id=target, level="full")
    failed = {"reason": "missing_digest", "error": "No stored digest"}
    check = dict(ok=True, first_attempt=failed, attempts=attempts)
    if attempts > 2:
        check["failed_attempts"] = [failed] * (attempts - 1)
    body = dict(ok=True, verification=check)
    reply = {"result": {"structuredContent": body}}
    assert not debug_logs._failed(reply, "idb_save")
    assert not debug_logs._failed({"result": {"structuredContent": check}}, "idb_verify")
    assert debug_logs._failed(reply, "rename")
    s.router.route_request.return_value = {"structuredContent": body, "content": []}
    send(s, request("idb_save", instance_id=target))
    last = rows(s)[-1]
    assert not last["failed"]
    assert last["payload"]["result"]["structuredContent"]["verification"] == check
    check["decompilation"] = {"ok": False}
    assert debug_logs._failed(reply, "idb_save")
    del check["decompilation"]
    check["ok"] = False
    assert debug_logs._failed(reply, "idb_save")


def test_unstable_analysis_is_logged_but_script_data_is_not():
    from ida_auto_mcp.tools import debug_logs

    def failed(data, name):
        return debug_logs._failed({"result": {"structuredContent": data}}, name)

    assert failed({"unstable_functions": {"0x1": "changed"}}, "decomp_scan")
    assert not failed({"unstable_functions": []}, "pseudocode_check")
    assert not failed({"result": {"failed": True, "unstable_functions": [1]}}, "py_eval")
    assert failed({"result": [{"local": [{"error": "failed edit"}]}]}, "rename")


def test_declared_error_field_is_not_a_failed_operation():
    from ida_auto_mcp.tools import debug_logs

    layout = {"size": 72, "bit_offsets": {"error": 512, "failed": 16, "errors": 32}, "mismatches": []}
    block = {"ok": True, "parsed": True, "layout": layout}
    rows = [block]
    reply = {"result": {"structuredContent": {"result": rows}}}
    assert not debug_logs._failed(reply, "declare_type")
    assert debug_logs._failed(reply, "rename")
    layout["mismatches"].append("different offset")
    assert debug_logs._failed(reply, "declare_type")
    layout["mismatches"].clear()
    rows.append({"ok": False, "error": "parse error"})
    assert debug_logs._failed(reply, "declare_type")
