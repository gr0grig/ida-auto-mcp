"""Separate short-lived processes reuse a single local MCP host."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
import subprocess
import sys
import time
from unittest.mock import Mock, patch

import pytest

from ida_auto_mcp import server, shared
from ida_auto_mcp.filelock import FileLock, FileLockTimeout


def test_startup_retry_never_replays_served_requests(capsys):
    ready = Mock()
    ready.run.side_effect = OSError("pipe lost")
    with patch.object(server, "IdaAutoMcpServer", side_effect=[FileLockTimeout("writer"), OSError("busy"), ready]) as start:
        with pytest.raises(OSError, match="pipe lost"):
            server.serve()
    assert start.call_count == 3
    ready.run.assert_called_once()
    log = capsys.readouterr().err
    assert "writer" in log and "busy" in log and "pipe lost" in log


def test_cancellation_scoped_to_client():
    def message(obj):
        return json.dumps(obj).encode()
    conn = Mock()
    a, b = shared._Channel(conn), shared._Channel(conn)
    req = message(dict(id=1, method="tools/call"))
    conn.recv_bytes.side_effect = [req, req, message(dict(method="notifications/cancelled", params=dict(requestId=1)))]
    first, second = [json.loads(c.readline(4096))["id"] for c in (a, b)]
    assert first != second and json.loads(a.readline(4096))["params"]["requestId"] == first
    a.write(message(dict(id=first, result={})))
    assert json.loads(conn.send_bytes.call_args.args[0])["id"] == 1


def test_shared_clients_during_startup(tmp_path, tmp_registry):
    info = tmp_path / "host.json"
    cmd = [sys.executable, "-B", "-m", "ida_auto_mcp"]
    messages = [dict(jsonrpc="2.0", id=1, method="initialize",
                     params=dict(protocolVersion="2024-11-05", capabilities={},
                                 clientInfo=dict(name="regression", version="1"))),
                dict(jsonrpc="2.0", id="1", method="tools/list", params={})]
    def invoke(_):
        run = subprocess.run(cmd + ["--connect", str(info)], timeout=25, text=True,
                             input="".join(json.dumps(m)+"\n" for m in messages),
                             encoding="utf-8", capture_output=True)
        assert not run.returncode, run.stderr
        replies = {r["id"]: r["result"] for r in map(json.loads, run.stdout.splitlines())}
        assert replies[1]["serverInfo"]["name"] == "ida-auto-mcp"
        assert "review_batch" in {t["name"] for t in replies["1"]["tools"]}

    with FileLock(tmp_registry.lock_path), ThreadPoolExecutor(max_workers=20) as pool:
        first = pool.submit(invoke, 0)
        time.sleep(.5)
        with subprocess.Popen(cmd + ["--shared", str(info), "--registry", str(tmp_registry.registry_path)],
                              stdin=subprocess.PIPE, stderr=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
            try:
                first.result(timeout=15)
                list(pool.map(invoke, range(20)))
            finally:
                out, err = proc.communicate(b"stop\n", timeout=10)
                assert not proc.returncode and not out, err
                assert err.count(b"Server starting") == 1 and not info.exists(), err


def test_mcp_sdk_repeated_initialize(tmp_registry):
    import asyncio
    mcp = pytest.importorskip("mcp")
    from mcp.client.stdio import stdio_client
    params = mcp.StdioServerParameters(
        command=sys.executable, args=["-B", "-m", "ida_auto_mcp", "--registry", str(tmp_registry.registry_path)],
        env={k: os.environ[k] for k in ("PYTHONPATH", "IDA_AUTO_MCP_DISABLE_DISCOVERY") if k in os.environ})
    async def once():
        async with stdio_client(params) as (read, write):
            async with mcp.ClientSession(read, write) as session:
                assert (await session.initialize()).serverInfo.name == "ida-auto-mcp"
    async def stress():
        for _ in range(10):
            await asyncio.wait_for(asyncio.gather(*(once() for _ in range(6))), timeout=30)
    with FileLock(tmp_registry.lock_path):
        asyncio.run(stress())


def test_cancel_one_inflight_client_and_drain_other():
    import threading
    from multiprocessing import Pipe
    from ida_auto_mcp.vendor.zeromcp import McpServer
    from ida_auto_mcp.vendor.zeromcp.jsonrpc import get_current_cancel_event

    srv = McpServer("regression", version="1")
    started = threading.Barrier(3)
    release = threading.Event()
    def wait_for_event(slot: int) -> dict:
        event = get_current_cancel_event()
        started.wait(5)
        if slot == 0:
            event.wait(5)
        else:
            release.wait(5)
        return dict(cancelled=event.is_set())
    srv.tools.method(wait_for_event)
    with ThreadPoolExecutor(max_workers=2) as pool:
        pipes = [Pipe(), Pipe()]
        workers = [pool.submit(shared._serve_client, srv, remote) for _, remote in pipes]
        a, b = [local for local, _ in pipes]
        try:
            for i, conn in enumerate((a, b)):
                conn.send_bytes(json.dumps(dict(jsonrpc="2.0", id=1, method="tools/call",
                    params=dict(name="wait_for_event", arguments=dict(slot=i)))).encode())
            started.wait(5)
            b.send_bytes(b"")
            a.send_bytes(b'{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}')
            a.send_bytes(b"")
            for conn, cancelled in [(a, True), (b, False)]:
                assert conn.poll(5)
                reply = json.loads(conn.recv_bytes())
                assert reply["id"] == 1 and reply["result"]["structuredContent"] == dict(cancelled=cancelled)
                assert conn.recv_bytes() == b""
                release.set()
        finally:
            release.set()
            a.close()
            b.close()
        for worker in workers:
            worker.result(timeout=5)


def test_stop_refuses_queued_frames():
    import threading
    stop = threading.Event()
    conn = Mock()
    conn.poll.return_value = True
    stop.set()
    assert shared._Channel(conn, stop).readline(4096) == b""
    conn.recv_bytes.assert_not_called()
