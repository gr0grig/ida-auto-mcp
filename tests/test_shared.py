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


def test_sdk_connection_closed_before_initialize_then_success(tmp_path):
    import asyncio
    mcp = pytest.importorskip("mcp")
    from ida_auto_mcp.client import initialized_stdio

    # Reproduce a process exit after the SDK sends initialize but before
    # the reply. A real second stdio process must answer the SDK.
    launches = tmp_path / "launches.txt"
    cmd = """
from pathlib import Path
import sys
marker=Path(sys.argv[1])
with marker.open('a') as f:
    f.write('x')
if marker.stat().st_size == 1:
    sys.stdin.buffer.readline()
    sys.exit(1)
from ida_auto_mcp.server import serve
serve('instances.json')
"""
    params = mcp.StdioServerParameters(
        command=sys.executable, args=["-B", "-c", cmd, str(launches)], cwd=tmp_path,
        env={k: os.environ[k] for k in ("PYTHONPATH", "IDA_AUTO_MCP_DISABLE_DISCOVERY") if k in os.environ})
    log = tmp_path / "stderr.txt"
    async def once():
        with log.open("w") as errors:
            async with initialized_stdio(params, errlog=errors) as session:
                assert "idb_save" in {t.name for t in (await session.list_tools()).tools}
    asyncio.run(asyncio.wait_for(once(), 30))
    assert launches.read_text() == "xx"
    assert "Connection closed before initialize" in log.read_text()


def test_shared_initialization_retry_replays_no_tools(tmp_path, monkeypatch):
    first, second = Mock(), Mock()
    first.recv_bytes.side_effect = EOFError()
    second.recv_bytes.return_value = b'{"id":1,"result":{}}\n'
    start = Mock(side_effect=[first, second])
    monkeypatch.setattr(shared, "_connect", start)
    init = b'{"id":1,"method":"initialize"}\n'
    conn, response = shared._first_connection(tmp_path / "host", init)
    assert conn is second and response == second.recv_bytes.return_value
    first.close.assert_called_once()
    first.send_bytes.assert_called_once_with(init)
    second.send_bytes.assert_called_once_with(init)
    broken = Mock()
    broken.send_bytes.side_effect = BrokenPipeError()
    start = Mock(return_value=broken)
    monkeypatch.setattr(shared, "_connect", start)
    with pytest.raises(BrokenPipeError):
        shared._first_connection(tmp_path / "host", b'{"id":2,"method":"tools/call"}\n')
    assert start.call_count == 1 and broken.send_bytes.call_count == 1


def test_first_stdio_read_and_failed_reply_are_visible(capsys):
    from io import BytesIO
    request = json.dumps(dict(jsonrpc="2.0", id=1, method="initialize",
                              params=dict(protocolVersion="2024-11-05", capabilities={},
                                          clientInfo=dict(name="regression", version="1")))).encode() + b"\n"
    stream = Mock()
    stream.readline.side_effect = [OSError("temporary read error"), request, b""]
    output = BytesIO()
    with pytest.raises(OSError, match="temporary read error"):
        server.McpServer("test").stdio(stream, output)
    assert not output.getvalue() and stream.readline.call_count == 1
    assert "temporary read error" in capsys.readouterr().err
    broken = Mock()
    broken.write.side_effect = BrokenPipeError("client closed")
    server.McpServer("test").stdio(BytesIO(request), broken)
    assert broken.write.call_count == 1
    assert "initialize write failed" in capsys.readouterr().err


@pytest.mark.parametrize("reply", ["ok", "error", "wrong_id"])
def test_bridge_pipelined_calls_wait_for_successful_initialize(monkeypatch, reply):
    import io
    import queue
    from types import SimpleNamespace
    from unittest.mock import MagicMock

    init = b'{"jsonrpc":"2.0","id":1,"method":"initialize"}\n'
    mutation = b'{"jsonrpc":"2.0","id":2,"method":"tools/call"}\n'
    response = dict(jsonrpc="2.0", id=4 if reply == "wrong_id" else 1)
    response["error" if reply == "error" else "result"] = {}
    wire = json.dumps(response).encode() + b"\n"
    first, second = MagicMock(), MagicMock()
    first.recv_bytes.side_effect = EOFError()
    frames = queue.Queue()
    def send(frame):
        frames.put(wire if frame == init else b'{"id":2,"result":{}}\n' if frame else b"")
    second.send_bytes.side_effect = send
    second.recv_bytes.side_effect = lambda: frames.get(timeout=5)
    monkeypatch.setattr(shared, "_connect", Mock(side_effect=[first, second]))
    read, write = os.pipe()
    with os.fdopen(write, "wb") as stream:
        stream.write(init + mutation)
    with os.fdopen(read, "rb") as stream:
        captured = io.BytesIO()
        monkeypatch.setattr(shared, "sys", SimpleNamespace(stdin=stream, stdout=SimpleNamespace(buffer=captured),
                                                         stderr=sys.stderr))
        if reply == "wrong_id":
            with pytest.raises(ValueError, match="initialize reply"):
                shared.bridge("fixture")
        else:
            shared.bridge("fixture")
            assert captured.getvalue().startswith(wire)
    first.send_bytes.assert_called_once_with(init)
    forwarded = [c.args[0] for c in second.send_bytes.call_args_list]
    assert forwarded == ([init, mutation, b""] if reply == "ok" else [init])


def test_sdk_never_restarts_after_initialize(monkeypatch):
    import asyncio
    from contextlib import asynccontextmanager
    mcp = pytest.importorskip("mcp")
    from mcp.client import stdio
    from mcp.shared.exceptions import McpError
    from mcp.types import ErrorData
    from ida_auto_mcp.client import initialized_stdio

    starts = []
    @asynccontextmanager
    async def transport(*a, **kw):
        starts.append(True)
        yield ()
    class Session:
        async def __aenter__(self):
            return self
        async def __aexit__(self, *exc):
            return False
        async def initialize(self):
            return True
    monkeypatch.setattr(stdio, "stdio_client", transport)
    monkeypatch.setattr(mcp, "ClientSession", Session)
    async def call():
        async with initialized_stdio(None):
            raise McpError(ErrorData(code=-32000, message="Connection closed"))
    with pytest.raises(McpError):
        asyncio.run(call())
    assert len(starts) == 1


def test_startup_guide_read_retries_transient_error(monkeypatch, capsys):
    read = Mock(side_effect=[PermissionError("guide temporarily busy"), "ready"])
    monkeypatch.setattr(server.Path, "read_text", read)
    monkeypatch.setattr(server.time, "sleep", Mock())
    assert server._read_guide() == "ready" and read.call_count == 2
    assert "guide temporarily busy" in capsys.readouterr().err
