"""Faults in real CLI subprocesses, isolated to the test's PYTHONPATH."""
import io
import json
import os
from pathlib import Path
import subprocess
import sys
from unittest.mock import Mock, patch

import pytest

from ida_auto_mcp import server


def startup_fault(tmp_path, mode="once"):
    hook = tmp_path / "fault"
    hook.mkdir()
    events = hook / "events"
    # Fail the stdio worker *after* reading initialize, before importing
    # the server. No test flags or startup hooks in the production package.
    (hook / "sitecustomize.py").write_text("""
import json, os, sys
from pathlib import Path
if sys.argv[0] == '-c' and len(sys.argv) == 3 and 'registry_path' in sys.argv[2]:
    path = Path(__file__).with_name("events")
    mode = """ + repr(mode) + """
    first = not path.exists()
    def event(text):
        with path.open('a') as log:
            print(text, file=log)
    event('start')
    if mode != 'once' or first:
        msg = json.loads(sys.stdin.buffer.readline())
        event(msg['method'])
        if mode in ('once', 'always', 'non_init'):
            os._exit(41)
        if mode == 'error':
            print(json.dumps(dict(id=msg['id'], error=dict(code=-32600, message='invalid'))), flush=True)
        else:
            print(json.dumps(dict(id=msg['id'] if mode != 'wrong' else 99, result={})), flush=True)
        if mode in ('after', 'pipeline'):
            request = json.loads(sys.stdin.buffer.readline())
            event(request['method'])
            if mode == 'pipeline':
                print(json.dumps(dict(id=request['id'], result={'size':len(request['params']['data'])})), flush=True)
                os._exit(0)
            os._exit(42)
        extra = sys.stdin.buffer.readline()
        if extra:
            event('unexpected')
        os._exit(0)
""", encoding="utf-8")
    src = str(Path(server.__file__).resolve().parents[1])
    return events, os.pathsep.join((str(hook), src, os.environ.get("PYTHONPATH", "")))


def init():
    return dict(jsonrpc="2.0", method="initialize", id=0, params=dict(
        protocolVersion="2024-11-05", capabilities={}, clientInfo=dict(name="startup", version="1")))


@pytest.mark.parametrize("mode", ["once", "always", "non_init", "after", "wrong", "error", "pipeline"])
def test_cli_only_retries_isolated_initialize(tmp_path, mode):
    events, pythonpath = startup_fault(tmp_path, mode)
    frames = [] if mode == "non_init" else [init()]
    frames.append(dict(jsonrpc="2.0", method="ping" if mode == "once" else "tools/call",
                       id=1, params={"data": "x" * 100000}))
    run = subprocess.run([sys.executable, "-B", "-m", "ida_auto_mcp", "--registry", str(tmp_path / "registry")],
                         input=b"".join(json.dumps(f).encode() + b"\n" for f in frames),
                         capture_output=True, timeout=20, env=dict(os.environ, PYTHONPATH=pythonpath))
    log = events.read_text().splitlines()
    replies = list(map(json.loads, run.stdout.splitlines()))
    if mode == "once":
        assert log == ["start", "initialize", "start"]
        assert run.returncode == 0 and [r["id"] for r in replies] == [0, 1], run.stderr
        assert b"exit=41" in run.stderr
    elif mode == "always":
        assert log == ["start", "initialize"] * 3 and run.returncode
        reply, = replies
        assert reply["id"] == 0 and reply["error"]["data"]["attempt"] == 3
    elif mode == "non_init":
        assert log == ["start", "tools/call"] and not replies and run.returncode
    elif mode in ("after", "pipeline"):
        assert log == ["start", "initialize", "tools/call"]
        if mode == "pipeline":
            assert run.returncode == 0 and replies[1]["result"]["size"] == 100000
        else:
            assert len(replies) == 1 and run.returncode and b"42" in run.stderr
    else:
        assert log == ["start", "initialize"]
        if mode == "wrong":
            assert run.returncode and replies[0]["error"]["data"]["failure"] == "ValueError"
        else:
            assert not run.returncode and "error" in replies[0]


def test_catalogue_before_transport_retried_without_replay(tmp_registry):
    instance = server.IdaAutoMcpServer(tmp_registry.registry_path)
    with patch.object(server, "IdaAutoMcpServer", return_value=instance), \
            patch.object(instance, "_refresh_tools", side_effect=[OSError("busy"), 1]) as prepare, \
            patch.object(instance.server, "stdio") as stdio:
        server.serve()
    assert prepare.call_count == 2
    stdio.assert_called_once()


def test_short_write_and_failed_initialization():
    request = json.dumps(init()).encode() + b"\n"
    class Short(io.BytesIO):
        def write(self, data):
            return super().write(data[:7])
    out = Short()
    mcp = server.McpServer("test")
    mcp.stdio(io.BytesIO(request), out)
    assert json.loads(out.getvalue())["result"]["serverInfo"]["name"] == "test"
    for count in (0, None):
        with pytest.raises(OSError, match="no progress"):
            mcp.stdio(io.BytesIO(request), Mock(write=Mock(return_value=count)))
    with patch.object(mcp.registry, "dispatch", side_effect=ValueError("broken init")):
        with pytest.raises(ValueError, match="broken init"):
            mcp.stdio(io.BytesIO(request), Short())


def test_worker_dead_before_short_write(monkeypatch, tmp_path):
    from ida_auto_mcp import stdio_startup
    popen = subprocess.Popen
    launches = []
    def launch(cmd, **kwargs):
        if not launches:
            proc = popen([sys.executable, "-B", "-c", "import os;os._exit(22)"], **kwargs)
            proc.wait(timeout=5)
        else:
            proc = popen(cmd, **kwargs)
        launches.append(proc)
        return proc
    monkeypatch.setattr(subprocess, "Popen", launch)
    monkeypatch.setattr(sys, "stderr", Mock(write=Mock(side_effect=BrokenPipeError)))
    worker, reply, ok = stdio_startup._start({"registry_path": str(tmp_path / "registry")},
                                            json.dumps(init()).encode() + b"\n", 1024 * 1024)
    with worker:
        worker.stdin.close()
        assert worker.wait(timeout=5) == 0
    assert len(launches) == 2 and ok and json.loads(reply)["id"] == 0
    assert all(p.stdin.closed and p.stdout.closed for p in launches)


def test_cli_half_close_keeps_queued_replies_and_invalid_jsonrpc(tmp_path):
    invalid = dict(id=1, method="initialize")
    frames = [invalid, init()] + [dict(jsonrpc="2.0", method="tools/list", id=i) for i in range(2, 22)]
    run = subprocess.run([sys.executable, "-B", "-m", "ida_auto_mcp", "--registry", str(tmp_path / "registry")],
                         input=b"".join(json.dumps(f).encode() + b"\n" for f in frames),
                         capture_output=True, timeout=30, check=True, env=dict(os.environ, IDA_MCP_STDIO_WORKERS="1"))
    replies = list(map(json.loads, run.stdout.splitlines()))
    assert replies[0]["id"] is None and replies[0]["error"]["code"] == -32600
    assert sorted(r["id"] for r in replies[1:]) == [0] + list(range(2, 22))


def test_handshake_does_not_wait_on_an_inherited_pipe(monkeypatch, tmp_path):
    import time
    from ida_auto_mcp import stdio_startup
    popen = subprocess.Popen
    import threading
    release = threading.Event()
    processes = []
    def launch(cmd, **kwargs):
        if not processes:
            worker = popen([sys.executable, "-B", "-c", "import time;time.sleep(30)"], **kwargs)
            # Model a reader still awaiting EOF without leaving a child running.
            original = worker.stdout.readline
            def delayed(n):
                release.wait(timeout=8)
                return original(n)
            worker.stdout.readline = delayed
            processes.append(worker)
        else:
            release.set()
            worker = popen(cmd, **kwargs)
            processes.append(worker)
        return worker
    monkeypatch.setattr(subprocess, "Popen", launch)
    monkeypatch.setattr(stdio_startup, "_STARTUP_TIMEOUT", 1)
    started = time.monotonic()
    worker, reply, ok = stdio_startup._start({"registry_path": str(tmp_path / "registry")},
                                            json.dumps(init()).encode() + b"\n", 1024 * 1024)
    with worker:
        worker.stdin.close()
        assert worker.wait(timeout=5) == 0
    assert ok and json.loads(reply)["id"] == 0
    assert processes[0].poll() is not None and time.monotonic() - started < 5


def test_lost_stderr_still_has_startup_evidence(tmp_path):
    _, pythonpath = startup_fault(tmp_path, "always")
    run = subprocess.run([sys.executable, "-B", "-m", "ida_auto_mcp", "--registry", str(tmp_path / "registry")],
                         input=json.dumps(init()).encode() + b"\n", stderr=subprocess.DEVNULL,
                         stdout=subprocess.PIPE, timeout=20, env=dict(os.environ, PYTHONPATH=pythonpath))
    diagnostic = json.loads((tmp_path / "registry.startup.json").read_text())
    assert json.loads(run.stdout)["error"]["data"] == diagnostic
    assert diagnostic["exit_code"] == 41 and diagnostic["attempt"] == 3 and not diagnostic["retry"]
    assert diagnostic["worker_stage"]=="bootstrap" and not diagnostic["supervisor_terminated"]
    assert "clientInfo" not in str(diagnostic) and diagnostic["stage"] == "handshake"


@pytest.mark.parametrize("stage",["import","construct","prepare","transport"])
def test_worker_stage_survives_suppressed_stderr(tmp_path,stage):
    hook=tmp_path/"fault"
    hook.mkdir()
    (hook/"sitecustomize.py").write_text("""
import sys
if sys.argv[0]=='-c' and len(sys.argv)==3:
    phase="""+repr(stage)+"""
    def fail(*args,**kwargs):
        raise RuntimeError("sensitive exception details")
    if phase=='import':
        class Block:
            def find_spec(self,name,*rest):
                if name=='ida_auto_mcp.server':
                    fail()
        sys.meta_path.insert(0,Block())
    else:
        from ida_auto_mcp.server import IdaAutoMcpServer
        setattr(IdaAutoMcpServer,dict(construct="__init__",prepare="prepare",transport="run")[phase],fail)
""", encoding="utf-8")
    src=str(Path(server.__file__).resolve().parents[1])
    env=dict(os.environ,PYTHONPATH=os.pathsep.join((str(hook),src)),TEMP=str(tmp_path),TMP=str(tmp_path))
    run=subprocess.run([sys.executable,"-B","-m","ida_auto_mcp","--registry",str(tmp_path/"registry")],
                       input=json.dumps(init()).encode()+b"\n",stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                       env=env,timeout=25)
    diag=json.loads((tmp_path/"registry.startup.json").read_text())
    assert diag == json.loads(run.stdout)["error"]["data"]
    assert diag["attempt"] == 3 and diag["worker_stage"]==stage and diag["worker_error"]=="RuntimeError"
    assert not diag["supervisor_terminated"] and diag["exit_code"]==1
    assert b"sensitive" not in run.stdout and not list(tmp_path.glob("ida-handshake-*"))


@pytest.mark.parametrize("permanent", [False, True])
def test_initialize_reader_exhaustion(tmp_path, monkeypatch, permanent):
    from ida_auto_mcp import stdio_startup as startup
    import threading
    start = threading.Thread.start
    attempts = []
    def limited(thread):
        attempts.append(thread)
        if permanent or len(attempts) == 1:
            raise RuntimeError("sensitive worker message")
        return start(thread)
    monkeypatch.setattr(threading.Thread, "start", limited)
    args = (dict(registry_path=str(tmp_path / "registry")), json.dumps(init()).encode() + b"\n", 1024**2)
    if permanent:
        with pytest.raises(startup._StartupFailure) as raised:
            startup._start(*args)
        assert len(attempts) == 3
    else:
        worker, reply, ok = startup._start(*args)
        with worker:
            worker.stdin.close()
            assert worker.wait(timeout=10) == 0
        assert ok and json.loads(reply)["id"] == 0 and len(attempts) == 2
    data = json.loads((tmp_path / "registry.startup.json").read_text())
    assert len(data["attempts"]) == (3 if permanent else 1)
    assert all(r["stage"] == "reader_start" and r["failure"] == "RuntimeError" and
               r["supervisor_terminated"] for r in data["attempts"])
    assert "sensitive" not in str(data)
    if permanent:
        assert raised.value.reply["error"]["data"] == data
