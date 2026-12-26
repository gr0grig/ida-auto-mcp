"""Isolate CLI startup. A worker only gets initialize until it answers."""
from contextlib import suppress
import errno
import json
import os
import queue
import subprocess
import sys
import tempfile
import threading
import time

from . import BASE_PACKAGE
from .vendor.zeromcp.mcp import McpServer, write_all

_STARTUP_TIMEOUT = 10
_WORKER = """
import json, os, sys
sys.path.insert(0, sys.argv[1])
path = os.environ.pop("IDA_AUTO_MCP_HANDSHAKE_FILE", "")
stage = "import"
def mark(phase, error=None):
    global stage
    stage = phase
    if path:
        try:
            # The supervisor removes the file once initialize succeeds.
            # Never recreate it if a later request raises.
            with open(path, "r+", encoding="utf-8") as out:
                json.dump(dict(worker_stage=stage, worker_error=error), out)
                out.truncate()
        except OSError:
            pass
try:
    mark("import")
    from ida_auto_mcp.server import serve
    serve(**json.loads(sys.argv[2]), _startup_stage=mark)
except BaseException as exc:
    mark(stage, type(exc).__name__[:80])
    raise
"""



def _log(message):
    with suppress(OSError, ValueError):
        if sys.stderr is not None:
            print(f"[ida-auto-mcp {os.getpid()}] {message}", file=sys.stderr, flush=True)


class _StartupFailure(RuntimeError):
    def __init__(self, request_id, diagnostic):
        self.reply = dict(jsonrpc="2.0", id=request_id, error=dict(
            code=-32000, message="MCP worker initialization failed", data=diagnostic))
        super().__init__(f"Initialization failed: {diagnostic}")


def _record_failure(options, diagnostic):
    """Keep only the latest failure, even for clients discarding stderr."""
    from pathlib import Path
    from .registry import get_default_registry_path
    target = Path(str(options.get("registry_path") or get_default_registry_path()) + ".startup.json")
    target.parent.mkdir(parents=True, exist_ok=True)
    stream = tempfile.NamedTemporaryFile(dir=target.parent, delete=False, mode="w", encoding="utf-8")
    try:
        with stream:
            json.dump(diagnostic, stream)
        os.replace(stream.name, target)
    finally:
        with suppress(OSError):
            os.unlink(stream.name)


class _HandshakeTimeout(TimeoutError):
    """The exchange thread owns cleanup of the pipes after a timeout."""


def _handshake(proc, first, request_id, limit):
    # Bound both the write and read, including a stalled import that never
    # consumes a large initialize. No subsequent request has been forwarded.
    done = queue.Queue()
    abandoned = threading.Event()

    def exchange():
        try:
            write_all(proc.stdin, first)
            done.put(proc.stdout.readline(limit + 1))
        except Exception as exc:
            done.put(exc)
        finally:
            if abandoned.is_set():
                for pipe in (proc.stdin, proc.stdout):
                    with suppress(OSError):
                        pipe.close()

    thread = threading.Thread(target=exchange, daemon=True)
    try:
        thread.start()
    except RuntimeError as exc:
        # exchange() has not run. No initialize bytes have been sent.
        raise BlockingIOError(errno.EAGAIN, "Cannot start initialize reader") from exc
    try:
        reply = done.get(timeout=_STARTUP_TIMEOUT)
    except queue.Empty:
        abandoned.set()
        # A descendant may hold a copy of stdout. Never wait for its EOF.
        if thread.is_alive():
            raise _HandshakeTimeout("initialize timed out") from None
        raise TimeoutError("initialize timed out") from None
    if isinstance(reply, Exception):
        raise reply
    if not reply.endswith(b"\n"):
        raise EOFError("worker closed before a complete initialize reply")
    msg = json.loads(reply)
    if (not isinstance(msg, dict) or type(msg.get("id")) is not type(request_id)
            or msg["id"] != request_id or ("result" in msg) == ("error" in msg)):
        raise ValueError("Invalid worker initialize reply")
    return reply, "result" in msg


def _start(options, first, limit):
    try:
        msg = json.loads(first)
    except ValueError:
        msg = None
    initializing = (isinstance(msg, dict) and msg.get("jsonrpc") == "2.0"
                    and msg.get("method") == "initialize"
                    and type(msg.get("id")) in (str, int) and len(first) <= limit)
    cmd = [sys.executable, "-B", "-c", _WORKER, str(BASE_PACKAGE.parent), json.dumps(options)]
    history = []
    for attempt, delay in enumerate((.1, .3, None), 1):
        proc = None
        evidence = None
        env = os.environ.copy()
        env.pop("IDA_AUTO_MCP_HANDSHAKE_FILE", None)
        if initializing:
            with suppress(OSError):
                with tempfile.NamedTemporaryFile(prefix="ida-handshake-", delete=False) as f:
                    evidence = f.name
                env["IDA_AUTO_MCP_HANDSHAKE_FILE"] = evidence
        try:
            proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env,
                                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            if not initializing:
                return proc, None, True
            return proc, *_handshake(proc, first, msg["id"], limit)
        except BaseException as exc:
            terminated = False
            if proc:
                if isinstance(exc, (EOFError, BrokenPipeError)):
                    # The child's stdio handles may close just before its
                    # exit status becomes available, especially on Windows.
                    with suppress(subprocess.TimeoutExpired):
                        proc.wait(timeout=.15)
                if proc.poll() is None:
                    proc.kill()
                    terminated = True
                proc.wait()
                # A dead worker can fail a second time on the buffered flush
                # inside close(). Keep the original error and retry boundary.
                if not isinstance(exc, _HandshakeTimeout):
                    for pipe in (proc.stdin, proc.stdout):
                        with suppress(OSError):
                            pipe.close()
            _log(f"startup attempt={attempt} pid={getattr(proc, 'pid', None)} "
                 f"exit={getattr(proc, 'returncode', None)} failed: {exc!r}")
            if not initializing or not isinstance(exc, Exception):
                raise
            retry = delay is not None and isinstance(exc, (EOFError, OSError))
            diagnostic = dict(timestamp=time.time(), attempt=attempt, supervisor_pid=os.getpid(),
                              worker_pid=getattr(proc, "pid", None), exit_code=getattr(proc, "returncode", None),
                              stage="handshake" if proc else "spawn", failure=type(exc).__name__,
                              errno=getattr(exc, "errno", None), retry=retry)
            diagnostic.update(supervisor_terminated=terminated, worker_stage="bootstrap" if proc else None)
            if evidence:
                with suppress(OSError, ValueError):
                    with open(evidence, encoding="utf-8") as f:
                        info = json.load(f)
                    if isinstance(info, dict):
                        diagnostic.update(worker_stage=info.get("worker_stage"), worker_error=info.get("worker_error"))
            if isinstance(exc, BlockingIOError) and isinstance(exc.__cause__, RuntimeError):
                diagnostic.update(stage="reader_start", failure=type(exc.__cause__).__name__)
            # Retain earlier phases even when the last failure is a timeout.
            # Do not keep request data, exception messages or recursive history.
            history.append(diagnostic.copy())
            diagnostic["attempts"] = list(history)
            with suppress(Exception):
                _record_failure(options, diagnostic)
            if not retry:
                raise _StartupFailure(msg["id"], diagnostic) from exc
            time.sleep(delay)
        finally:
            if evidence:
                with suppress(OSError):
                    os.unlink(evidence)


def _forward(stream, worker, first):
    try:
        with stream, worker.stdin:
            if first:
                write_all(worker.stdin, first)
            while chunk := stream.read1(65536):
                write_all(worker.stdin, chunk)
    except (OSError, ValueError) as exc:
        _log(f"input closed for pid={worker.pid}: {exc!r}")


def supervise(**options):
    # Continue on this same private reader to keep pipelined bytes. A broken
    # worker must not leave the main thread blocked reading the next request.
    stream = os.fdopen(os.dup(sys.stdin.fileno()), "rb")
    handed_off = False
    worker = None
    try:
        limit = McpServer._STDIO_MAX_LINE
        while True:
            first = stream.readline(limit + 1)
            if not first:
                return
            if first.strip():
                break
        if not first.endswith(b"\n") and len(first) <= limit:
            first += b"\n"
        out = sys.stdout.buffer
        try:
            worker, reply, ready = _start(options, first, limit)
        except _StartupFailure as exc:
            write_all(out, json.dumps(exc.reply).encode() + b"\n")
            raise
        if reply is not None:
            write_all(out, reply)
        if not ready:
            return
        threading.Thread(target=_forward, args=(stream, worker, None if reply else first), daemon=True).start()
        handed_off = True
        while chunk := worker.stdout.read1(65536):
            write_all(out, chunk)
        status = worker.wait()
        if status:
            raise RuntimeError(f"Worker {worker.pid} exited with status {status}. No requests replayed.")
    finally:
        if not handed_off:
            stream.close()
        if worker:
            if worker.poll() is None:
                worker.kill()
            worker.wait()
            worker.stdout.close()
            if not handed_off:
                with suppress(OSError):
                    worker.stdin.close()
