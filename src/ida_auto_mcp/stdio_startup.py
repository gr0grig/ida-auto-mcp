"""Isolate CLI startup. A worker only gets initialize until it answers."""
from contextlib import suppress
import json
import os
import queue
import subprocess
import sys
import threading
import time

from . import BASE_PACKAGE
from .vendor.zeromcp.mcp import McpServer, write_all

_STARTUP_TIMEOUT = 10
_WORKER = """
import json, sys
sys.path.insert(0, sys.argv[1])
from ida_auto_mcp.server import serve
serve(**json.loads(sys.argv[2]))
"""


def _log(message):
    print(f"[ida-auto-mcp {os.getpid()}] {message}", file=sys.stderr, flush=True)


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
    thread.start()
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
    for attempt, delay in enumerate((.1, .3, None), 1):
        proc = None
        try:
            proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            if not initializing:
                return proc, None, True
            return proc, *_handshake(proc, first, msg["id"], limit)
        except BaseException as exc:
            if proc:
                if proc.poll() is None:
                    proc.kill()
                proc.wait()
                # A dead worker can fail a second time on the buffered flush
                # inside close(). Keep the original error and retry boundary.
                if not isinstance(exc, _HandshakeTimeout):
                    for pipe in (proc.stdin, proc.stdout):
                        with suppress(OSError):
                            pipe.close()
            _log(f"startup attempt={attempt} pid={getattr(proc, 'pid', None)} "
                 f"exit={getattr(proc, 'returncode', None)} failed: {exc!r}")
            if not initializing or delay is None or not isinstance(exc, (EOFError, OSError)):
                raise
            time.sleep(delay)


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
        worker, reply, ready = _start(options, first, limit)
        out = sys.stdout.buffer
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
