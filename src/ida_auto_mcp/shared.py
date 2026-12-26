"""Opt-in local stdio host. Authenticated pipes carry JSON bytes only."""
import json
from multiprocessing import AuthenticationError
from multiprocessing.connection import Client, Listener, answer_challenge, deliver_challenge
import queue
import os
from pathlib import Path
import secrets
import sys
import threading
import time

_FAMILY = "AF_PIPE" if os.name == "nt" else "AF_UNIX"


class _Channel:
    """Namespace request and cancellation IDs on a single shared server."""
    def __init__(self, conn, stop=None):
        self.done = False
        self.stop = stop
        self.pending = set()
        self.lock = threading.Lock()
        self.conn = conn
        self.prefix = secrets.token_hex(16) + ":"

    def _encode(self, value):
        return self.prefix + json.dumps(value, ensure_ascii=True) if type(value) in (str, int) else value

    def readline(self, limit):
        try:
            while self.stop is not None:
                if self.stop.is_set():
                    raise EOFError
                if self.conn.poll(.2):
                    break
            raw = self.conn.recv_bytes(limit)
            if self.stop is not None and self.stop.is_set():
                raise EOFError
        except (EOFError, OSError):
            from .vendor.zeromcp.jsonrpc import cancel_request
            with self.lock:
                for key in self.pending:
                    cancel_request(key)
            return b""
        if not raw:
            self.done = True
            return b""
        try:
            msg = json.loads(raw)
        except (UnicodeError, ValueError):
            return raw
        if not isinstance(msg, dict):
            return raw
        if "id" in msg:
            msg["id"] = self._encode(msg["id"])
            if msg.get("method") == "tools/call" and isinstance(msg["id"], str):
                with self.lock:
                    self.pending.add(msg["id"])
        params = msg.get("params")
        if msg.get("method") == "notifications/cancelled" and isinstance(params, dict) and "requestId" in params:
            params["requestId"] = self._encode(params["requestId"])
        return json.dumps(msg, ensure_ascii=False, separators=(",", ":")).encode()

    def write(self, payload):
        msg = json.loads(payload)
        key = msg.get("id")
        if isinstance(key, str) and key.startswith(self.prefix):
            with self.lock:
                self.pending.discard(key)
            msg["id"] = json.loads(key[len(self.prefix):])
        self.conn.send_bytes(json.dumps(msg, separators=(",", ":")).encode() + b"\n")

    def flush(self):
        pass


def _serve_client(server, connection, stop=None):
    with connection:
        channel = _Channel(connection, stop)
        server.stdio(channel, channel, drain=True)
        if channel.done:
            connection.send_bytes(b"")


def host(server, descriptor):
    path = Path(descriptor).absolute()
    key = secrets.token_bytes(32)
    stop = threading.Event()
    ready = set()
    lock = threading.Lock()
    def client(connection):
        with connection:
            try:
                deliver_challenge(connection, key)
                answer_challenge(connection, key)
                with lock:
                    if stop.is_set():
                        return
                    ready.add(threading.current_thread())
                _serve_client(server, connection, stop)
            except (AuthenticationError, EOFError, OSError):
                pass
            finally:
                with lock:
                    ready.discard(threading.current_thread())

    with Listener(family=_FAMILY, backlog=32) as listener:
        info = json.dumps(dict(address=listener.address, key=key.hex()))
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as file:
                file.write(info)

            def accept():
                while not stop.is_set():
                    try:
                        connection = listener.accept()
                    except (AuthenticationError, EOFError, ConnectionError):
                        continue
                    except OSError as exc:
                        if not stop.is_set():
                            print(f"[ida-auto-mcp] listener stopped: {exc}", file=sys.stderr, flush=True)
                            stop.set()
                        return
                    threading.Thread(target=client, args=(connection,), daemon=True).start()

            threading.Thread(target=accept, daemon=True).start()
            print(f"[ida-auto-mcp] shared host ready: {path}", file=sys.stderr, flush=True)
            # Foreground process. Keep stdin open until all clients exit.
            def control():
                with os.fdopen(os.dup(sys.stdin.fileno()), "rb") as stream:
                    for line in stream:
                        if line.strip() == b"stop":
                            break
                stop.set()
            threading.Thread(target=control, daemon=True).start()
            stop.wait()
        finally:
            stop.set()
            with lock:
                running = list(ready)
            for thread in running:
                thread.join()
            if path.exists() and path.read_text("utf-8") == info:
                path.unlink()


def _connect(path, timeout=5):
    result = queue.Queue()
    def attempt():
        try:
            result.put(_open(path, timeout))
        except Exception as exc:
            result.put(exc)
    threading.Thread(target=attempt, daemon=True).start()
    try:
        outcome = result.get(timeout=timeout)
    except queue.Empty:
        raise TimeoutError(f"Shared host connection timed out: {path}") from None
    if isinstance(outcome, Exception):
        raise outcome
    return outcome


def _open(path, timeout):
    deadline = time.monotonic() + timeout
    delay = .05
    while True:
        try:
            if os.name != "nt" and (path.stat().st_mode & 0o077 or path.stat().st_uid != os.getuid()):
                raise ValueError("Shared descriptor must be private to the current user")
            info = json.loads(path.read_text(encoding="utf-8"))
            address = info["address"]
            if os.name == "nt" and not address.startswith("\\\\.\\pipe\\"):
                raise ValueError("Expected a local named pipe")
            return Client(address, family=_FAMILY, authkey=bytes.fromhex(info["key"]))
        except (OSError, EOFError, json.JSONDecodeError) as exc:
            if time.monotonic() + delay >= deadline:
                raise RuntimeError(f"Unable to connect to shared host at {path}: {exc}") from exc
            time.sleep(delay)
            delay = min(delay * 2, .5)


def bridge(descriptor):
    from .vendor.zeromcp import McpServer
    with _connect(Path(descriptor)) as conn:
        finished = threading.Event()

        def send():
            try:
                # A private buffered stream allows a host disconnect to end
                # this process while a client still has its input pipe open.
                with os.fdopen(os.dup(sys.stdin.fileno()), "rb") as stream:
                    while True:
                        raw = stream.readline(McpServer._STDIO_MAX_LINE + 1)
                        if not raw:
                            finished.set()
                            conn.send_bytes(b"")
                            break
                        conn.send_bytes(raw)
            except OSError:
                pass

        threading.Thread(target=send, daemon=True).start()
        try:
            while True:
                raw = conn.recv_bytes()
                if not raw and finished.is_set():
                    return
                sys.stdout.buffer.write(raw)
                sys.stdout.buffer.flush()
        except EOFError:
            raise RuntimeError("Shared host disconnected. Check operation_status before retrying any write.") from None
