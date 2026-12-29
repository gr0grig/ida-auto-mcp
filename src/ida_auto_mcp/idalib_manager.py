"""idalib subprocess lifecycle manager.

Spawns, monitors, and terminates headless idalib worker processes.
Each worker opens one binary and listens on a unique localhost port.
Does NOT depend on ``idapro`` — purely manages subprocesses.
"""

from __future__ import annotations

import atexit
import os
import socket
import subprocess
import sys
import threading
import time
from collections import deque
from uuid import uuid4
from typing import TYPE_CHECKING

from .health import is_process_alive, ping_instance, query_binary_identity, _reused_pid
from .identity import (EMPTY_SNAPSHOT_BACKOFF, EMPTY_SNAPSHOT_EXIT, PACKED_OPEN_EXIT, PACKED_CONFLICT_EXIT,
                       database_open_diagnostic, normalize_fingerprint, snapshot_stamp)

if TYPE_CHECKING:
    from .registry import InstanceRegistry

def _close_failure(proc):
    """Report only fixed lifecycle markers. Never echo arbitrary worker stderr."""
    import re
    error = f"Worker exited with status {proc.returncode}. Save not confirmed."
    capture = getattr(proc, "_ida_shutdown_capture", None)
    if not isinstance(capture, tuple):
        return {"error": error}
    thread, chunks = capture
    thread.join(timeout=1)
    if thread.is_alive():
        return {"error": error}
    stages = re.findall(
        rb"shutdown-stage=(publisher|python-cleanup|identity|discard|native-close|native-returned)\r?$",
        b"".join(chunks), re.MULTILINE,
    )
    if not stages:
        return {"error": error}
    stage = stages[-1].decode("ascii")
    return {"error": f"{error} Last shutdown stage: {stage}.", "shutdown_stage": stage}


# Default timeout (seconds) waiting for worker to become ready.
_READY_TIMEOUT = 120
# Poll interval while waiting for worker readiness.
_READY_POLL_INTERVAL = 0.5

# idalib library file name per platform.
_IDALIB_NAMES = {
    "win32": "idalib.dll",
    "darwin": "libidalib.dylib",
    "linux": "libidalib.so",
}


def _startup_identity(host, port, proc, timeout):
    deadline = time.monotonic() + min(5.0, max(0.1, timeout))
    for delay in (0.05, 0.1, 0.2, 0.4, 0.8, 0):
        remaining = deadline - time.monotonic()
        if remaining <= 0 or proc.poll() is not None:
            break
        identity = query_binary_identity(host, port, timeout=min(remaining, 1.5))
        if isinstance(identity, dict):
            module = identity.get("module")
            fingerprint = normalize_fingerprint(identity.get("input_fingerprint"))
            if isinstance(module, str) and module.strip() and fingerprint:
                return module, fingerprint, identity.get("plugin_version")
        if delay:
            time.sleep(min(delay, max(0.0, deadline - time.monotonic())))
    raise ValueError("Worker did not provide a module name and valid stored input fingerprint")


def is_idalib_available() -> bool:
    """Check whether the detected IDA installation includes idalib (Pro only).

    Returns True if idalib.dll / libidalib.* exists in the IDA directory
    resolved from IDADIR or ida-config.json.
    """
    ida_dir = _resolve_ida_dir()
    if not ida_dir:
        return False
    lib_name = _IDALIB_NAMES.get(sys.platform, "libidalib.so")
    return os.path.isfile(os.path.join(ida_dir, lib_name))


def _resolve_ida_dir() -> str | None:
    """Resolve IDA dir from IDADIR env or ida-config.json (no filesystem scan)."""
    env_dir = os.environ.get("IDADIR", "").strip()
    if env_dir and os.path.isdir(env_dir):
        return env_dir
    # ida-config.json
    if sys.platform == "win32":
        cfg_path = os.path.join(os.environ.get("APPDATA", ""), "Hex-Rays", "IDA Pro", "ida-config.json")
    else:
        cfg_path = os.path.join(os.path.expanduser("~"), ".idapro", "ida-config.json")
    try:
        import json
        with open(cfg_path, "r", encoding="utf-8") as f:
            cfg = json.load(f)
        d = cfg.get("Paths", {}).get("ida-install-dir", "").strip()
        if d and os.path.isdir(d):
            return d
    except Exception:
        pass
    return None


def _find_free_port(host: str = "127.0.0.1") -> int:
    """Bind an ephemeral port, release it, return the number.

    There is a small TOCTOU race, but acceptable for localhost-only use.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return s.getsockname()[1]


class IdalibManager:
    """Manages headless idalib worker subprocesses.

    Each call to :meth:`spawn_session` starts a new Python subprocess
    that opens one binary via ``idapro``, starts an HTTP MCP server on
    a unique port, and registers itself in the shared
    :class:`InstanceRegistry` so the router can forward tool calls.
    """

    def __init__(
        self,
        registry: InstanceRegistry,
        python_executable: str | None = None,
    ):
        self.registry = registry
        self._close_namespace = uuid4().hex if sys.platform == "win32" else None
        self.python_executable = python_executable or sys.executable
        # instance_id -> subprocess.Popen
        self._processes: dict[str, subprocess.Popen] = {}
        # Register cleanup on interpreter shutdown
        atexit.register(self.close_all_sessions)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def spawn_session(
        self,
        input_path: str,
        *,
        host: str = "127.0.0.1",
        timeout: int = _READY_TIMEOUT,
        unsafe: bool = False,
        persistent: bool = False,
    ) -> dict:
        """Spawn a headless idalib worker for *input_path*.

        Returns a dict with ``instance_id``, ``host``, ``port``, ``pid``,
        ``binary`` on success, or ``error`` on failure.
        """
        if persistent and sys.platform != "win32":
            return {"error": "Persistent sessions require Windows worker close events"}
        if not is_idalib_available():
            return {
                "error": (
                    "idalib is not available. Headless mode requires IDA Pro "
                    "(IDA Home/Free do not include idalib). "
                    "Ensure IDADIR points to an IDA Pro installation."
                )
            }

        resolved_path = os.path.realpath(input_path)
        if not os.path.isfile(resolved_path):
            return {"error": f"File not found: {input_path}"}

        try:
            stamp = (snapshot_stamp(resolved_path)
                     if resolved_path.lower().endswith((".idb", ".i64")) else None)
        except OSError as exc:
            return {"error": str(exc)}
        deadline = time.monotonic() + timeout
        from .identity import open_evidence
        before_open = open_evidence(resolved_path) if stamp is not None else None
        if before_open and before_open["reason"] == "truncated_payload":
            return dict(error=before_open["detail"], reason=before_open["reason"], attempts=0,
                        open_evidence=dict(before=before_open))
        result = self._spawn_worker(resolved_path, host, timeout, unsafe, persistent)
        conflict = result.pop("_packed_conflict", False)
        if conflict or result.get("_packed_open"):
            result.update(open_evidence=dict(before=before_open, after=open_evidence(resolved_path)),
                          native_status=4, attempts=1)
        packed = result.pop("_packed_open", False)
        if (result.pop("_empty_snapshot", False) or packed) and stamp is not None:
            if packed:
                if time.monotonic() + EMPTY_SNAPSHOT_BACKOFF >= deadline:
                    return result
                time.sleep(EMPTY_SNAPSHOT_BACKOFF)
                hint = database_open_diagnostic(resolved_path)
                if not hint.startswith("undetermined:"):
                    result["error"] += " " + hint
                    return result
            # One fresh address space, only for this exact file and within
            # the original startup deadline. Never retry a partial identity.
            try:
                unchanged = snapshot_stamp(resolved_path) == stamp
            except OSError:
                unchanged = False
            if not unchanged:
                result.update(reason="source_changed", retryable=False)
            remaining = deadline - time.monotonic()
            if unchanged and remaining > 0:
                from .tools.database import _check_cancel
                _check_cancel()
                first = result
                result = self._spawn_worker(resolved_path, host, remaining, unsafe, persistent)
                result.update(first_attempt=first, attempts=2)
                if result.pop("_packed_conflict", False) or result.get("_packed_open"):
                    result.update(open_evidence=dict(before=before_open, after=open_evidence(resolved_path)),
                                  native_status=4)
                result.pop("_empty_snapshot", None)
                result["worker_restarted"] = True
                repeated = result.pop("_packed_open", False)
                if repeated and time.monotonic() < deadline:
                    self._diagnose_packed(result, resolved_path, stamp, deadline)
        return result

    @staticmethod
    def _diagnose_packed(result, path, stamp, deadline):
        """Compare two native failures with a private idat reopen, never serve the copy."""
        from pathlib import Path
        from .tools.database import _executable, _verify

        try:
            if snapshot_stamp(path) != stamp:
                raise ValueError("Packed database changed during startup")
            from .ida_sdk import parse_kernel_version
            versions = {parse_kernel_version(attempt.get("native_open", {}).get("version"))[:2]
                        for attempt in (result, result.get("first_attempt", {}))}
            versions.discard((0, 0))
            if len(versions) != 1:
                result.update(reason="probe_inconclusive")
                result["error"] += " Missing or contradictory native IDA version. No idat probe run."
                return
            version = ".".join(map(str, next(iter(versions))))
            exe = _executable(version, False)
            probe = _verify(None, Path(path), exe, max(0, deadline - time.monotonic()), None)
            if snapshot_stamp(path) != stamp:
                raise ValueError("Packed database changed during diagnosis")
            observed = parse_kernel_version(probe.get("version"))[:2]
            if (probe.get("ok") or probe.get("version")) and observed not in versions:
                result.update(reason="probe_inconclusive", probe=probe, requested_version=version)
                result["error"] += " Cannot confirm that idat matched the native worker version."
                return
            reason = ("packed_copy_opens" if probe.get("ok") else
                      "packed_copy_rejected" if probe.get("reason") == "initialization_failed"
                      else "probe_inconclusive")
            if (reason == "packed_copy_rejected"
                    and "database is empty" in probe.get("native_detail", "").lower()):
                reason = "empty_database"
                result["recovery"] = "Open a known good packed backup. Do not save this view."
            result.update(reason=reason, probe=probe)
            result["error"] += " " + reason + ": " + (
                "idat opened an isolated copy. Check ownership, original path and worker version."
                if probe.get("ok") else probe.get("error", "Inspect idat diagnostics."))
        except (ValueError, OSError) as exc:
            result.update(reason="probe_unavailable")
            result["error"] += " " + str(exc)

    def _spawn_worker(self, resolved_path, host, timeout, unsafe, persistent):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory(prefix="ida-open-") as private:
            evidence = Path(private) / "native.json"
            return self._start_worker(resolved_path, host, timeout, unsafe, persistent, evidence)

    def _start_worker(self, resolved_path, host, timeout, unsafe, persistent, evidence):
        port = _find_free_port(host)

        cmd = [
            self.python_executable,
            "-m", "ida_auto_mcp.idalib_worker",
            "--host", host,
            "--port", str(port),
        ]
        if unsafe:
            cmd.append("--unsafe")
        cmd.append(resolved_path)

        worker_env = dict(os.environ, IDA_AUTO_MCP_OPEN_EVIDENCE=str(evidence))
        worker_env["IDA_AUTO_MCP_REGISTRY_PATH"] = os.path.abspath(self.registry.registry_path)
        creation_flags = 0
        if sys.platform == "win32":
            from .idalib_win_close import ENV_NAME, OWNER_PID
            worker_env[ENV_NAME] = self._close_namespace
            if persistent:
                worker_env.pop(OWNER_PID, None)
            else:
                worker_env[OWNER_PID] = str(os.getpid())
            # Keep CTRL_BREAK as a fallback for older worker interpreters.
            creation_flags = subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP

        try:
            # stdin MUST be DEVNULL: when the MCP server runs as a stdio child
            # of an MCP client (Claude, Trae, Cursor, etc.), its stdin is the
            # MCP protocol pipe. Without stdin=DEVNULL the worker inherits
            # this pipe, and idalib.dll's initialization blocks reading from
            # it — the worker never reaches serve(), causing the persistent
            # "did not become ready" timeout.
            # stdout=DEVNULL discards IDA's analysis output.
            # stderr=PIPE is drained by a background thread (see below) to
            # prevent pipe buffer deadlock.
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL if persistent else subprocess.PIPE,
                creationflags=creation_flags,
                env=worker_env,
            )
        except FileNotFoundError:
            return {
                "error": (
                    f"Python executable not found: {self.python_executable}. "
                    "Set --idalib-python to the correct Python with idapro installed."
                )
            }
        except Exception as exc:
            return {"error": f"Failed to spawn idalib worker: {exc}"}

        # Drain stderr in background to prevent pipe buffer deadlock.
        # Without this, IDA's analysis logs fill the OS pipe and the worker
        # blocks forever on stderr.write(), never starting its HTTP server.
        # Bounded deque so a chatty worker cannot grow memory without limit.
        stderr_chunks: deque[bytes] = deque(maxlen=64)

        def _drain_stderr():
            try:
                for chunk in iter(lambda: proc.stderr.read(4096), b""):
                    stderr_chunks.append(chunk)
            except Exception:
                pass

        stderr_thread = threading.Thread(target=_drain_stderr, daemon=True)
        try:
            if not persistent:
                stderr_thread.start()
            if not self._wait_for_ready(host, port, proc, timeout):
                raise TimeoutError(f"idalib worker did not become ready within {timeout}s")

            # A listening HTTP endpoint can precede a readable IDB. Wait
            # for the same identity the router requires before publishing it.
            binary_name, fingerprint, plugin_version = _startup_identity(host, port, proc, timeout)
            instance_id = self.registry.register(
                pid=proc.pid,
                port=port,
                idb_path=resolved_path,
                host=host,
                binary_name=binary_name,
                binary_path=resolved_path,
                input_fingerprint=fingerprint,
                plugin_version=plugin_version,
                type="idalib",
                **({"persistent": True, "close_namespace": self._close_namespace,
                    "py_eval_enabled": unsafe} if persistent else {}),
            )
        except BaseException as exc:
            self._terminate_gracefully(proc, self._close_namespace)
            if stderr_thread.ident is not None:
                stderr_thread.join(timeout=1)
            if not isinstance(exc, Exception):
                raise
            stderr_text = b"".join(list(stderr_chunks)).decode(errors="replace")[-500:]
            if proc.poll() in (PACKED_CONFLICT_EXIT, PACKED_OPEN_EXIT) and not stderr_text:
                stderr_text = "idapro.open_database returned 4. " + database_open_diagnostic(resolved_path)
            info = {}
            if proc.poll() in (PACKED_CONFLICT_EXIT, PACKED_OPEN_EXIT):
                import json
                try:
                    native = json.loads(evidence.read_text(encoding="utf-8"))
                    if native["pid"] == proc.pid:
                        info.update(native_open=native, reason=native["reason"])
                except (OSError, ValueError, KeyError, TypeError):
                    pass
            return {**info, "error": f"Could not start idalib session: {exc}. Last stderr: {stderr_text}",
                    "_empty_snapshot": proc.poll() == EMPTY_SNAPSHOT_EXIT,
                    "_packed_conflict": proc.poll() == PACKED_CONFLICT_EXIT,
                    "_packed_open": proc.poll() == PACKED_OPEN_EXIT}

        if not persistent:
            proc._ida_shutdown_capture = (stderr_thread, stderr_chunks)
            self._processes[instance_id] = proc
        else:
            # Reap a worker closed by another client while this manager lives.
            threading.Thread(target=proc.wait, daemon=True).start()
        return {
            **({"persistent": True} if persistent else {}),
            "instance_id": instance_id,
            "host": host,
            "port": port,
            "pid": proc.pid,
            "binary": binary_name,
        }

    def close_session(self, instance_id: str) -> dict:
        """Terminate the worker for *instance_id* and unregister it.

        Returns ``{"ok": True}`` on success or ``{"error": ...}`` on failure.
        """
        proc = self._processes.get(instance_id)
        session = self.registry.get_instance(instance_id) if proc else self._persistent(instance_id)
        if proc is not None and proc.poll() is not None:
            self._processes.pop(instance_id, None)
            self.registry.unregister(instance_id)
            return {"error": "Worker already exited. Save status unknown."}
        if session:
            # The control endpoint caches identity from startup. Read live
            # root metadata on the IDA thread before requesting a saving exit.
            expected = normalize_fingerprint(session.get("input_fingerprint"))
            actual = query_binary_identity(session["host"], session["port"], timeout=5)
            if (not expected or not actual or actual.get("segments") == 0
                    or normalize_fingerprint(actual.get("input_fingerprint")) != expected
                    or not actual.get("module") or actual["module"] != session.get("binary_name")):
                return {"error": "Live worker identity is not confirmed. No close request sent."}
        elif proc is not None:
            return {"error": "Worker registration missing. No close request sent."}
        if proc is None:
            if session:
                from .idalib_win_close import close_and_wait
                try:
                    code = close_and_wait(session["close_namespace"], session["pid"])
                except OSError as exc:
                    return {"error": f"Could not confirm persistent worker exit: {exc}"}
                self.registry.unregister(instance_id)
                if code:
                    return {"error": f"Worker exited with status {code}. Save not confirmed."}
                return {"ok": True}
            # The registry is shared; another manager may own this live process.
            return {"error": f"Instance '{instance_id}' is not a managed idalib session"}

        return self._close_owned(instance_id, proc)

    def _close_owned(self, instance_id, proc):
        try:
            self._terminate_gracefully(proc, self._close_namespace)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"error": f"Could not confirm idalib worker exit: {exc}"}

        self._processes.pop(instance_id, None)
        self.registry.unregister(instance_id)
        if isinstance(proc.returncode, int) and proc.returncode:
            return _close_failure(proc)
        return {"ok": True}

    @staticmethod
    def _terminate_gracefully(proc: subprocess.Popen, namespace: str | None = None) -> None:
        """Ask the worker to shut down cleanly, then force-kill if it lingers.

        On Windows, ``proc.terminate()`` maps to TerminateProcess, which the
        worker cannot intercept to close its IDB. Signal its local event or
        use CTRL_BREAK_EVENT if this worker has no event.
        On POSIX, SIGTERM already triggers the worker's clean-shutdown handler.
        """
        if proc.poll() is not None:
            return

        # Step 1: graceful request (CTRL_BREAK on Windows, SIGTERM on POSIX).
        try:
            if sys.platform == "win32":
                from .idalib_win_close import request_close
                if not namespace or not request_close(namespace, proc.pid):
                    import signal as _signal
                    proc.send_signal(_signal.CTRL_BREAK_EVENT)
            else:
                proc.terminate()
            proc.wait(timeout=10)
            return
        except subprocess.TimeoutExpired:
            pass
        except Exception:
            pass

        # Step 2 (Windows only): TerminateProcess, since CTRL_BREAK may be
        # ignored. On POSIX the graceful step already sent SIGTERM, so go
        # straight to the hard kill below instead of repeating terminate().
        if sys.platform == "win32":
            try:
                proc.terminate()
                proc.wait(timeout=5)
                return
            except subprocess.TimeoutExpired:
                pass
            except Exception:
                pass

        # Step 3: hard kill.
        proc.kill()
        proc.wait(timeout=5)

    def _persistent(self, iid):
        info = self.registry.get_instance(iid)
        if (sys.platform == "win32" and info and info.get("type") == "idalib"
                and info.get("persistent") is True and info.get("close_namespace") and not _reused_pid(info)):
            return info

    def close_all_sessions(self) -> int:
        """Terminate all managed idalib workers. Returns count closed."""
        # Process teardown must also release unavailable owned workers.
        return sum(bool(self._close_owned(iid, proc).get("ok"))
                   for iid, proc in list(self._processes.items()))

    def list_sessions(self) -> list[dict]:
        """Return info about all managed idalib sessions."""
        result = []
        for iid, proc in list(self._processes.items()):
            info = self.registry.get_instance(iid)
            alive = is_process_alive(proc.pid)
            if not alive:
                # Clean up dead workers.
                del self._processes[iid]
                self.registry.unregister(iid)
                continue
            result.append({
                "instance_id": iid,
                "pid": proc.pid,
                "host": info.get("host", "127.0.0.1") if info else "127.0.0.1",
                "port": info.get("port", 0) if info else 0,
                "binary_name": info.get("binary_name", "unknown") if info else "unknown",
                "binary_path": info.get("binary_path", "") if info else "",
                "type": "idalib",
            })
        for iid, info in self.registry.list_instances().items():
            if info.get("type") == "idalib" and info.get("persistent") and is_process_alive(info["pid"]) and not _reused_pid(info):
                result.append({k:info.get(k) for k in ("instance_id", "pid", "host", "port", "binary_name",
                                                      "binary_path", "type", "persistent", "py_eval_enabled")} | {"instance_id":iid})
        return result

    def get_status(self, instance_id: str) -> dict:
        """Health / readiness check for a specific idalib session."""
        proc = self._processes.get(instance_id)
        if proc is None:
            session = self._persistent(instance_id)
            if session:
                alive = is_process_alive(session["pid"])
                return dict(instance_id=instance_id, pid=session["pid"], alive=alive, persistent=True,
                            reachable=alive and ping_instance(session["host"],session["port"],timeout=2),
                            binary_name=session["binary_name"], py_eval_enabled=session.get("py_eval_enabled",False))
            return {"error": f"Instance '{instance_id}' is not a managed idalib session"}

        info = self.registry.get_instance(instance_id)
        alive = is_process_alive(proc.pid)
        if not alive:
            del self._processes[instance_id]
            self.registry.unregister(instance_id)
            return {
                "instance_id": instance_id,
                "alive": False,
                "reachable": False,
                "error": "Worker process is dead",
            }

        host = info.get("host", "127.0.0.1") if info else "127.0.0.1"
        port = info.get("port", 0) if info else 0
        reachable = ping_instance(host, port, timeout=5.0)

        return {
            "instance_id": instance_id,
            "pid": proc.pid,
            "alive": True,
            "reachable": reachable,
            "binary_name": info.get("binary_name", "unknown") if info else "unknown",
        }

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _wait_for_ready(
        self,
        host: str,
        port: int,
        proc: subprocess.Popen,
        timeout: int,
    ) -> bool:
        """Return readiness before the deadline, raising if the worker exits."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            exit_code = proc.poll()
            if exit_code is not None:
                raise RuntimeError(f"idalib worker exited with code {exit_code} during startup")
            if ping_instance(host, port, timeout=2.0):
                return True
            time.sleep(_READY_POLL_INTERVAL)
        return False
