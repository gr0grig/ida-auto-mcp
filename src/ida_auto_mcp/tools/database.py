"""Launch a verified IDA GUI or read a disposable copy with the matching idat."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time

from ..health import is_process_alive, query_binary_identity
from ..gui_startup import OPEN_ENV, launch_request
from ..identity import EMPTY_SNAPSHOT_BACKOFF, EMPTY_SNAPSHOT_EXIT, normalize_fingerprint, snapshot_stamp
from ..idalib_manager import _resolve_ida_dir
from ..vendor.zeromcp.jsonrpc import get_current_cancel_event, RequestCancelledError


def _schema(name, description, required, **properties):
    return dict(name=name, description=description, inputSchema=dict(
        type="object", required=required, additionalProperties=False, properties=properties))


_PATH = dict(type="string", description="Absolute local .i64 or .idb path")
_VERSION = dict(type="string", description="IDA version, e.g. 9.2 or 9.5. Defaults to configured installation.")
_TIMEOUT = dict(type="integer", minimum=1, maximum=240, default=60)
SCHEMAS = {
    "instance_register": _schema("instance_register", "Re-register one running local IDA GUI by PID and/or port. Reread metadata and fill a missing registration digest only for the same process, listener and IDB path. Requires a unique IDA listener and consistent loaded input identity.", [],
                                 pid=dict(type="integer", minimum=1), port=dict(type="integer", minimum=1, maximum=65535)),
    "gui_reopen": _schema("gui_reopen", "Save and close this explicit GUI, wait for its process to exit and reopen the same packed database with the same IDA version. Returns the new instance_id. Never forces termination.",
                          ["instance_id", "expected_path"], instance_id=dict(type="string"), expected_path=_PATH,
                          timeout_sec=dict(type="integer", minimum=1, maximum=900, default=240)),
    "gui_open": _schema("gui_open", "Open an existing IDB interactively. Wait for the new PID, IDB path and input identity. Reuses existing sessions by exact path. Only a new child with a confirmed missing root may exit without saving and retry the unchanged file up to twice. Reports startup_retries on recovery. Timeout does not terminate a live GUI.",
                        ["path"], path=_PATH, version=_VERSION, timeout=_TIMEOUT),
    "idb_verify": _schema("idb_verify", "Check a packed IDB by opening a disposable copy with idat. Optionally compare its stored input digest and function count to an open instance. Compare an optional expected sample exactly. Includes address comments and Hex-Rays local bindings by local_id.",
                          ["path"], path=_PATH, version=_VERSION, timeout=_TIMEOUT,
                          expected=dict(type="array", maxItems=100, description="Exact saved values. prototype uses str(tinfo_t). comment is non-repeatable. locals use list_locals IDs.",
                              items=dict(type="object",required=["addr"], additionalProperties=False,properties=dict(
                                  addr=dict(type="string"),name=dict(type="string"),prototype=dict(type="string"),
                                  comment=dict(type="string"),repeatable_comment=dict(type="string"),
                                  function_comment=dict(type="string"),
                                  locals=dict(type="array",minItems=1,maxItems=100,items=dict(
                                      type="object",required=["local_id"],additionalProperties=False,
                                      properties={k:dict(type="string") for k in ("local_id","name","type")}))))),
                          instance_id=dict(type="string", description="Optional comparison instance")),
}
_open_lock = threading.Lock()
_pending = {}
_opening = set()


def _executable(version, gui):
    if not isinstance(version, str) or (version and not re.fullmatch(r"\d+\.\d+", version)):
        raise ValueError("Expected major.minor IDA version")
    name = "ida" if gui else "idat"
    if sys.platform == "win32":
        name += ".exe"
    paths = []
    if version and sys.platform == "win32" and os.environ.get("ProgramFiles"):
        parent = Path(os.environ["ProgramFiles"])
        paths.extend(parent / f"IDA {edition} {version}" for edition in ("Professional", "Pro"))
    configured = _resolve_ida_dir()
    if configured and (not version or version in Path(configured).name.split()):
        paths.append(Path(configured))
    for directory in paths:
        if (directory / name).is_file():
            return directory / name
    raise ValueError(f"{name} not found for IDA {version or 'configured installation'}. Set IDADIR.")


def _check_cancel():
    event = get_current_cancel_event()
    if event is not None and event.is_set():
        raise RequestCancelledError("Database operation cancelled")


def _ready(registry, path, pid=None):
    for iid, info in registry.list_instances().items():
        if pid is not None and info.get("pid") != pid:
            continue
        if Path(info.get("idb_path") or "") != path:
            continue
        if info.get("type", "gui") != "gui":
            raise ValueError("The IDB is already managed by idalib")
        fingerprint = normalize_fingerprint(info.get("input_fingerprint"))
        if not fingerprint and info.get("binary_name") in ("", "unknown", None):
            # Some 9.4/9.5 packed IDBs register with no root metadata.
            # Do not reuse, save or relaunch this process on the user's behalf.
            return {
                "ok": False, "pid": info.get("pid"), "idb_path": str(path),
                "reason": "registration_missing_identity",
                "error": "GUI registered without the input name and fingerprint. "
                         "Check instance_register and verify the packed IDB before saving.",
            }
        identity = query_binary_identity(info["host"], info["port"], timeout=1) if fingerprint else None
        if not identity or fingerprint != normalize_fingerprint(identity.get("input_fingerprint")):
            if pid is None:
                raise ValueError("Existing registration is not ready. Check operation_status before retrying.")
            continue
        if identity.get("module", "").casefold() != info.get("binary_name", "").casefold():
            raise ValueError("Registered module does not match the loaded input")
        return {"ok": True, "pid": info["pid"], "instance_id": iid, "idb_path": str(path),
                "input_fingerprint": fingerprint, "reused": pid is None}


def _child_environment(exe, **overrides):
    # A server started for one release can launch a different release.
    # Otherwise the child may load the parent's incompatible cfg files.
    return dict(os.environ, IDADIR=str(exe.parent), **overrides)


def _open(registry, path, exe, timeout, *, switches=(), startupinfo=None):
    deadline = time.monotonic() + timeout
    # Keep one owner per path across both polling and retry backoff. A
    # different path may launch concurrently, but cannot reap this child.
    while True:
        _check_cancel()
        with _open_lock:
            if path not in _opening:
                _opening.add(path)
                break
        if time.monotonic() >= deadline:
            return {"error": "Another GUI open is in progress", "idb_path": str(path)}
        time.sleep(.1)
    try:
        return _open_owned(registry, path, exe, deadline, switches, startupinfo)
    finally:
        with _open_lock:
            _opening.remove(path)


def _open_owned(registry, path, exe, deadline, switches, startupinfo):
    retries = 0
    stamp = None
    proc = None
    while True:
        _check_cancel()
        with _open_lock:
            previous = proc
            if previous is not None:
                if _pending.get(path) is not previous or snapshot_stamp(path) != stamp:
                    return {"error": "GUI startup owner or packed file changed. No retry.", "pid": previous.pid}
            for key in list(_pending):
                if (key == path or key not in _opening) and _pending[key].poll() is not None:
                    del _pending[key]
            existing = _ready(registry, path)
            if existing:
                return existing
            proc = _pending.get(path)
            if time.monotonic() >= deadline:
                return {"error": "GUI startup deadline expired", "idb_path": str(path)}
            if proc is None:
                if any(path.with_suffix(suffix).exists() for suffix in (".id0", ".id1", ".id2", ".nam", ".til")):
                    raise ValueError("IDB sidecars still exist. Check the owning PID before reopening.")
                if stamp is None:
                    stamp = snapshot_stamp(path)
                env = _child_environment(exe, IDA_AUTO_MCP_REGISTRY_PATH=str(Path(registry.registry_path).resolve()))
                env[OPEN_ENV] = launch_request(path, stamp, deadline)
                proc = subprocess.Popen([str(exe), *switches, str(path)], cwd=exe.parent, env=env,
                                        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                        **({"startupinfo": startupinfo} if startupinfo is not None else {}))
                _pending[path] = proc
        while time.monotonic() < deadline:
            _check_cancel()
            status = proc.poll()
            if status is not None:
                # Only this call's newly launched child can request a fresh
                # attempt. Never discard an existing or timed-out session.
                if status == EMPTY_SNAPSHOT_EXIT and stamp is not None and retries < 2:
                    # Empty loads cluster within a second on 9.4 and 9.5.
                    # Do not retry in the same burst or extend the timeout.
                    if deadline - time.monotonic() <= EMPTY_SNAPSHOT_BACKOFF:
                        return {"error": "Insufficient time to reopen the empty snapshot", "pid": proc.pid}
                    time.sleep(EMPTY_SNAPSHOT_BACKOFF)
                    retries += 1
                    break
                return {"error": "IDA exited before registration", "exit_code": status, "pid": proc.pid,
                        "startup_retries": retries}
            ready = _ready(registry, path, proc.pid)
            if ready:
                if retries:
                    ready["startup_retries"] = retries
                return ready
            time.sleep(.2)
        else:
            return {"error": "GUI registration timed out. Check the existing PID.", "pid": proc.pid, "idb_path": str(path)}
        if time.monotonic() >= deadline:
            return {"error": "GUI startup retry timed out", "pid": proc.pid}


def _reopen(router, path, iid, timeout):
    info = router.registry.get_instance(iid) if iid else None
    if not info or info.get("type", "gui") != "gui" or not info.get("pid"):
        raise ValueError("Select an explicit registered GUI instance")
    pid = info["pid"]
    fingerprint = normalize_fingerprint(info.get("input_fingerprint"))
    if not fingerprint or Path(info.get("idb_path") or "") != path:
        raise ValueError("Expected the exact registered IDB path and a known input digest")
    if type(timeout) is not int or not 1 <= timeout <= 900:
        raise ValueError("Expected timeout_sec in 1..900 seconds")
    deadline = time.monotonic() + timeout

    def request(name, **kwargs):
        reply = router.route_request("tools/call", dict(name=name, arguments=dict(instance_id=iid, **kwargs)))
        if reply.get("isError") or reply.get("error"):
            raise ValueError(str(reply.get("error") or reply.get("content")))
        return reply.get("structuredContent") or {}

    status = request("server_health")
    if Path(status.get("idb_path") or "") != path or not status.get("ida_version"):
        raise ValueError("Cannot verify current database or IDA version")
    exe = _executable(status["ida_version"], True)
    _check_cancel()
    if time.monotonic() >= deadline:
        raise ValueError("GUI reopen deadline expired before close")
    closed = request("ida_close", expected_path=str(path), save=True, expected_pid=pid)
    if not closed.get("close_scheduled") or closed.get("pid") != pid:
        raise ValueError("IDA did not confirm the requested save and exit")
    with _open_lock:
        child = _pending.get(path)
    # The Windows PID can disappear just before the process handle signals.
    # Wait for the owned Popen as well so _open cannot reuse the exiting child.
    while is_process_alive(pid) or (child is not None and child.pid == pid and child.poll() is None):
        _check_cancel()
        if time.monotonic() >= deadline:
            return dict(ok=False, error="GUI exit pending. Check the original PID before reopening.", pid=pid)
        time.sleep(.1)
    result = _open(router.registry, path, exe, deadline - time.monotonic())
    result["previous_pid"] = pid
    if result.get("ok") and (result.get("pid") == pid or result.get("input_fingerprint") != fingerprint):
        result.update(ok=False, error="Reopened GUI did not match the saved input or still has the old PID")
    return result


_VERIFY_SCRIPT = """
import json, os, ida_auto, ida_funcs, ida_nalt, ida_pro, ida_segment, idaapi
from ida_auto_mcp.identity import read_input_fingerprint, normalize_fingerprint
def finish(out):
    # qexit normally repacks even a partially loaded database. Never
    # preserve a bad root or leave it as input to a second verification.
    if (not (out.get("module") or "").strip() or not normalize_fingerprint(out.get("input_fingerprint"))
            or not out.get("segments") or not out.get("stable_metadata")):
        import ida_loader
        ida_loader.set_database_flag(ida_loader.DBFL_KILL)
        out["discard_requested"] = bool(ida_loader.is_database_flag(ida_loader.DBFL_KILL))
    try:
        with open(os.environ["IDA_VERIFY_RESULT"], "w", encoding="utf-8") as f:
            json.dump(out, f)
    finally:
        ida_pro.qexit(0)
if not ida_auto.auto_wait():
    finish(dict(reason="analysis_interrupted", error="Initial autoanalysis interrupted"))
stage = "initial"
def metadata():
    result = {}
    for key, getter in (("functions", ida_funcs.get_func_qty), ("segments", ida_segment.get_segm_qty),
                        ("version", idaapi.get_kernel_version), ("module", ida_nalt.get_root_filename),
                        ("input_fingerprint", read_input_fingerprint)):
        try:
            result[key] = getter()
        except Exception as exc:
            finish(dict(result, reason="metadata_read_failed", stage=stage, field=key,
                        error=f"{stage} metadata read failed for {key}: {type(exc).__name__}"))
    return result
out = metadata()
# Affected kernels can report success and load the segments without the root.
# Stop before executing any comparison or allowing qexit to repack this view.
if (not out["segments"] or not (out["module"] or "").strip()
        or not normalize_fingerprint(out["input_fingerprint"])):
    same = metadata() == out
    empty = bool(out["segments"] and not out["module"] and out["input_fingerprint"] is None)
    finish(dict(out, startup_incomplete=True, startup_empty=empty, stable_metadata=same))
try:
    with open(os.environ["IDA_VERIFY_SAMPLE"],encoding="utf-8") as f:
        request=json.load(f)
    sample=request["sample"]
    if sample:
        from ida_auto_mcp.snapshot_sample import compare
        out.update(compare(sample))
    if request["decompilation"]:
        from ida_auto_mcp.snapshot_sample import decompilation_snapshot, compare_decompilations
        # Match idalib_worker and the GUI before either decompiler pass.
        # An isolated profile has no plugin startup hook of its own.
        from ida_auto_mcp.ida_mcp import ctree_repairs
        ctree_repairs.restore()
        expected=request["decompilation"]
        observed=decompilation_snapshot("sample" if expected["mode"]=="unavailable" else expected["mode"])
        out["decompilation"]=compare_decompilations(expected, observed)
except Exception as exc:
    out["sample_error"]=str(exc)
if not ida_auto.auto_wait():
    finish(dict(reason="analysis_interrupted", error="Final autoanalysis interrupted"))
stage = "final"
out["stable_metadata"] = metadata() == {k: out[k] for k in ("input_fingerprint", "module", "functions", "segments", "version")}
finish(out)
"""


def _verify(router, path, exe, timeout, instance_id, sample=None, *, reference=None, decompilation=None):
    if sample is not None and (not isinstance(sample,list) or len(sample)>100):
        raise ValueError("Expected up to 100 sample rows")
    expected = reference
    if instance_id:
        info = router.registry.get_instance(instance_id)
        if not info or not normalize_fingerprint(info.get("input_fingerprint")):
            raise ValueError("Unknown comparison instance or missing input identity")
        response = router.route_request("tools/call", {"name": "analysis_status",
                                                       "arguments": {"instance_id": instance_id}})
        count = (response.get("structuredContent") or {}).get("function_count")
        if count is None:
            raise ValueError("Cannot read the reference function count")
        expected = (normalize_fingerprint(info["input_fingerprint"]), count)
    deadline = time.monotonic() + timeout
    stamp = snapshot_stamp(path)
    failures = []
    for attempt in range(1, 5):
        _check_cancel()
        if snapshot_stamp(path) != stamp:
            raise ValueError("IDB changed before verification. Retry after saving.")
        data = _verify_once(path, exe, deadline, expected, sample, decompilation)
        if failures:
            data["first_attempt"] = failures[0]
            if len(failures) > 1:
                data["failed_attempts"] = failures
        data["attempts"] = attempt
        if snapshot_stamp(path) != stamp:
            raise ValueError("IDB changed during verification. Retry after saving.")
        # As in the IDALib worker, a fresh 9.5 packed IDB can have an
        # empty root twice. Only extend retries for an actual missing root.
        # A failed second open of a verified pair is always terminal.
        empty_root = any(row.get("reason") in {"missing_digest", "missing_module", "no_segments"}
                         for row in [*failures, data])
        if (attempt >= (4 if empty_root else 2) or data.get("reason") not in {"missing_digest", "missing_module", "no_segments",
                "unstable_metadata", "initialization_failed", "metadata_read_failed", "digest_algorithm_changed"}
                or time.monotonic() + EMPTY_SNAPSHOT_BACKOFF >= deadline):
            return data
        failures.append({k: data[k] for k in ("reason", "error", "module", "input_fingerprint", "functions",
                                         "segments", "checked", "mismatches", "stable_metadata",
                                         "version", "startup_empty", "startup_incomplete",
                                         "stage", "field", "open_evidence", "exit_code", "native_detail", "discard_requested") if k in data})
        time.sleep(EMPTY_SNAPSHOT_BACKOFF)


def _log_signals(file):
    if not file.exists():
        return False, False
    previous = b""
    pattern = re.compile(rb"(?:initialization failed with error 4\b|failed to initialize IDA as library \(error code 4\))", re.I)
    empty = status = False
    with file.open("rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            text = previous + chunk
            match = pattern.search(text)
            if match and match.end() < len(text):
                status = True
            if b"database is empty" in text.lower():
                empty = True
            previous = text[-64:]
    return status or bool(pattern.search(previous)), empty


def _status_four(file):
    return _log_signals(file)[0]


def _copy_decompiler_config(user):
    # IDALib can resolve a different roaming profile than APPDATA. Copy
    # only the active user override, never the source plugins or startup files.
    try:
        import ida_diskio
    except ImportError:
        return
    directory = ida_diskio.get_user_idadir()
    if directory:
        config = Path(directory) / "cfg" / "hexrays.cfg"
        if config.is_file():
            (user / "cfg").mkdir()
            shutil.copyfile(config, user / "cfg" / config.name)


def _verify_once(path, exe, deadline, expected, sample, decompilation=None):
    with tempfile.TemporaryDirectory(prefix="ida-verify-") as directory:
        tmp = Path(directory)
        copied = tmp / ("verify" + path.suffix)
        from ..identity import open_evidence
        before = path.stat()
        source_evidence = open_evidence(path)
        if source_evidence["reason"] == "truncated_payload":
            return dict(ok=False, reason=source_evidence["reason"], error=source_evidence["detail"],
                        open_evidence=dict(source=source_evidence), opens=0)
        try:
            shutil.copyfile(path, copied)
        except OSError as exc:
            return dict(ok=False, reason="copy_failed", open_evidence=dict(source=source_evidence),
                        error=f"Cannot copy snapshot: {type(exc).__name__}. {source_evidence['detail']}")
        copy_evidence = open_evidence(copied)
        after = path.stat()
        if before.st_mtime_ns != after.st_mtime_ns or before.st_size != after.st_size:
            raise ValueError("IDB changed while copying. Retry after saving.")
        script, result = tmp / "check.py", tmp / "report.json"
        sample_path=tmp/"expected.json"
        sample_path.write_text(json.dumps(dict(sample=sample or [], decompilation=decompilation)),encoding="utf-8")
        log, console = tmp / "idat.log", tmp / "console.log"
        user = tmp / "user"
        user.mkdir()
        if decompilation:
            _copy_decompiler_config(user)
        env = _child_environment(exe, IDAUSR=str(user), IDA_VERIFY_RESULT=str(result),
                                 IDA_VERIFY_SAMPLE=str(sample_path), IDA_AUTO_MCP_REGISTRY_PATH=str(tmp / "private.json"))
        # idat may have a different Python search path from the invoking server.
        script.write_text("import sys\nsys.path.insert(0, " + repr(str(Path(__file__).resolve().parents[2]))
                          + ")\n" + _VERIFY_SCRIPT, encoding="utf-8")
        opens = 0

        def check():
            nonlocal opens
            _check_cancel()
            if time.monotonic() >= deadline:
                return dict(ok=False, reason="timeout", error="Verification timed out")
            timed_out = False
            with console.open("wb") as stream, subprocess.Popen(
                    [str(exe), "-A", "-L"+str(log), "-S"+str(script), str(copied)], cwd=tmp, env=env,
                    stdin=subprocess.DEVNULL, stdout=stream, stderr=subprocess.STDOUT,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)) as proc:
                opens += 1
                try:
                    while proc.poll() is None:
                        _check_cancel()
                        if time.monotonic() > deadline:
                            timed_out = True
                            break
                        time.sleep(.1)
                finally:
                    if proc.poll() is None:
                        proc.terminate()
                        proc.wait()
            if timed_out or proc.returncode or not result.exists():
                def tail(file):
                    if not file.exists():
                        return ""
                    with file.open("rb") as stream:
                        stream.seek(max(0, file.stat().st_size - 3000))
                        return stream.read().decode("utf-8", "replace")
                logs = dict(log_tail=tail(log), console_tail=tail(console))
                signals = [_log_signals(f) for f in (log, console)]
                empty = any(row[1] for row in signals)
                if not timed_out and (any(row[0] for row in signals) or (proc.returncode == 4 and empty)):
                    evidence = dict(source=source_evidence, packed_copy=copy_evidence,
                                    after_attempt=open_evidence(copied))
                    detail = next((line.strip()[-256:] for line in reversed(logs["log_tail"].splitlines())
                                   if re.search(r"database is empty|wrong IDB header|sharing violation|access denied|"
                                                r"already open|not a valid database|corrupt|cannot open",
                                                line, re.I)), "")
                    if empty:
                        detail = "Database is empty"
                    return dict(ok=False, reason="initialization_failed", exit_code=proc.returncode,
                                open_evidence=evidence, native_detail=detail, error="idat initialization error 4. "
                                + copy_evidence["detail"] + (" " + detail if detail else ""), **logs)
                return dict(ok=False, error="Verification timed out" if timed_out else "idat did not reopen the copy",
                            reason="timeout" if timed_out else "idat_exit" if proc.returncode else "missing_report",
                            exit_code=proc.returncode, **logs)
            data = json.loads(result.read_text(encoding="utf-8"))
            if data.get("reason") in {"analysis_interrupted", "metadata_read_failed"}:
                return dict(data, ok=False)
            if data.get("stable_metadata") is not True:
                return dict(data, ok=False, reason="unstable_metadata", error="IDB root or counts changed during verification")
            if not data.get("segments"):
                return dict(data, ok=False, reason="no_segments", error="No segments in the reopened IDB")
            if not normalize_fingerprint(data.get("input_fingerprint")):
                return dict(data, ok=False, reason="missing_digest", error="No valid stored input digest in the reopened IDB")
            if not (data.get("module") or "").strip():
                return dict(data, ok=False, reason="missing_module", error="Empty root module name in the reopened IDB")
            if expected and expected[0]["algorithm"] != data["input_fingerprint"]["algorithm"]:
                return dict(data, ok=False, reason="digest_algorithm_changed",
                            error="Stored digest algorithm differs from reference. Cannot compare identities.")
            if expected and (data["input_fingerprint"], data["functions"]) != expected:
                return dict(data, ok=False, error="Input identity or function count differs from reference")
            if decompilation and not data.get("decompilation", {}).get("ok"):
                return dict(data, ok=False, reason="decompilation_mismatch",
                            error=data.get("sample_error") or "Snapshot decompilation differs or is incomplete")
            if sample and (data.get("sample_error") or data.get("mismatches") or data.get("checked")!=len(sample)):
                return dict(data,ok=False,compared=True,error="Snapshot sample differs or could not be checked")
            return dict(data, ok=True, compared=bool(expected or sample), path=str(path))

        first = check()
        if not first["ok"] or not decompilation or decompilation.get("mode") != "all":
            return first
        # A failed comparison is terminal. IDA 9.4/9.5 can also fail to
        # initialize the root before doing any work. A discarded startup
        # invalidates the pair. Prove the same repacked file survived, then
        # require two consecutive full passes on it under the original deadline.
        def packed():
            return copied.is_file() and not any(
                copied.with_suffix(ext).exists() for ext in (".id0", ".id1", ".id2", ".nam", ".til")
            )

        def fingerprint():
            import hashlib

            stamp = snapshot_stamp(copied)
            digest = hashlib.sha256()
            with copied.open("rb") as stream:
                for block in iter(lambda: stream.read(1024 * 1024), b""):
                    _check_cancel()
                    if time.monotonic() >= deadline:
                        return None
                    digest.update(block)
            return (stamp, digest.digest()) if stamp == snapshot_stamp(copied) else None

        affected = bool(re.match(r"^9\.[45](?!\d)", str(first.get("version"))))
        previous = first
        interrupted = []
        discarded_file = None
        fields = ("version", "input_fingerprint", "module", "segments", "functions")
        while True:
            for artifact in (result, log, console):
                artifact.unlink(missing_ok=True)
            if not packed():
                return dict(ok=False, reason="unpacked_after_close", opens=opens,
                            error="idat left no closed packed IDB")
            if time.monotonic() + EMPTY_SNAPSHOT_BACKOFF < deadline:
                time.sleep(EMPTY_SNAPSHOT_BACKOFF)
            before = fingerprint() if affected else None
            if discarded_file is not None and (before != discarded_file or not packed()):
                return dict(ok=False, reason="second_open_failed", second_reason="discarded_file_changed",
                            opens=opens, discarded_startups=interrupted, error="Discarded startup file changed")
            discarded_file = None
            second = check()
            if not second.get("ok"):
                if (before and len(interrupted) < 2 and second.get("reason") == "missing_digest"
                        and second.get("startup_empty") is True and second.get("discard_requested") is True
                        and not second.get("module") and second.get("input_fingerprint") is None
                        and not any(k in second for k in ("decompilation", "sample_error", "checked"))
                        and all(second.get(k) == first[k] for k in ("version", "segments", "functions"))
                        and packed() and fingerprint() == before
                        and time.monotonic() + EMPTY_SNAPSHOT_BACKOFF < deadline):
                    interrupted.append(opens)
                    discarded_file = before
                    previous = None
                    continue
                return dict(second, ok=False, reason="second_open_failed", second_reason=second.get("reason"),
                            opens=opens, discarded_startups=interrupted,
                            error="Second idat verification failed: " + second["error"])
            for field in fields:
                if second[field] != first[field]:
                    return dict(ok=False, reason="second_open_changed", opens=opens, field=field,
                                error="Metadata changed between idat launches: " + field)
            if previous is not None:
                second.update(opens=2, first_decompilation=previous["decompilation"])
                if interrupted:
                    second.update(launches=opens, discarded_startups=interrupted,
                                  verified_launches=[opens - 1, opens])
                return second
            previous = second


def _register(registry, args):
    from ..health import _find_ida_listening_ports, query_binary_metadata
    pid, port = args.get("pid"), args.get("port")
    if not pid and not port:
        raise ValueError("Specify a PID or local IDA listener port")
    matches = {(p,q) for p,q in _find_ida_listening_ports()
               if (pid is None or pid == p) and (port is None or port == q)}
    if len(matches) != 1:
        raise ValueError("Expected one matching local IDA listener. Supply both PID and port.")
    pid, port = matches.pop()
    host = "127.0.0.1"
    metadata = query_binary_metadata(host, port, timeout=3) or {}
    identity = query_binary_identity(host, port, timeout=3) or {}
    digest = normalize_fingerprint(identity.get("input_fingerprint"))
    if not digest or not metadata.get("path") or not metadata.get("module") or metadata["module"] != identity.get("module"):
        raise ValueError("No matching loaded database and input identity")
    for iid, info in registry.list_instances().items():
        if info.get("pid") == pid and info.get("port") == port:
            if Path(info.get("idb_path") or "") != Path(metadata["path"]):
                raise ValueError("Existing registration differs. Check the owning database first.")
            if info.get("input_fingerprint") is None:
                if not registry.fill_missing_identity(iid, info, identity["module"], digest):
                    raise ValueError("The registration changed while refreshing input metadata")
                return dict(instance_id=iid,reused=True,refreshed=True,pid=pid,port=port)
            if normalize_fingerprint(info.get("input_fingerprint")) != digest:
                raise ValueError("Existing registration differs. Check the owning database first.")
            return dict(instance_id=iid, reused=True, pid=pid, port=port)
    iid = registry.register(pid=pid, port=port, host=host, idb_path=metadata["path"],
                            binary_name=metadata["module"], binary_path=metadata.get("input_file",""),
                            input_fingerprint=digest, arch=metadata.get("arch","unknown"), type="gui")
    return dict(instance_id=iid, reused=False, pid=pid, port=port)


def dispatch(router, name, args):
    try:
        if name == "instance_register":
            return _register(router.registry, args)
        path = Path(args.get("expected_path" if name == "gui_reopen" else "path", ""))
        if not path.is_absolute() or path.drive.startswith("\\\\") or path.suffix.lower() not in {".idb", ".i64"}:
            raise ValueError("Expected an absolute local .i64 or .idb path")
        path = path.resolve(strict=True)
        if not path.is_file() or path.stat().st_size == 0:
            raise ValueError("Expected a nonempty packed IDB")
        if name == "gui_reopen":
            return _reopen(router, path, args.get("instance_id"), args.get("timeout_sec", 240))
        timeout = args.get("timeout", 60)
        if type(timeout) is not int or not 1 <= timeout <= 240:
            raise ValueError("Expected timeout in 1..240 seconds")
        exe = _executable(args.get("version", ""), name == "gui_open")
        if name == "gui_open":
            return _open(router.registry, path, exe, timeout)
        return _verify(router, path, exe, timeout, args.get("instance_id"), args.get("expected"))
    except (OSError, ValueError, TypeError) as exc:
        return {"ok": False, "error": str(exc)}
