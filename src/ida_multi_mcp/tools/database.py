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

from ..health import query_binary_identity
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
    if version and sys.platform == "win32":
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
                env = _child_environment(exe, IDA_MULTI_MCP_REGISTRY_PATH=str(Path(registry.registry_path).resolve()))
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


_VERIFY_SCRIPT = """
import json, os, ida_auto, ida_funcs, ida_nalt, ida_pro, ida_segment, idaapi
from ida_multi_mcp.identity import read_input_fingerprint
ida_auto.auto_wait()
out = dict(input_fingerprint=read_input_fingerprint(), module=ida_nalt.get_root_filename(),
           functions=ida_funcs.get_func_qty(), segments=ida_segment.get_segm_qty(),
           version=idaapi.get_kernel_version())
try:
    with open(os.environ["IDA_VERIFY_SAMPLE"],encoding="utf-8") as f:
        sample=json.load(f)
    if sample:
        from ida_multi_mcp.snapshot_sample import compare
        out.update(compare(sample))
except Exception as exc:
    out["sample_error"]=str(exc)
with open(os.environ["IDA_VERIFY_RESULT"], "w", encoding="utf-8") as f:
    json.dump(out, f)
ida_pro.qexit(0)
"""


def _verify(router, path, exe, timeout, instance_id, sample=None):
    if sample is not None and (not isinstance(sample,list) or len(sample)>100):
        raise ValueError("Expected up to 100 sample rows")
    expected = None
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
    with tempfile.TemporaryDirectory(prefix="ida-verify-") as directory:
        tmp = Path(directory)
        copied = tmp / ("verify" + path.suffix)
        before = path.stat()
        shutil.copyfile(path, copied)
        after = path.stat()
        if before.st_mtime_ns != after.st_mtime_ns or before.st_size != after.st_size:
            raise ValueError("IDB changed while copying. Retry after saving.")
        script, result = tmp / "check.py", tmp / "report.json"
        script.write_text(_VERIFY_SCRIPT, encoding="utf-8")
        sample_path=tmp/"expected.json"
        sample_path.write_text(json.dumps(sample or []),encoding="utf-8")
        env = _child_environment(exe, IDA_VERIFY_RESULT=str(result), IDA_VERIFY_SAMPLE=str(sample_path), IDA_MULTI_MCP_REGISTRY_PATH=str(tmp / "private.json"))
        with subprocess.Popen([str(exe), "-A", "-Scheck.py", str(copied)], cwd=tmp, env=env,
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)) as proc:
            deadline = time.monotonic() + timeout
            try:
                while proc.poll() is None:
                    _check_cancel()
                    if time.monotonic() > deadline:
                        raise ValueError("Timed out reopening the verification copy")
                    time.sleep(.1)
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait()
        if proc.returncode or not result.exists():
            return {"ok": False, "error": "idat did not reopen the copy", "exit_code": proc.returncode}
        data = json.loads(result.read_text(encoding="utf-8"))
        if not data["segments"] or not normalize_fingerprint(data["input_fingerprint"]):
            return dict(data, ok=False, error="No segments or stored input digest")
        if expected and (data["input_fingerprint"], data["functions"]) != expected:
            return dict(data, ok=False, error="Input identity or function count differs from reference")
        if sample and (data.get("sample_error") or data.get("mismatches") or data.get("checked")!=len(sample)):
            return dict(data,ok=False,compared=True,error="Snapshot sample differs or could not be checked")
        return dict(data, ok=True, compared=bool(expected or sample), path=str(path))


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
        path = Path(args.get("path", ""))
        if not path.is_absolute() or path.drive.startswith("\\\\") or path.suffix.lower() not in {".idb", ".i64"}:
            raise ValueError("Expected an absolute local .i64 or .idb path")
        path = path.resolve(strict=True)
        if not path.is_file() or path.stat().st_size == 0:
            raise ValueError("Expected a nonempty packed IDB")
        timeout = args.get("timeout", 60)
        if type(timeout) is not int or not 1 <= timeout <= 240:
            raise ValueError("Expected timeout in 1..240 seconds")
        exe = _executable(args.get("version", ""), name == "gui_open")
        if name == "gui_open":
            return _open(router.registry, path, exe, timeout)
        return _verify(router, path, exe, timeout, args.get("instance_id"), args.get("expected"))
    except (OSError, ValueError, TypeError) as exc:
        return {"ok": False, "error": str(exc)}
