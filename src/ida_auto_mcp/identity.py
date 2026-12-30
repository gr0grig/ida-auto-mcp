"""Identity of the original input recorded in an IDA database.

These digests identify the loaded input, not edits to the IDB or the current
contents of a file that may have been replaced on disk.
"""


import hashlib
import os
from pathlib import Path
import stat


# Private startup status. No HTTP listener or save handler was installed.
EMPTY_SNAPSHOT_EXIT = 74
PACKED_OPEN_EXIT = 75
PACKED_CONFLICT_EXIT = 76
# Independent 9.4/9.5 launches can all miss the root during the same second.
EMPTY_SNAPSHOT_BACKOFF = 1.2


def snapshot_stamp(path):
    info = os.stat(path)
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


def compare_disk_input(path: str, algorithm: str, recorded: str, check_cancel) -> dict:
    """Compare a regular file at the loader path against the IDB's recorded digest."""
    result = {"path": path, "algorithm": algorithm}
    if not normalize_fingerprint({"algorithm": algorithm, "digest": recorded}):
        return dict(result, status="unavailable", reason="No valid loader digest")
    source = Path(path)
    if not source.is_absolute() or source.drive.startswith("\\\\"):
        return dict(result, status="unavailable", reason="Expected an absolute local file path")
    digest = hashlib.new(algorithm)
    try:
        # Nonblocking open also permits rejecting a POSIX FIFO without waiting for a writer.
        def open_input(name, flags):
            return os.open(name, flags | getattr(os, "O_NONBLOCK", 0))

        with open(source, "rb", opener=open_input) as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode):
                return dict(result, status="unavailable", reason="Input is not a regular file")
            while True:
                check_cancel()
                chunk = stream.read(1024 * 1024)
                if not chunk:
                    break
                digest.update(chunk)
            after = source.stat()
            if (not os.path.samestat(before, after) or before.st_size != after.st_size
                    or before.st_mtime_ns != after.st_mtime_ns):
                return dict(result, status="unavailable", reason="Input changed during hashing")
    except OSError as exc:
        return dict(result, status="unavailable", reason=str(exc))
    value = digest.hexdigest()
    return dict(result, status="match" if value == recorded.lower() else "mismatch", digest=value)


def normalize_fingerprint(value: object) -> dict[str, str] | None:
    if not isinstance(value, dict):
        return None
    algorithm = value.get("algorithm")
    lengths = {"sha256": 64, "md5": 32}
    if not isinstance(algorithm, str) or algorithm not in lengths:
        return None
    digest = value.get("digest")
    if not isinstance(digest, str):
        return None
    digest = digest.lower()
    if len(digest) != lengths[algorithm] or any(c not in "0123456789abcdef" for c in digest):
        return None
    return {"algorithm": algorithm, "digest": digest}


def read_input_digest(algorithm: str) -> str | None:
    """Return one validated digest recorded by the IDA loader."""
    try:
        import ida_nalt
        raw = getattr(ida_nalt, f"retrieve_input_file_{algorithm}")()
    except Exception:
        return None
    if not isinstance(raw, bytes):
        return None
    value = normalize_fingerprint({"algorithm": algorithm, "digest": raw.hex()})
    return value["digest"] if value else None


def read_input_fingerprint() -> dict[str, str] | None:
    """Read IDB-stored digests on the IDA thread, without reading the input file."""
    for algorithm in ("sha256", "md5"):
        digest = read_input_digest(algorithm)
        if digest:
            return {"algorithm": algorithm, "digest": digest}
    return None


def _operation_tag(pid, port, fingerprint):
    digest = normalize_fingerprint(fingerprint)
    if not digest or not pid or not port:
        return None
    return rf"Local\ida-auto-mcp.busy.{int(pid)}.{int(port)}.{digest['digest']}"


def publish_operation(listener, operation_id, tool):
    """Expose a diagnostic while native IDA code may prevent HTTP callbacks.

    Only the running IDA thread holds a long-lived handle. Windows removes
    the mapping on process exit, even if the worker crashes.
    """
    if os.name != "nt" or not listener:
        return None
    import json
    import mmap
    import time
    try:
        tag = _operation_tag(os.getpid(), listener.server_address[1],
                             listener.operation_identity.get("input_fingerprint"))
        if not tag:
            return None
        payload = json.dumps([operation_id, tool, time.monotonic()]).encode("ascii")
        if len(payload) >= 512:
            return None
        marker = mmap.mmap(-1, 512, tagname=tag)
        marker[:] = payload.ljust(512, b"\0")
        return marker
    except (AttributeError, OSError, TypeError, ValueError):
        return None


# Keep the existing immutable busy marker compatible with older routers.
# Progress is optional, never used to authorize dispatch, and contains only
# numeric counters and known phase codes. A torn sample is discarded.
_PHASES = ("review_inspect", "review_prototype", "review_match", "review_decompile",
           "review_save", "prime_selection", "prime_database", "inspect")
_COUNTERS = ("completed", "total", "function_index", "function_count", "offset", "pass_number")


def _checkpoint_map(pid, operation_id, read=False):
    import mmap
    tag = rf"Local\ida-auto-mcp.progress.{int(pid)}.{operation_id}"
    return mmap.mmap(-1, 128, tagname=tag, access=mmap.ACCESS_READ if read else mmap.ACCESS_WRITE)


class OperationCheckpoint:
    def __init__(self, operation_id):
        try:
            self.buffer = _checkpoint_map(os.getpid(), operation_id)
        except (ValueError, OSError):
            self.buffer = None

    def update(self, row):
        if self.buffer is None or row.get("phase") not in _PHASES:
            return
        import struct
        import zlib
        try:
            address = int(row["address"], 16) if row.get("address") else 0
            counts = [row[k] if type(row.get(k)) is int else -1 for k in _COUNTERS]
            data = struct.pack("<dBBQ6q", row["updated"], _PHASES.index(row["phase"]),
                               bool(row.get("address")), address, *counts)
            self.buffer[:] = (data + struct.pack("<I", zlib.crc32(data))).ljust(128, b"\0")
        except (ValueError, TypeError, OSError, OverflowError, struct.error):
            return

    def close(self):
        if self.buffer is not None:
            self.buffer.close()
            self.buffer = None


def read_checkpoint(info, operation):
    import struct
    import time
    import zlib
    try:
        with _checkpoint_map(info["pid"], operation["operation_id"], read=True) as buf:
            sample = buf[:]
        layout = struct.Struct("<dBBQ6q")
        if zlib.crc32(sample[:layout.size]) != struct.unpack_from("<I", sample, layout.size)[0]:
            return {}
        updated, phase, has_address, ea, *counts = layout.unpack_from(sample)
        age = time.monotonic() - updated
        if not 0 <= age <= operation["elapsed_sec"] + 0.1 or phase >= len(_PHASES):
            return {}
        result = dict(phase=_PHASES[phase], since_progress_sec=round(age, 3))
        if has_address:
            result["address"] = hex(ea)
        result.update((key, n) for key, n in zip(_COUNTERS, counts) if n >= 0)
        return result
    except (ValueError, TypeError, KeyError, OSError, OverflowError, struct.error):
        return {}


def busy_operation(info):
    """Best-effort busy report only. Never authorize dispatch from shared memory."""
    if os.name != "nt":
        return None
    import json
    import mmap
    import re
    import time
    try:
        tag = _operation_tag(info.get("pid"), info.get("port"), info.get("input_fingerprint"))
        if not tag:
            return None
        with mmap.mmap(-1, 512, tagname=tag, access=mmap.ACCESS_READ) as marker:
            data = marker[:].rstrip(b"\0")
        if not data:
            return None
        operation_id, tool, started = json.loads(data)
        elapsed = time.monotonic() - started
        if (re.fullmatch("[0-9a-f]{32}", operation_id) and re.fullmatch("[a-zA-Z0-9_]{1,100}", tool)
                and 0 <= elapsed < 86400):
            return dict(operation_id=operation_id, tool=tool, elapsed_sec=round(elapsed, 3), state="running")
    except (ValueError, TypeError, OSError, OverflowError):
        return None


def _sharing_conflict(path):
    if os.name != "nt":
        return False
    import ctypes as c
    from ctypes import wintypes as w
    kernel = c.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE]
    create.restype = w.HANDLE
    handle = create(str(path), 0x80000000, 0, None, 3, 0, None)
    if handle == w.HANDLE(-1).value:
        return c.get_last_error() in (32, 33)
    kernel.CloseHandle(w.HANDLE(handle))
    return False


def database_open_diagnostic(path):
    """Report observable evidence for initialization status 4 without opening IDA."""
    path = Path(path)
    if path.suffix.lower() not in {".idb", ".i64"}:
        return "Check input format, unpacked sidecars and loader availability. Retry on a fresh packed copy."
    try:
        if _sharing_conflict(path):
            return "sharing_conflict: Windows reports an incompatible open handle. Check the owning process."
        with path.open("rb") as stream:
            header = stream.read(81)
        if len(header) < 32:
            return f"truncated_header: only {len(header)} header bytes. Use a fresh packed copy."
        if header[:4] not in (b"IDA0", b"IDA1", b"IDA2"):
            return "unexpected_header: unrecognized IDB signature. Check the selected file and IDA version."
        if header[:4] == b"IDA2" and header[26:30] == b"\xdd\xcc\xbb\xaa":
            size = path.stat().st_size
            if any(int.from_bytes(header[i:i+8], "little") >= size for i in (6, 14)):
                return "truncated_section: packed section starts outside the file. Use a fresh packed copy."
            # IDA 9.5, uncompressed IDA2 only. The six lengths are logical
            # sizes. Never compare them with the length of a compressed file.
            if (len(header) == 81 and header[30:33] == b"\xb6\x03\x00"
                    and int.from_bytes(header[6:14], "little") == 109
                    and int.from_bytes(header[14:22], "little") == 237):
                lengths = (int.from_bytes(header[i:i+8], "little") for i in range(33, 81, 8))
                minimum = 237 + sum(lengths)
                if minimum > size:
                    return (f"truncated_payload: header and data require at least {minimum} bytes, "
                            f"found {size}. Use a fresh packed copy.")
        sides = [path.with_suffix(ext) for ext in (".id0", ".id1", ".id2", ".nam", ".til")]
        existing = [p for p in sides if p.is_file()]
        if existing:
            locked = [p.name for p in existing if _sharing_conflict(p)]
            if locked:
                return "sharing_conflict: Windows reports open working files " + ", ".join(locked)
            return "unpacked sidecars present: " + ", ".join(p.name for p in existing) + ". Retry on a fresh packed copy."
    except OSError as exc:
        return f"unreadable_file: {exc}"
    return "undetermined: no header or sharing error detected. Check IDA compatibility and verify a fresh packed copy."


def open_evidence(path):
    """Report only observations made at this point in the open sequence."""
    detail = database_open_diagnostic(path)
    code, sep, _ = detail.partition(":")
    return dict(reason=code.replace(" ", "_") if sep else "unsupported_path", detail=detail)
