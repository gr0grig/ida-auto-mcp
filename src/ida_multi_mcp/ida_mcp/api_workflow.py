"""Evidence collection and reviewed IDB edits for recovery workflows."""
from collections import Counter, defaultdict, deque
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
from typing import Annotated

import ida_bytes
import ida_funcs
import ida_hexrays as hx
import ida_ida
import ida_idaapi
import ida_name
import ida_nalt
import ida_segment
import ida_typeinf as ti
import ida_ua
import idautils
import idc

from . import api_core, api_modify, api_types, api_recovery, compat
from .api_decomp_scan import AUTO_FN, _bare, _text
from .rpc import tool
from .sync import CancelledError, IDAError, IDASyncError, idasync, operation_progress, tool_timeout
from .utils import decompile_checked, get_type_by_name, local_id, parse_address

BAD = ida_idaapi.BADADDR


def _digest(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def _entries(addrs, offset, count):
    if offset < 0 or not 1 <= count <= 500:
        raise IDAError("Expected offset >= 0 and count 1..500")
    if addrs is not None:
        items = [addrs] if isinstance(addrs, str) else addrs
        total = len(items)
        entries = [api_recovery._entry(parse_address(a)).start_ea for a in items[offset:offset+count]]
    else:
        total = ida_funcs.get_func_qty()
        entries = [ida_funcs.getn_func(i).start_ea for i in range(offset, min(offset+count, total))]
    return entries, offset + count if offset + count < total else None


def _library_key(ea):
    from .transfer_metadata import _shape
    parts, shapes = [], []
    for a, b in idautils.Chunks(ea):
        raw = ida_bytes.get_bytes(a, b - a)
        if not raw:
            raise ValueError(f"Unreadable chunk at {a:#x}")
        parts.append(hashlib.sha256(raw).hexdigest())
        shapes.append([(p - a, _shape(p)) for p in idautils.Heads(a, b)])
    return _digest(parts), _digest(shapes) if sum(map(len, shapes)) >= 5 else ""


@tool
@idasync
@tool_timeout(120.0)
def name_library(
    action: Annotated[str, "export, preview or import. Import requires the token from preview for this page."],
    library: Annotated[str, "Portable library name under IDA_AUTO_MCP_LIBRARY_DIR or ~/.ida-auto-mcp/libraries"],
    addrs: str | list[str] | None = None, offset: int = 0, count: int = 100,
    normalized: Annotated[bool, "Allow reviewed instruction-shape matches in addition to exact bytes"] = False,
    token: str = "", prototypes: bool = True,
) -> dict:
    """Share named functions and explicit declarations between sequentially opened databases using a SQLite file. Export once per page. Review all candidates before import. Ambiguous source or target names and existing user annotations are protected. Install referenced types first."""
    import sqlite3
    from .api_similarity import _arch
    from .transfer_metadata import _type_at, _decl
    from ..identity import read_input_digest
    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,80}", library) or action not in ("export", "preview", "import"):
        raise IDAError("Expected a simple library name and export, preview or import")
    folder = Path(os.environ.get("IDA_AUTO_MCP_LIBRARY_DIR") or Path.home()/".ida-auto-mcp"/"libraries")
    path = folder / (library + ".sqlite3")
    if not path.is_absolute() or path.is_symlink():
        raise IDAError("Expected an absolute local library directory and a regular file")
    entries, following = _entries(addrs, offset, count)
    source = read_input_digest("sha256")
    if not source:
        raise IDAError("A stored input SHA-256 is required")
    arch = _arch()
    exporting = action == "export"
    if exporting:
        folder.mkdir(parents=True, exist_ok=True)
    elif not path.is_file():
        raise IDAError("Missing library")
    result = dict(path=str(path), next_offset=following, examined=len(entries), arch=arch)
    candidates, conflicts, skipped, pending, state = [], [], [], [], []
    with closing(sqlite3.connect(path, timeout=1)) as db, db:
        db.execute("PRAGMA trusted_schema=OFF")
        if exporting:
            db.execute("CREATE TABLE IF NOT EXISTS symbols_v1(arch TEXT, source TEXT, addr TEXT, raw TEXT, shape TEXT, name TEXT, prototype TEXT, PRIMARY KEY(arch,source,addr))")
            for column in ("raw", "shape"):
                db.execute(f"CREATE INDEX IF NOT EXISTS symbols_{column} ON symbols_v1(arch,{column})")
        for ea in entries:
            operation_progress(ea)
            addr = hex(ea)
            name = ida_name.get_ea_name(ea)
            typ = _type_at(ea)
            prototype = _decl(typ) if typ and typ.is_func() else None
            if exporting and (not name or AUTO_FN.fullmatch(name) or ida_bytes.has_dummy_name(ida_bytes.get_flags(ea))):
                skipped.append(addr)
                db.execute("DELETE FROM symbols_v1 WHERE arch=? AND source=? AND addr=?", (arch, source, addr))
                continue
            raw, shape = _library_key(ea)
            if exporting:
                db.execute("INSERT OR REPLACE INTO symbols_v1 VALUES(?,?,?,?,?,?,?)",
                           (arch, source, addr, raw, shape, name, prototype if prototypes else None))
                continue
            state.append((addr, raw, name, prototype))
            matches = []
            for key, value in (("raw", raw), ("shape", shape if normalized else "")):
                if not value:
                    continue
                matches = db.execute(f"SELECT DISTINCT name,prototype FROM symbols_v1 WHERE arch=? AND {key}=? ORDER BY name,prototype",
                                     (arch, value)).fetchall()
                if matches:
                    break
            if not matches:
                skipped.append(addr)
                continue
            names = {m[0] for m in matches}
            types = {m[1] for m in matches if m[1] and prototypes}
            if len(names) != 1 or len(types) > 1:
                conflicts.append(dict(addr=addr, reason="ambiguous source", names=sorted(names)))
                continue
            wanted = names.pop()
            item = dict(addr=addr, expected_name=name)
            if wanted != name:
                if ((ida_bytes.has_user_name(ida_bytes.get_flags(ea)) and not AUTO_FN.fullmatch(name))
                        or ida_name.get_name_ea(BAD, wanted) not in (BAD, ea)):
                    conflicts.append(dict(addr=addr, reason="protected or occupied name", name=wanted))
                    continue
                item["name"] = wanted
            if types and not prototype:
                item["signature"] = types.pop()
            if "name" in item or "signature" in item:
                pending.append(dict(match=key, item=item))
        if exporting:
            return dict(result, exported=len(entries)-len(skipped), skipped=skipped)
    duplicates = Counter(r["item"].get("name") for r in pending)
    for row in pending:
        item = row["item"]
        if item.get("name") and duplicates[item["name"]] > 1:
            conflicts.append(dict(addr=item["addr"], reason="ambiguous target"))
        else:
            candidates.append(row)
    guard = _digest([source, arch, library, state, candidates])
    if action == "import" and (not token or token != guard):
        raise IDAError("Preview missing or stale. Preview the same page before importing.")
    reserved = set()
    for row in candidates:
        try:
            row["result"] = api_recovery._annotation(row["item"], action != "import", "overwrite", reserved)
        except (ValueError, KeyError, IDAError) as exc:
            row["result"] = dict(ok=False, error=str(exc))
    return dict(result, token=guard, candidates=candidates, conflicts=conflicts, skipped=skipped)
