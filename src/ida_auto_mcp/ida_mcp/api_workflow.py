"""Evidence collection and reviewed IDB edits for recovery workflows."""

from collections import Counter, defaultdict, deque
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
from typing import Annotated, TypedDict

import ida_bytes
import ida_funcs
import ida_hexrays as hx
import ida_ida
import ida_idaapi
import ida_idp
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
        entries = []
        for index, value in enumerate(items[offset : offset + count], offset):
            if type(value) not in (str, int):
                raise IDAError(f"addrs[{index}] must identify a function entry")
            try:
                ea = parse_address(value)
                if hasattr(ida_funcs, "get_func_start"):
                    if ea == ida_idaapi.BADADDR or ida_funcs.get_func_start(ea) != ea:
                        raise ValueError(f"Expected a function entry at {ea:#x}")
                    entries.append(ea)
                else:
                    entries.append(api_recovery._entry(ea).start_ea)
            except (ValueError, IDAError) as exc:
                raise IDAError(f"addrs[{index}]: {exc}") from exc
    else:
        total = ida_funcs.get_func_qty()
        indices = range(offset, min(offset + count, total))
        if hasattr(ida_funcs, "get_func_ea_by_num"):
            entries = [ida_funcs.get_func_ea_by_num(i) for i in indices]
        else:
            entries = [ida_funcs.getn_func(i).start_ea for i in indices]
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
    action: Annotated[
        str, "export, preview or import. Import requires the token from preview for this page."
    ],
    library: Annotated[
        str, "Portable library name under IDA_AUTO_MCP_LIBRARY_DIR or ~/.ida-auto-mcp/libraries"
    ],
    addrs: str | list[str] | None = None,
    offset: int = 0,
    count: int = 100,
    normalized: Annotated[
        bool, "Allow reviewed instruction-shape matches in addition to exact bytes"
    ] = False,
    token: str = "",
    fuzzy: Annotated[
        bool, "Include mutual, unambiguous cross-build sketch matches for review. Requires fresh exports."
    ] = False,
    prototypes: bool = True,
    include_inferred: Annotated[
        bool,
        "Opt in on export to include reviewed IDA-inferred function types, including PDB prototypes that IDA marks as guessed. Excludes Hex-Rays guesses.",
    ] = False,
    metadata: Annotated[
        bool,
        "Include referenced globals, user locals and dependent types. Use the same option when exporting and previewing.",
    ] = False,
    types: Annotated[list[str] | None, "Additional named structures or enums for metadata export"] = None,
) -> dict:
    """Share named functions and explicit declarations between sequentially opened databases using a SQLite file. Export once per page. Review all candidates before import. Ambiguous source or target names and existing user annotations are protected. Enable metadata on export and preview to include type definitions and unambiguous variable matches. Inspect field conflicts before importing with the same options."""
    import sqlite3
    from .api_similarity import _arch, _transfer_record
    from ..tools.build_match import match_functions
    from .transfer_metadata import _type_at, _decl, transfer_metadata

    if types and (not metadata or action != "export" or len(types) > 100):
        raise IDAError("Use types with metadata export only, at most 100 named types")
    opts = dict(prototype=prototypes, globals=True, locals=True, types=types or [])
    bundles = {}
    from ..identity import read_input_digest

    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,80}", library) or action not in ("export", "preview", "import"):
        raise IDAError("Expected a simple library name and export, preview or import")
    folder = Path(os.environ.get("IDA_AUTO_MCP_LIBRARY_DIR") or Path.home() / ".ida-auto-mcp" / "libraries")
    path = folder / (library + ".sqlite3")
    if not path.is_absolute() or path.is_symlink():
        raise IDAError("Expected an absolute local library directory and a regular file")
    entries, following = _entries(addrs, offset, count)
    source = read_input_digest("sha256")
    if not source:
        raise IDAError("A stored input SHA-256 is required")
    arch = _arch()
    exporting = action == "export"
    if include_inferred and (not exporting or not prototypes):
        raise IDAError("include_inferred requires prototype export")
    if exporting:
        folder.mkdir(parents=True, exist_ok=True)
    elif not path.is_file():
        raise IDAError("Missing library")
    result = dict(path=str(path), next_offset=following, examined=len(entries), arch=arch)
    candidates, conflicts, skipped, pending, state = [], [], [], [], []
    # Resolve duplicate targets against the whole requested selection even
    # when only a page of proposals is returned. Never change off-page rows.
    universe = entries
    if not exporting and (offset or following is not None):
        universe = ([parse_address(a) for a in dict.fromkeys([addrs] if isinstance(addrs, str) else addrs)]
                    if addrs is not None else list(idautils.Functions()))
    with closing(sqlite3.connect(path, timeout=1)) as db, db:
        db.execute("PRAGMA trusted_schema=OFF")
        if exporting:
            db.execute(
                "CREATE TABLE IF NOT EXISTS symbols_v1(arch TEXT, source TEXT, addr TEXT, raw TEXT, shape TEXT, name TEXT, prototype TEXT, PRIMARY KEY(arch,source,addr))"
            )
            for column in ("raw", "shape"):
                db.execute(f"CREATE INDEX IF NOT EXISTS symbols_{column} ON symbols_v1(arch,{column})")
        columns = {r[1] for r in db.execute("PRAGMA table_info(symbols_v1)")}
        if exporting and "metadata" not in columns:
            db.execute("ALTER TABLE symbols_v1 ADD COLUMN metadata TEXT")
        if exporting and "features" not in columns:
            db.execute("ALTER TABLE symbols_v1 ADD COLUMN features TEXT")
        fuzzy_pairs = {}
        if fuzzy and not exporting:
            if "features" not in columns:
                raise IDAError("Re-export for fuzzy matching")
            indexed = []
            for rid, features in db.execute("SELECT rowid,features FROM symbols_v1 WHERE arch=?", (arch,)):
                if not features:
                    raise IDAError("Re-export all sources before fuzzy matching")
                indexed.append(dict(json.loads(features), addr=str(rid)))
            queries = [_transfer_record(ea) for ea in universe]
            for pair in match_functions([r for r in queries if "digest" in r], indexed):
                if pair["kind"] == "similar":
                    fuzzy_pairs[pair["source"]] = pair
        if metadata and not exporting and "metadata" not in columns:
            raise IDAError("Re-export with metadata=true before requesting metadata")
        projection = "metadata" if metadata else "NULL"
        for ea in entries:
            operation_progress(ea)
            addr = hex(ea)
            name = ida_name.get_ea_name(ea)
            typ = _type_at(ea)
            if (
                include_inferred
                and typ is None
                and ida_nalt.is_type_guessed_by_ida(ea)
                and not ida_nalt.is_type_guessed_by_hexrays(ea)
            ):
                inferred = ti.tinfo_t()
                if ida_nalt.get_tinfo(inferred, ea) and inferred.is_func():
                    typ = inferred
                    result.setdefault("inferred_prototypes", []).append(addr)
            prototype = _decl(typ) if typ and typ.is_func() else None
            if exporting and (
                not name or AUTO_FN.fullmatch(name) or ida_bytes.has_dummy_name(ida_bytes.get_flags(ea))
            ):
                skipped.append(addr)
                db.execute(
                    "DELETE FROM symbols_v1 WHERE arch=? AND source=? AND addr=?", (arch, source, addr)
                )
                continue
            raw, shape = _library_key(ea)
            if exporting:
                encoded = None
                if metadata:
                    packet = transfer_metadata(ea, opts, None, False)["metadata"]
                    if include_inferred and prototype:
                        packet["prototype"] = prototype
                    encoded = json.dumps(packet, sort_keys=True)
                    if len(encoded) > 4 * 1024 * 1024:
                        raise IDAError(f"Metadata exceeds 4 MiB at {addr}")
                db.execute(
                    "INSERT OR REPLACE INTO symbols_v1(arch,source,addr,raw,shape,name,prototype,metadata,features) VALUES(?,?,?,?,?,?,?,?,?)",
                    (
                        arch,
                        source,
                        addr,
                        raw,
                        shape,
                        name,
                        prototype if prototypes else None,
                        encoded,
                        json.dumps(_transfer_record(ea)),
                    ),
                )
                continue
            state.append((addr, raw, name, prototype))
            matches = []
            for key, value in (("raw", raw), ("shape", shape if normalized else "")):
                if not value:
                    continue
                matches = db.execute(
                    f"SELECT DISTINCT name,prototype,{projection} FROM symbols_v1 WHERE arch=? AND {key}=? ORDER BY name,prototype",
                    (arch, value),
                ).fetchall()
                if matches:
                    break
            if not matches and addr in fuzzy_pairs:
                key = "similar"
                matches = db.execute(
                    f"SELECT name,prototype,{projection} FROM symbols_v1 WHERE arch=? AND rowid=?",
                    (arch, int(fuzzy_pairs[addr]["target"])),
                ).fetchall()
            if not matches:
                skipped.append(addr)
                continue
            names = {m[0] for m in matches}
            signatures = {m[1] for m in matches if m[1] and prototypes}
            if len(names) != 1 or len(signatures) > 1:
                conflicts.append(dict(addr=addr, reason="ambiguous source", names=sorted(names)))
                continue
            wanted = names.pop()
            item = dict(addr=addr, expected_name=name)
            if wanted != name:
                if (
                    ida_bytes.has_user_name(ida_bytes.get_flags(ea)) and not AUTO_FN.fullmatch(name)
                ) or ida_name.get_name_ea(BAD, wanted) not in (BAD, ea):
                    conflicts.append(dict(addr=addr, reason="protected or occupied name", name=wanted))
                    continue
                item["name"] = wanted
            row = dict(match=key, item=item)
            if key == "similar":
                pair = fuzzy_pairs[addr]
                row.update(shared=pair["shared"], runner_up=pair["runner_up"])
            if metadata:
                packets = {m[2] for m in matches}
                if len(packets) != 1 or None in packets:
                    conflicts.append(dict(addr=addr, reason="Missing or ambiguous source metadata"))
                    continue
                packet = json.loads(packets.pop())
                if not prototypes:
                    packet.pop("prototype", None)
                plan = transfer_metadata(ea, opts, packet, False)["metadata"]
                if plan.get("blocked"):
                    conflicts.append(dict(addr=addr, reason=plan["blocked"], types=plan["types"]))
                    continue
                row.update(metadata=plan, source_digest=_digest(packet))
                bundles[addr] = packet
            elif signatures and not prototype:
                item["signature"] = signatures.pop()
            if metadata or "name" in item or "signature" in item:
                pending.append(row)
        if exporting:
            return dict(result, exported=len(entries) - len(skipped), skipped=skipped)
        duplicates = Counter(r["item"].get("name") for r in pending)
        if universe is not entries and any(duplicates):
            page = set(entries)
            for ea in universe:
                if ea in page:
                    continue
                operation_progress(ea)
                raw, shape = _library_key(ea)
                targets = []
                for column, key in (("raw", raw), ("shape", shape if normalized else "")):
                    if not key:
                        continue
                    targets = db.execute(f"SELECT DISTINCT name FROM symbols_v1 WHERE arch=? AND {column}=?", (arch,key)).fetchall()
                    if targets:
                        break
                if not targets and hex(ea) in fuzzy_pairs:
                    targets = db.execute("SELECT name FROM symbols_v1 WHERE arch=? AND rowid=?", (arch,int(fuzzy_pairs[hex(ea)]["target"]))).fetchall()
                for (target,) in targets:
                    if target in duplicates:
                        duplicates[target] += 1
    for row in pending:
        item = row["item"]
        if item.get("name") and duplicates[item["name"]] > 1:
            conflicts.append(dict(addr=item["addr"], reason="ambiguous target"))
        else:
            candidates.append(row)
    guard = _digest([source, arch, library, normalized, fuzzy, metadata, prototypes, state, candidates])
    if action == "import" and (not token or token != guard):
        raise IDAError("Preview missing or stale. Preview the same page before importing.")
    reserved = set()
    for row in candidates:
        try:
            item = row["item"]
            addr = item["addr"]
            if metadata and action == "import":
                ea = parse_address(addr)
                # Revalidate after any earlier rows that share types or globals.
                row["metadata"] = transfer_metadata(ea, opts, bundles[addr], True)["metadata"]
                if row["metadata"].get("blocked"):
                    row["result"] = dict(ok=False, error=row["metadata"]["blocked"])
                    continue
            row["result"] = (
                api_recovery._annotation(item, action != "import", "overwrite", reserved)
                if "name" in item or "signature" in item
                else dict(ok=True, applied=[])
            )
        except (ValueError, KeyError, IDAError) as exc:
            row["result"] = dict(ok=False, error=str(exc))
    # Do not repeat every signature in annotation readback for large pages.
    # Keep the proposal and any failure diagnostics intact.
    if len(candidates) > 32:
        for row in candidates:
            if row["result"].get("ok"):
                row["result"] = {"ok": True}
    return dict(
        result,
        token=guard,
        candidates=candidates,
        conflicts=conflicts,
        skipped=skipped,
        candidate_count=len(candidates),
        ok_count=sum(bool(r["result"].get("ok")) for r in candidates),
    )


@tool
@idasync
def select_functions(
    roots: list[str] | None = None, depth: int = 0, string: str = "", limit: int = 500
) -> dict:
    """Collect roots and their callees to depth N. With string, add functions referencing matching literal substrings. Addresses feed decompile_to_file or analyze_batch."""
    from .api_analysis import callgraph

    if not 0 <= depth <= 50 or not 1 <= limit <= 5000 or not (roots or string):
        raise IDAError("Expected roots or string, depth 0..50 and limit 1..5000")
    selected = {}
    seeds = dict.fromkeys(roots or [])
    if string:
        for ea, text in api_core._get_strings_cache():
            if string not in text:
                continue
            for site in idautils.DataRefsTo(ea):
                func = ida_funcs.get_func(site)
                if func:
                    seeds[hex(func.start_ea)] = None
    clipped = len(seeds) > limit
    for root in list(seeds)[:limit]:
        (graph,) = callgraph.__wrapped__([root], max_depth=depth, max_nodes=limit)
        if graph.get("error"):
            raise IDAError(graph["error"])
        clipped |= graph["truncated"] or graph["per_func_capped"]
        for node in graph["nodes"]:
            selected[node["addr"]] = node["name"]
        if len(selected) > limit:
            clipped = True
            break
    return dict(addrs=list(selected)[:limit], truncated=clipped, roots=len(seeds))


@tool
@idasync
def data_items(
    start: str, end: str, count: int = 100, refs: int = 4, include_code: bool = False, output_file: str = ""
) -> dict:
    """Page defined data, including unnamed items, by address range [start,end). Includes sizes, types and bounded references. Supply output_file (simple .jsonl filename) to stream all pages to IDA_AUTO_MCP_EXPORT_DIR or ~/.ida-auto-mcp/exports without overwriting."""
    from itertools import islice

    first, last = parse_address(start), parse_address(end)
    if not 0 <= first < last <= BAD or not 1 <= count <= 500 or not 0 <= refs <= 50:
        raise IDAError("Expected ordered bounds, count 1..500 and refs 0..50")
    if output_file:
        from .api_coverage import dump_items

        return dump_items(first, last, count, refs, include_code, output_file)
    rows = []
    following = None
    for ea in idautils.Heads(first, last):
        flags = ida_bytes.get_flags(ea)
        if not include_code and not ida_bytes.is_data(flags):
            continue
        if len(rows) == count:
            following = hex(ea)
            break
        row = dict(
            addr=hex(ea),
            size=ida_bytes.get_item_size(ea),
            name=ida_name.get_ea_name(ea),
            type=idc.get_type(ea),
            string=ida_bytes.is_strlit(flags),
            code=ida_bytes.is_code(flags),
        )
        for key, iterator in (("from", idautils.XrefsFrom), ("to", idautils.XrefsTo)):
            values = [hex(r.to if key == "from" else r.frm) for r in islice(iterator(ea, 0), refs + 1)]
            row[key] = values[:refs]
            row[key + "_more"] = len(values) > refs
        rows.append(row)
    return dict(items=rows, next_start=following)


def _pointer_record(ea, width, layout):
    raw = ida_bytes.get_bytes(ea, width if layout == "code" else width * 2)
    if not raw:
        return None
    order = "big" if ida_ida.inf_is_be() else "little"
    pointer = int.from_bytes(raw[:width], order)
    if layout == "code":
        func = ida_funcs.get_func(pointer)
        return pointer if func and func.start_ea == pointer else None
    length = int.from_bytes(raw[width:], order)
    if layout == "length_ptr":
        pointer, length = length, pointer
    if not 0 < length <= 65536 or not ida_bytes.is_mapped(pointer):
        return None
    text = ida_bytes.get_bytes(pointer, length)
    if not text or any(b < 32 and b not in (9, 10, 13) for b in text):
        return None
    return pointer


@tool
@idasync
def find_tables(
    start: str = "",
    end: str = "",
    layout: str = "code",
    minimum: int = 3,
    max_bytes: int = 65536,
    width: int = 0,
    stride: int = 0,
    fields: Annotated[
        list[dict] | None,
        "Custom constraints with offset, width, kind number/pointer/function/rva/string, min/max/equals, length_at and length_width for strings",
    ] = None,
    alignment: int = 0,
    check_functions: bool = False,
) -> dict:
    """Locate consecutive code pointers or string records (ptr_length, length_ptr). Read-only. Scan aligned native words including data labeled as strings. A page completes runs crossing its boundary up to 4096 records. Set check_functions with explicit fields to flag uncalled functions wholly inside validated records. Review evidence before editing."""
    width = width or (8 if ida_ida.inf_is_64bit() else 4)
    if layout not in ("code", "ptr_length", "length_ptr") or width not in (4, 8):
        raise IDAError("Unknown layout or word width")
    size = width * (1 if layout == "code" else 2)
    custom = None
    if fields is not None:
        from .api_coverage import matcher

        size, custom = matcher(fields)
        layout = "custom"
    if check_functions and not custom:
        raise IDAError("Supply verified record constraints first")
    alignment = alignment or width
    if alignment not in (1, 2, 4, 8, 16):
        raise IDAError("Expected alignment 1, 2, 4, 8 or 16")
    stride = stride or size
    if not size <= stride <= 4096 or not 2 <= minimum <= 100 or not 1 <= max_bytes <= 1048576:
        raise IDAError("Check stride, minimum (2..100) and max_bytes (1..1048576)")
    ea = parse_address(start) if start else ida_ida.inf_get_min_ea()
    last = parse_address(end) if end else ida_ida.inf_get_max_ea()
    tables = []
    budget = max_bytes
    while ea < last and budget > 0 and len(tables) < 100:
        seg = ida_segment.getseg(ea) or ida_segment.get_next_seg(ea)
        if not seg or seg.start_ea >= last:
            ea = last
            break
        ea = max(ea, seg.start_ea)
        stop = min(last, seg.end_ea)
        if ea + size > stop:
            ea = stop
            continue
        origin = ea
        sample = []
        n = 0
        while ea + size <= stop and n < 4096:
            ptr = custom(ea) if custom else _pointer_record(ea, width, layout)
            if ptr is None:
                break
            if n < 3:
                sample.append(ptr if custom else dict(target=hex(ptr), name=ida_name.get_ea_name(ptr)))
            n += 1
            ea += stride
        if n >= minimum:
            tables.append(
                dict(
                    addr=hex(origin),
                    count=n,
                    layout=layout,
                    stride=stride,
                    sample=sample,
                    capped=n == 4096,
                    labeled_string=ida_bytes.is_strlit(ida_bytes.get_flags(origin)),
                )
            )
            if check_functions:
                end_record = min(stop, origin + n * stride)
                suspect = []
                for candidate in idautils.Functions(origin, end_record):
                    if (
                        ida_bytes.has_user_name(ida_bytes.get_flags(candidate))
                        or any(b > end_record or a < origin for a, b in idautils.Chunks(candidate))
                        or any(
                            True
                            for site in idautils.FuncItems(candidate)
                            for src in idautils.CodeRefsTo(site, False)
                            if not compat.function_contains(ida_funcs.get_func(candidate), src)
                        )
                    ):
                        continue
                    suspect.append(hex(candidate))
                tables[-1]["uncalled_entries"] = suspect
        else:
            ea = origin + alignment
        budget -= ea - origin
        ea = min(ea, stop)
    return dict(tables=tables, next_start=hex(ea) if ea < last else None)


def _identifier(name):
    if not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z_]\w*", name):
        raise ValueError(f"Expected a C identifier, got {name!r}")
    return name


class PackedField(TypedDict):
    offset: Annotated[int, "Byte offset from the structure start"]
    name: Annotated[str, "Unique member name"]
    ty: Annotated[str, "Fixed-size member type"]


@tool
@idasync
def build_struct(
    name: str,
    fields: Annotated[list[PackedField], "Direct members with byte offset, name and ty"],
    size: int = 0,
    preview: bool = True,
) -> dict:
    """Build a new packed record from reviewed offsets. Fill gaps with byte arrays. Verify the detached layout before saving. Existing named types are protected."""
    if not 1 <= len(fields) <= 2000 or not 0 <= size <= 0x40000000:
        raise IDAError("Expected 1..2000 members and a valid byte size")
    try:
        _identifier(name)
        for index, entry in enumerate(fields):
            if not isinstance(entry, dict) or type(entry.get("offset")) is not int:
                raise IDAError(f"fields[{index}].offset must be a byte offset")
            if not entry.get("name"):
                raise IDAError(f"fields[{index}].name is required")
            _identifier(entry["name"])
            if not isinstance(entry.get("ty"), str) or not entry["ty"].strip():
                raise IDAError(f"fields[{index}].ty must be a fixed-size member type")
    except ValueError as exc:
        raise IDAError(str(exc)) from exc
    cursor, members, offsets = 0, [], {}
    for entry in sorted(fields, key=lambda x: x["offset"]):
        start, field = entry["offset"], _identifier(entry["name"])
        if type(start) is not int or not cursor <= start < 0x40000000 or field in offsets:
            raise IDAError("Overlapping, invalid or duplicate field")
        if start > cursor:
            members.append(f"unsigned char gap_{cursor:X}[{start - cursor}];")
        tif = get_type_by_name(entry["ty"])
        width = tif.get_size()
        if not 0 < width <= 0x40000000 - start or tif.is_func():
            raise IDAError(f"Unknown member width for {field}")
        offsets[field] = start
        members.append(tif._print(field, ti.PRTYPE_SEMI))
        cursor = start + width
    if size and size < cursor:
        raise IDAError("Requested size cuts through a member")
    if size > cursor:
        members.append(f"unsigned char gap_{cursor:X}[{size - cursor}];")
    declaration = "struct " + name + " { " + " ".join(members) + " };"
    # Parse a detached anonymous record, never overwrite a local definition.
    anonymous = compat.parse_type(
        "struct __attribute__((packed)) { " + " ".join(members) + " } mcp_trial;", type_only=True
    )
    if anonymous is None:
        raise IDAError("Could not parse packed layout")
    expected = size or cursor
    if anonymous.get_size() != expected or any(
        compat.tinfo_get_udm(anonymous, k)[1].offset != v * 8 for k, v in offsets.items()
    ):
        raise IDAError("Packed layout failed validation")
    if ti.tinfo_t().get_named_type(None, name):
        raise IDAError("Type already exists")
    if not preview:
        if anonymous.set_named_type(None, name) != ti.TERR_OK:
            raise IDAError("Could not install type")
        api_types._invalidate_type_users()
        check = api_types._verify_layout(dict(name=name, size=expected, offsets=offsets))
        if check["mismatches"]:
            raise IDAError(str(check))
    return dict(
        name=name,
        size=expected,
        applied=not preview,
        offsets=offsets,
        declaration="#pragma pack(push,1)\n" + declaration + "\n#pragma pack(pop)",
    )


def _header_blocks(text, *, definitions=False):
    # Split C declarations only at top level. Keep offsets stable for diagnostics.
    start, line, level = 0, 1, 0
    pieces = re.finditer(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|[{};]', text, re.S)
    for m in pieces:
        if m[0] == "{":
            if level == 0:
                prefix = text[start:m.start()]
                body = definitions and prefix.rstrip().endswith(")") and "=" not in prefix
            level += 1
        elif m[0] == "}":
            level -= 1
            if level == 0 and body:
                yield line + prefix[:len(prefix) - len(prefix.lstrip())].count("\n"), prefix.strip() + ";"
                line += text[start:m.end()].count("\n")
                start = m.end()
        elif m[0] == ";" and level == 0:
            block = text[start : m.end()]
            yield line + len(block[: len(block) - len(block.lstrip())].split("\n")) - 1, block.strip()
            line += block.count("\n")
            start = m.end()
    if text[start:].strip():
        yield line, text[start:].strip()


def _thunks(ea):
    pending, visited = deque([ea]), {ea}
    while pending:
        target = pending.popleft()
        for ref in idautils.XrefsTo(target, 0):
            func = ida_funcs.get_func(ref.frm)
            if not func or not func.flags & ida_funcs.FUNC_THUNK or func.start_ea in visited:
                continue
            actual = ida_funcs.calc_thunk_func_target(func)
            if isinstance(actual, tuple):
                actual = actual[0]
            if actual not in visited:
                continue
            pending.append(func.start_ea)
            visited.add(func.start_ea)
            yield func.start_ea


def _install_prototype(ea, signature, preview, overwrite, pointer=False):
    from .transfer_metadata import _type_at

    current = _type_at(ea)
    wanted = ti.tinfo_t(signature)
    if pointer and not wanted.create_ptr(signature):
        raise ValueError("Invalid pointer type")
    row = dict(addr=hex(ea), before=str(current) if current else None, proposed=str(wanted))
    if (
        current
        and current.equals_to(wanted)
        and current._print("f", ti.PRTYPE_SEMI) == wanted._print("f", ti.PRTYPE_SEMI)
    ):
        return dict(row, status="unchanged")
    if current and not overwrite:
        return dict(row, status="conflict")
    if preview:
        return dict(row, status="preview")
    if not ti.apply_tinfo(ea, wanted, ti.TINFO_DEFINITE):
        return dict(row, status="failed")
    actual = _type_at(ea)
    return dict(row, status="applied" if actual and actual.equals_to(wanted) else "readback_failed")


@tool
@idasync
def apply_header(
    header: str,
    bindings: dict | None = None,
    preview: bool = True,
    overwrite: bool = False,
    thunks: bool = True,
) -> dict:
    """Apply preprocessed C declarations or ordinary function definitions by exact name or explicit name-to-address bindings. Resolve import pointers and chained thunks. Declare dependent types first. Reports each source line and protects existing types by default."""
    if not header.strip() or len(header) > 1048576 or re.search(r"(?m)^\s*#", header):
        raise IDAError("Expected up to 1 MiB of preprocessed declarations")
    rows = []
    for line, declaration in _header_blocks(header, definitions=True):
        result = dict(line=line)
        rows.append(result)
        try:
            name, prototype = compat.SDK.named_function(declaration)
            if not name:
                raise ValueError("Expected a complete function declaration")
            result["name"] = name
            explicit = (bindings or {}).get(name)
            if explicit:
                ea = parse_address(explicit)
            else:
                candidates = {
                    ida_name.get_name_ea(BAD, label)
                    for label in (name, "_" + name, "__imp_" + name, "__imp__" + name)
                } - {BAD}
                if len(candidates) != 1:
                    raise ValueError("Missing or ambiguous target. Provide an explicit binding")
                ea = candidates.pop()
            func = ida_funcs.get_func(ea)
            if (
                not ida_bytes.is_mapped(ea)
                or (func and func.start_ea != ea)
                or ida_bytes.get_item_head(ea) != ea
            ):
                raise ValueError("Expected a mapped entry or an import pointer")
            if not func and not explicit and not ida_name.get_ea_name(ea).startswith("__imp_"):
                raise ValueError("Data slots require explicit bindings")
            targets = list(_thunks(ea)) if thunks else []
            result["changes"] = [_install_prototype(ea, prototype, preview, overwrite, not func)]
            result["changes"].extend(_install_prototype(t, prototype, preview, overwrite) for t in targets)
        except (ValueError, KeyError, TypeError, IDAError) as exc:
            result.update(error=str(exc), declaration=declaration[:300])
    if not preview:
        api_types._invalidate_type_users()
    return dict(results=rows, preview=preview)


@tool
@idasync
def apply_import_prototypes(
    items: Annotated[list[dict], "Rows with addr of import slot and signature"],
    preview: bool = True,
    overwrite: bool = False,
) -> dict:
    """Assign function pointer declarations to import slots and matching entry signatures to their thunk chains."""
    if not 1 <= len(items) <= 200:
        raise IDAError("Expected 1..200 imports")
    results = []
    for item in items:
        ea = parse_address(item["addr"])
        if ida_funcs.get_func(ea) or not ida_bytes.is_mapped(ea) or ida_bytes.get_item_head(ea) != ea:
            raise IDAError("Import slot must be a mapped data head")
        signature = compat.function_signature(item["signature"])
        if not signature.is_func():
            raise IDAError("Expected a function signature")
        targets = list(_thunks(ea))
        results.append(_install_prototype(ea, signature, preview, overwrite, True))
        results.extend(_install_prototype(t, signature, preview, overwrite) for t in targets)
    if not preview:
        api_types._invalidate_type_users()
    return dict(results=results, preview=preview)


def _tree(ea):
    cf = decompile_checked(ea, fresh=True)
    cf.get_pseudocode()
    return cf


def _member(expr):
    if expr.op not in (hx.cot_memptr, hx.cot_memref):
        return None
    owner = expr.x.type
    if owner.is_ptr_or_array():
        owner = owner.get_ptrarr_object()
    if not owner.is_udt():
        return None
    _, member = (
        compat.tinfo_get_udm(owner, expr.m)
        if owner.is_union()
        else owner.get_udm_by_offset(compat.SDK.struct_member_bitoff(expr))
    )
    if member is not None:
        return (
            str(owner.get_final_type_name() or owner),
            member.name,
            member.offset // 8,
            ti.tinfo_t(member.type),
        )


def _parents(cf):
    from .api_decomp_scan import _children

    return {
        child.index: item.cexpr for item in cf.treeitems if item.is_expr() for child in _children(item.cexpr)
    }


def _anchor(expr, parents):
    while expr.ea == BAD and expr.index in parents:
        expr = parents[expr.index]
    return hex(expr.ea) if expr.ea != BAD else None


def _access_role(expr, parent):
    if parent is None:
        return "read"
    if hx.is_assignment(parent.op) and parent.x.index == expr.index:
        return "write" if parent.op == hx.cot_asg else "read_write"
    if parent.op in (hx.cot_preinc, hx.cot_predec, hx.cot_postinc, hx.cot_postdec):
        return "read_write"
    if parent.op == hx.cot_ref:
        return "address"
    if parent.op == hx.cot_call and parent.x.index == expr.index:
        return "call"
    return "read"


@tool
@idasync
def field_accesses(
    addrs: list[str] | str | None = None,
    struct: str = "",
    field: str = "",
    global_addr: str = "",
    argument: int = -1,
    writes_only: bool = False,
    depth: Annotated[
        int, "Follow argument or global pointer copies and direct calls up to 8 hops, 0 for local evidence"
    ] = 0,
    offset: int = 0,
    count: int = 10,
    timeout_sec: Annotated[int, "IDA execution budget in seconds (1..900)"] = 120,
) -> dict:
    """Page functions for ctree member and global accesses. Filter by owner, member, global or argument index. Returns writes, assigned values, call targets and direct argument use. Follow unambiguous aliases, embedded fields and constant array offsets. Each path includes the forwarded expression. Does not resolve aliases through arbitrary memory."""
    if not 1 <= count <= 100:
        raise IDAError("Expected count 1..100")
    entries, following = _entries(addrs, offset, count)
    target = parse_address(global_addr) if global_addr else None
    if depth:
        from .recovery_extended import follow_fields

        return dict(
            follow_fields(entries, argument, target, depth, struct, field, writes_only), next_offset=following
        )
    rows, errors = [], []
    for ea in entries:
        operation_progress(ea)
        try:
            cf = _tree(ea)
            parents = _parents(cf)
            for item in cf.treeitems:
                if not item.is_expr():
                    continue
                expr = item.cexpr
                member = _member(expr)
                if member and target is None:
                    owner, name, pos, typ = member
                    if (struct and struct != owner) or (field and field != name):
                        continue
                    base = _bare(expr.x)
                    while base.op in (hx.cot_memptr, hx.cot_memref, hx.cot_ptr, hx.cot_idx, hx.cot_ref):
                        base = _bare(base.x)
                    row = dict(struct=owner, field=name, offset=pos, type=str(typ))
                    if base.op == hx.cot_var:
                        row["local_id"] = local_id(ea, cf.get_lvars()[base.v.idx])
                        if base.v.idx in cf.argidx:
                            row["argument"] = list(cf.argidx).index(base.v.idx)
                elif (
                    expr.op == hx.cot_obj and not struct and not field and not ida_funcs.get_func(expr.obj_ea)
                ):
                    if target is not None and target != expr.obj_ea:
                        continue
                    row = dict(global_ea=hex(expr.obj_ea), name=ida_name.get_ea_name(expr.obj_ea))
                else:
                    continue
                if argument >= 0 and row.get("argument") != argument:
                    continue
                parent = parents.get(expr.index)
                role = _access_role(expr, parent)
                if role in ("write", "read_write") and hx.is_assignment(parent.op):
                    row["value"] = _text(parent.y, cf)
                if not writes_only or role in ("write", "read_write"):
                    rows.append(
                        dict(
                            row,
                            function=hex(ea),
                            ea=_anchor(expr, parents),
                            access=role,
                            expression=_text(parent if parent is not None else expr, cf),
                        )
                    )
        except (CancelledError, IDASyncError):
            raise
        except Exception as exc:
            errors.append(dict(addr=hex(ea), error=str(exc)))
    return dict(rows=rows, errors=errors, functions_scanned=len(entries), next_offset=following)


def _role_name(name):
    if not name or AUTO_FN.fullmatch(name) or re.fullmatch(r"[av]\d+|(?:arg|var|field|gap|unk)_\w+", name):
        return None
    return re.sub(r"\W+", "_", name).strip("_")[:80] or None


def _induction_variables(cf):
    """Require the same integer in the loop test and a constant-step update."""
    comparisons = {hx.cot_ne,hx.cot_eq,hx.cot_slt,hx.cot_sle,hx.cot_sgt,hx.cot_sge,
                   hx.cot_ult,hx.cot_ule,hx.cot_ugt,hx.cot_uge}

    class Updates(hx.ctree_visitor_t):
        def __init__(self):
            super().__init__(hx.CV_FAST)
            self.steps = set()

        def visit_expr(self, e):
            if (e.op in (hx.cot_preinc,hx.cot_postinc,hx.cot_predec,hx.cot_postdec)
                    or (e.op in (hx.cot_asgadd,hx.cot_asgsub) and _bare(e.y).op == hx.cot_num)):
                if e.x.op == hx.cot_var and e.x.type.is_integral():
                    self.steps.add(e.x.v.idx)
            return 0

    loops = {hx.cit_for:"cfor", hx.cit_while:"cwhile", hx.cit_do:"cdo"}
    for item in cf.treeitems:
        if item.op not in loops:
            continue
        loop = getattr(item.cinsn, loops[item.op])
        condition = _bare(loop.expr)
        if condition.op not in comparisons:
            continue
        tested = {x.v.idx for x in (_bare(condition.x),_bare(condition.y)) if x.op == hx.cot_var}
        updates = Updates()
        if item.op == hx.cit_for and loop.step.op != hx.cot_empty:
            updates.apply_to(loop.step, None)
        else:
            updates.apply_to(loop.body, None)
        yield from tested & updates.steps


def _suggestions(cf):
    from .api_decomp_scan import _function_details

    votes = defaultdict(set)
    for idx in _induction_variables(cf):
        votes[idx].add(("index", "loop test and constant step"))
    for item in cf.treeitems:
        if not item.is_expr():
            continue
        e = item.cexpr
        if e.op == hx.cot_asg and e.x.op == hx.cot_var:
            idx = e.x.v.idx
            rhs = _bare(e.y)
            if rhs.op == hx.cot_call:
                target = _bare(rhs.x)
                if target.op == hx.cot_obj:
                    name = _role_name(ida_funcs.get_func_name(target.obj_ea))
                    if name:
                        votes[idx].add((name + "Result", "call result"))
            elif rhs.op == hx.cot_var:
                src = cf.get_lvars()[rhs.v.idx]
                name = _role_name(src.name)
                if name and src.is_arg_var:
                    votes[idx].add((name + "Copy", "argument copy"))
            elif _member(rhs):
                name = _role_name(_member(rhs)[1])
                if name:
                    votes[idx].add((name, "member read"))
        elif e.op == hx.cot_call:
            details = _function_details(e.a.functype)
            for arg, param in zip(e.a, details or ()):
                var = _bare(arg)
                if var.op == hx.cot_ref:
                    var = _bare(var.x)
                name = _role_name(param.name)
                if name and var.op == hx.cot_var:
                    votes[var.v.idx].add((name, "named parameter"))
    reserved = {v.name for v in cf.get_lvars()}
    for idx, choices in votes.items():
        var = cf.get_lvars()[idx]
        if (
            var.has_user_name
            or var.is_arg_var
            or not re.fullmatch(r"v\d+(?:_\d+)?|[ijk]|result|var_\w+", var.name)
        ):
            continue
        roles = {value for value, reason in choices if value != "index"}
        if len(roles) > 1:
            continue
        base = next(iter(roles), "index")
        proposed = base
        n = 1
        while proposed in reserved:
            n += 1
            proposed = f"{base}_{n}"
        reserved.add(proposed)
        yield dict(
            func_addr=hex(cf.entry_ea),
            old=local_id(cf.entry_ea, var),
            current=var.name,
            new=proposed,
            reasons=sorted(reason for _, reason in choices),
        )


@tool
@idasync
def auto_rename_locals(
    addrs: str | list[str], preview: bool = True, offset: int = 0, count: int = 10,
    timeout_sec: Annotated[int, "IDA execution budget in seconds (1..900)"] = 120,
) -> dict:
    """Suggest names for generated locals from call results, parameter copies, members and incremented integers. Skip library routines and existing user names. Apply via verified local rename."""
    entries, following = _entries(addrs, offset, min(count, 100))
    changes, skipped = [], []
    for ea in entries:
        operation_progress(ea)
        if _library(ea):
            skipped.append(hex(ea))
            continue
        changes.extend(_suggestions(_tree(ea)))
    result = dict(suggestions=changes, skipped_libraries=skipped, next_offset=following)
    if not preview and changes:
        result["results"] = api_modify.rename.__wrapped__({"local": changes})["local"]
    return result


def _library(ea):
    return bool(_entry_flags(ea) & ida_funcs.FUNC_LIB)


def _entry_flags(ea):
    return api_recovery._entry(ea).flags


@tool
@idasync
def propagate_types(
    addrs: str | list[str] | None = None,
    direction: str = "to_caller",
    preview: bool = True,
    names: bool = False,
    rounds: int = 1,
    guard: bool = True,
    whole: bool = False,
    until_stable: bool = False,
    majority: Annotated[
        bool, "Allow a strict majority of distinct use sites to resolve conflicting types"
    ] = False,
) -> dict:
    """Infer types through direct calls and typed callback operands (to_caller). Choose to_caller, to_callee or both. Pass explicit caller addresses or whole=true to include all functions. Preview shows the first pass only. Apply rounds=1..10 or until_stable=true for a fixed point. The default guard requires undo and rolls back on errors or increased warning, raw dereference or cast counts."""
    from .api_formats import _undoable

    if not 1 <= rounds <= 10:
        raise IDAError("Expected 1..10 passes")
    if whole == (addrs is not None):
        raise IDAError("Specify either addrs or whole=true")
    if whole:
        addrs = [hex(ea) for ea in idautils.Functions()]
    if not addrs:
        raise IDAError("No callers selected")
    if until_stable:
        rounds = max(10, 2 * (len(addrs) if isinstance(addrs, list) else 1) + 2)
    if preview:
        return _propagate_pass(addrs, direction, True, names, majority)
    result = dict(preview=False, proposals=[], passes=0, stable=False)

    def quality(ea):
        cf = _tree(ea)
        return (
            len(cf.get_warnings()),
            sum(i.op == hx.cot_cast for i in cf.treeitems),
            sum(i.op == hx.cot_ptr for i in cf.treeitems),
        )

    def run():
        baseline = {}
        for i in range(rounds):
            pending = _propagate_pass(addrs, direction, True, names, majority)["proposals"]
            targets = {int(row["addr"], 0) for row in pending if "conflict" not in row}
            if not targets:
                result["stable"] = True
                result["proposals"].extend(pending)
                break
            if guard:
                for ea in targets:
                    if ea not in baseline:
                        baseline[ea] = quality(ea)
            rows = _propagate_pass(addrs, direction, False, names, majority)["proposals"]
            result["passes"] += 1
            result["proposals"].extend(dict(row, iteration=i + 1) for row in rows)
            if guard:
                if any(
                    "error" in row
                    or row.get("status") in ("failed", "readback_failed")
                    or ("result" in row and not row["result"].get("ok"))
                    for row in rows
                ):
                    raise IDAError("A proposed type could not be verified")
                # An intermediate signature can introduce a cast until the next edge is updated.
                for ea in () if until_stable else targets:
                    new = quality(ea)
                    if any(a > b for a, b in zip(new, baseline[ea])):
                        raise IDAError(
                            f"Warnings/casts/dereferences increased at {ea:#x}: {baseline[ea]} to {new}"
                        )
            if not any(row.get("status") == "applied" or row.get("result", {}).get("ok") for row in rows):
                break
        if until_stable and not result["stable"]:
            raise IDAError("Propagation did not reach a fixed point")
        if until_stable and guard:
            for ea, old in baseline.items():
                new = quality(ea)
                if any(a > b for a, b in zip(new, old)):
                    raise IDAError(f"Warnings/casts/dereferences increased at {ea:#x}: {old} to {new}")

    if guard:
        return _undoable(result, run)
    run()
    return result


def _propagate_pass(addrs, direction, preview, names, majority=False):
    from .recovery_extended import call_source, choose_evidence
    from .transfer_metadata import _type_at
    from .api_decomp_scan import _function_details

    if direction == "both":
        rows = []
        for way in ("to_caller", "to_callee"):
            part = _propagate_pass(addrs, way, preview, names, majority)
            rows.extend(dict(r, direction=way) for r in part["proposals"])
        return dict(preview=preview, proposals=rows)
    if direction not in ("to_caller", "to_callee"):
        raise IDAError("Expected to_caller or to_callee")
    entries = []
    following = 0
    while following is not None:
        page, following = _entries(addrs, following, 500)
        entries.extend(page)
    entries = dict.fromkeys(entries)
    proposals = defaultdict(list)
    name_votes = defaultdict(set)
    for ea in entries:
        operation_progress(ea)
        cf = _tree(ea)
        for item in cf.treeitems:
            if item.op != hx.cot_call:
                continue
            call = item.cexpr
            target = _bare(call.x)
            dest = target.obj_ea if target.op == hx.cot_obj else None
            declared = _type_at(dest) if dest is not None else None
            operand = ti.tinfo_t()
            if (
                direction == "to_caller"
                and call.ea != BAD
                and ida_nalt.get_op_tinfo(operand, call.ea, 0)
                and (operand.is_funcptr() or operand.is_func())
            ):
                declared = operand
            elif dest is None:
                if direction != "to_caller":
                    continue
                declared, _ = call_source(target)
                if declared is None and target.op == hx.cot_var:
                    local = cf.get_lvars()[target.v.idx]
                    if local.has_user_type and local.type().is_funcptr():
                        declared = ti.tinfo_t(local.type())
                if declared is None:
                    continue
            inferred = {}
            if direction == "to_caller" and not declared:
                f = ida_funcs.get_func(dest)
                if not f or f.start_ea != dest or dest not in entries:
                    continue
                callee = _tree(dest)
                for index, idx in enumerate(callee.argidx):
                    var = callee.get_lvars()[idx]
                    if var.has_user_type:
                        inferred[index] = (ti.tinfo_t(var.type()), var.name if var.has_user_name else "")
                if not inferred:
                    continue
            if direction == "to_callee" and ((declared and not names) or not ida_funcs.get_func(dest)):
                continue
            details = _function_details(declared or call.a.functype)
            for index, (arg, param) in enumerate(zip(call.a, details or ())):
                source = _bare(arg)
                byref = source.op == hx.cot_ref
                if byref:
                    source = _bare(source.x)
                if source.op != hx.cot_var:
                    continue
                var = cf.get_lvars()[source.v.idx]
                if names and not byref and source.v.idx in cf.argidx and var.type().equals_to(param.type):
                    src_index = list(cf.argidx).index(source.v.idx)
                    address, pos, label = ((ea, src_index, param.name) if direction == "to_caller"
                                           else (dest, index, var.name))
                    current = _type_at(address)
                    args = _function_details(current) if current and current.is_func() else None
                    if (args and pos < len(args) and not args[pos].name and _role_name(label)
                            and not _library(address) and not (direction == "to_caller" and var.has_user_name)):
                        name_votes[address, pos].add(_role_name(label))
                if direction == "to_callee" and declared:
                    continue
                if direction == "to_caller":
                    if inferred and index not in inferred:
                        continue
                    param_type, param_name = inferred.get(index, (param.type, param.name))
                    if var.has_user_type or (byref and not param_type.is_ptr()):
                        continue
                    typ = param_type.get_pointed_object() if byref else param_type
                    if source.v.idx in cf.argidx and _type_at(ea):
                        # A declared void pointer is still underspecified. Only refine
                        # that placeholder, never overwrite a concrete parameter.
                        current = var.type()
                        if not (
                            current.is_ptr() and current.get_pointed_object().is_void()
                            and typ.is_ptr() and not typ.get_pointed_object().is_void()
                        ):
                            continue
                    if typ.get_size() != var.width or not var.accepts_type(typ):
                        continue
                    key = (ea, local_id(ea, var))
                    name = (
                        _role_name(param_name)
                        if names and not var.has_user_name and not _library(ea)
                        else None
                    )
                else:
                    explicit_parameter = source.v.idx in cf.argidx and _type_at(ea) is not None
                    if not var.has_user_type and not explicit_parameter:
                        continue
                    typ = ti.tinfo_t(var.type())
                    if byref:
                        typ.create_ptr(var.type())
                    if typ.get_size() != param.type.get_size():
                        continue
                    key = (dest, index)
                    name = (
                        _role_name(var.name) if names and (var.has_user_name or explicit_parameter) else None
                    )
                proposals[key].append((str(typ), name, hex(call.ea), index))
    rows, prototypes = [], {}
    for (ea, slot), choices in proposals.items():
        row = dict(addr=hex(ea), slot=slot, **choose_evidence(choices, majority))
        rows.append(row)
        if "conflict" in row:
            continue
        try:
            if direction == "to_caller":
                if not preview:
                    row["result"] = api_types._set_local_type(ea, {"local_id": slot, "ty": row["ty"]})
                    if row["name"] and row["result"].get("ok"):
                        api_modify._rename_local(ea, slot, row["name"])
            else:
                if ea not in prototypes:
                    prototypes[ea] = _function_details(_tree(ea).type)
                args = prototypes[ea]
                if (
                    not args
                    or slot >= len(args)
                    or args[slot].type.get_size() != get_type_by_name(row["ty"]).get_size()
                ):
                    raise ValueError("Argument does not match the callee")
                args[slot].type = get_type_by_name(row["ty"])
                if row["name"]:
                    args[slot].name = row["name"]
        except (ValueError, IDAError, RuntimeError) as exc:
            row["error"] = str(exc)
    for (ea, slot), choices in name_votes.items():
        if len(choices) != 1 or ea in prototypes:
            continue
        name = next(iter(choices))
        cf = _tree(ea)
        if slot >= len(cf.argidx) or cf.get_lvars()[cf.argidx[slot]].has_user_name or cf.get_lvars()[cf.argidx[slot]].name == name:
            continue
        args = _function_details(_type_at(ea))
        if args[slot].name or any(arg.name == name for arg in args):
            continue
        var = cf.get_lvars()[cf.argidx[slot]]
        row = dict(addr=hex(ea), name_only=True, name=name, slot=slot, status="preview")
        if not preview:
            api_modify._rename_local(ea, local_id(ea, var), name)
            fresh = _tree(ea)
            row["status"] = "applied" if fresh.get_lvars()[fresh.argidx[slot]].name == name else "readback_failed"
        rows.append(row)
    for ea, details in prototypes.items():
        if not details or any(r["addr"] == hex(ea) and ("error" in r or "conflict" in r) for r in rows):
            continue
        signature = ti.tinfo_t()
        if signature.create_func(details):
            rows.append(_install_prototype(ea, signature, preview, False))
    if (prototypes or name_votes) and not preview:
        api_types._invalidate_type_users()
    return dict(preview=preview, proposals=rows)


@tool
@idasync
def merge_stack_locals(
    addr: str,
    offset: Annotated[int, "Byte offset shown by stack_frame"],
    name: str,
    ty: str,
    preview: bool = True,
    clear_saved: Annotated[bool, "Allow clearing saved local overrides within the exact range"] = False,
    timeout_sec: Annotated[int, "IDA execution budget in seconds (1..900)"] = 120,
) -> dict:
    """Merge a complete range of stack members into a fixed record or array. Protect argument, special and partially overlapping members. Preview tries the same edit, verifies it and undoes it. Check verified and rolled_back. Writes require undo support. Confirm the new frame and decompiled variable, otherwise attempt rollback."""
    import ida_frame
    import ida_undo
    import uuid

    ea = parse_address(addr)
    func = api_recovery._entry(ea)
    _identifier(name)
    typ = get_type_by_name(ty)
    size = typ.get_size()
    end = offset + size
    if not (typ.is_udt() or typ.is_array()) or size <= 0 or offset < 0 or end > func.frsize:
        raise IDAError("Expected a complete local range inside the frame")
    frame = ti.tinfo_t()
    if not ida_frame.get_func_frame(frame, func):
        raise IDAError("No frame")
    affected = []
    for i, member in enumerate(frame.iter_udt()):
        start = member.offset // 8
        stop = (member.offset + member.size + 7) // 8
        if start >= end or stop <= offset:
            if member.name == name:
                raise IDAError("Requested name already exists outside this range")
            continue
        if (
            start < offset
            or stop > end
            or ida_frame.is_funcarg_off(func, start)
            or ida_frame.is_special_frame_member(frame.get_udm_tid(i))
        ):
            raise IDAError(f"Protected or partially covered frame member {member.name}")
        affected.append(dict(name=member.name, offset=start, type=str(member.type)))
    cf = _tree(ea)
    delta = cf.get_stkoff_delta()
    for var in cf.get_lvars():
        if var.is_stk_var():
            pos = var.get_stkoff() - delta
            if (
                pos < end
                and pos + var.width > offset
                and (pos < offset or pos + var.width > end or var.is_arg_var)
            ):
                raise IDAError(f"Cannot absorb part of {var.name} or an argument")
    previous, cleaned = hx.lvar_uservec_t(), hx.lvar_uservec_t()
    hx.restore_user_lvar_settings(previous, ea)
    hx.restore_user_lvar_settings(cleaned, ea)
    indices = [
        i
        for i, row in enumerate(cleaned.lvvec)
        if row.ll.location.is_stkoff() and offset <= row.ll.location.stkoff() - delta < end
    ]
    result = dict(
        offset=offset,
        size=size,
        before=affected,
        saved_overrides=len(indices),
        applied=False,
        fp_offset=ida_frame.soff_to_fpoff(func, offset),
    )
    if preview:
        result["requires_clear_saved"] = bool(indices)
    if indices and not clear_saved and not preview:
        raise IDAError("Saved overrides present. Review the range and specify clear_saved to remove them.")
    token = "ida-auto-mcp-" + uuid.uuid4().hex
    if not compat.SDK.create_undo(ida_undo, token):
        raise IDAError("Undo unavailable")
    try:
        if indices:
            cleaned.lvvec.clear()
            for i, row in enumerate(previous.lvvec):
                if i not in indices:
                    cleaned.lvvec.push_back(row)
            hx.save_user_lvar_settings(ea, cleaned)
        if affected and not ida_frame.delete_frame_members(func, offset, end):
            raise ValueError("Could not clear previous members")
        # define_stkvar takes a displacement and can put the member at
        # another offset on frames with a nonzero frame-pointer delta.
        if not ida_frame.add_frame_member(func, name, offset, typ):
            raise ValueError("Could not define the replacement")
        if not ida_frame.get_func_frame(frame, func):
            raise ValueError("Cannot read back the frame")
        index, member = compat.tinfo_get_udm(frame, name)
        if (index < 0 or member is None or member.offset != offset * 8
                or member.size != size * 8 or not member.type.equals_to(typ)):
            actual = [f"{m.name} at {m.offset//8:#x}: {m.type} ({m.size//8} bytes)"
                      for m in frame.iter_udt() if m.name == name or
                      (m.offset < end * 8 and m.offset + m.size > offset * 8)]
            raise ValueError(f"Expected {name} at {offset:#x}: {typ} ({size} bytes). "
                             f"Observed {', '.join(actual) or 'no member'}.")
        fresh = _tree(ea)
        delta = fresh.get_stkoff_delta()
        matches = [v for v in fresh.get_lvars() if v.is_stk_var()
                   and v.get_stkoff() - delta < end and v.get_stkoff() - delta + v.width > offset]
        observed = [api_types._local_row(ea, v) for v in matches]
        if (len(matches) != 1 or matches[0].get_stkoff() - delta != offset
                or matches[0].width != size or not matches[0].type().equals_to(typ)):
            raise ValueError(f"Expected one {size}-byte {typ} local at {offset:#x}. Observed {observed}")
        if preview:
            result.update(local=observed[0], verified=True)
        else:
            return dict(result, applied=True, verified=True,
                        undo_token=compat.SDK.finish_undo(ida_undo, token), local=observed[0])
    except BaseException as exc:
        rolled_back = compat.SDK.finish_undo(ida_undo, token) == compat.SDK.current_undo(ida_undo) and api_recovery._undo(token)
        if indices:
            hx.save_user_lvar_settings(ea, previous)
            hx.mark_cfunc_dirty(ea)
        if isinstance(exc, (ValueError, RuntimeError, IDAError)):
            return dict(result, reason=str(exc), verified=False, rolled_back=rolled_back)
        raise
    finally:
        if preview and result.get("verified"):
            if (compat.SDK.finish_undo(ida_undo, token) != compat.SDK.current_undo(ida_undo)
                    or not api_recovery._undo(token)):
                raise IDAError("Preview rollback failed. Inspect the stack frame before continuing.")
            restored = hx.lvar_uservec_t()
            hx.restore_user_lvar_settings(restored, ea)
            if (len(previous.lvvec) != len(restored.lvvec)
                    or any(a != b for a, b in zip(previous.lvvec, restored.lvvec))):
                hx.save_user_lvar_settings(ea, previous)
            hx.mark_cfunc_dirty(ea)
            original = ida_funcs.get_func(ea)
            if not original or not ida_frame.get_func_frame(frame, original):
                raise IDAError("Cannot verify the original frame after preview rollback")
            restored_fields = [dict(name=m.name, offset=m.offset // 8, type=str(m.type))
                               for m in frame.iter_udt()
                               if m.offset < end * 8 and m.offset + m.size > offset * 8]
            if restored_fields != affected:
                raise IDAError("Frame members changed after preview rollback. Inspect the stack frame.")
    return dict(result, rolled_back=True)


@tool
@idasync
def split_register_local(
    addr: str, local: str, at: str, preview: bool = True, new_type: str = "", name: str = "",
    timeout_sec: Annotated[int, "IDA execution budget in seconds (1..900)"] = 120,
) -> dict:
    """Request distinct register lifetimes at a machine definition. local is a current local_id. A preview or unsupported split restores saved settings. Success requires two distinct visible bindings at the register. For an automatically merged pointer reported by type_conflict, pass new_type and name to recover a distinct typed branch lifetime, retaining a copy at the join."""
    if new_type or name:
        from .ctree_repairs import save
        from .pointer_evidence import repeated_pointers
        from .api_formats import _undoable

        ea = parse_address(addr)
        cf = _tree(ea)
        site = hex(parse_address(at))
        options = [r for r in repeated_pointers(cf) if r["local"] == local and r["site"] == site]
        if len(options) != 1 or not new_type or not name:
            raise IDAError("Select an overwrite from type_conflict and supply both name and new_type")
        row = options[0]
        record = dict(site=site, local=local, type=new_type, name=_identifier(name))
        result = dict(ok=False, preview=preview, original=local, **row)

        def apply():
            save(cf.entry_ea, "registers", [record])
            fresh = _tree(ea)
            selected = [v for v in fresh.get_lvars() if v.name == name and v.defea == int(site, 0)]
            if len(selected) != 1 or not selected[0].type().equals_to(get_type_by_name(new_type)):
                raise IDAError("Could not verify branch-local register type")
            result.update(ok=True, new=api_types._local_row(ea, selected[0]))

        if preview:
            from .ctree_repairs import _split_branch

            _split_branch(cf, record)
            result.update(ok=any(v.name == name and v.defea == int(site, 0) for v in cf.get_lvars()))
            hx.mark_cfunc_dirty(ea)
            return result
        return _undoable(result, apply)
    return _split_storage(addr, local, at, preview, "register")


def _tail_first_pair(cf, local, site, size):
    """Prove two adjacent, independent stores cover the slot in reverse order."""
    import ida_gdl

    variables = cf.get_lvars()

    def field(stmt):
        if stmt.op != hx.cit_expr or stmt.cexpr.op != hx.cot_asg:
            return None
        expr = stmt.cexpr
        lhs, rhs = expr.x, expr.y
        if lhs.op != hx.cot_memref or lhs.x.op != hx.cot_var:
            return None
        if local_id(cf.entry_ea, variables[lhs.x.v.idx]) != local:
            return None
        while rhs.op == hx.cot_cast:
            rhs = rhs.x
        if rhs.op == hx.cot_var:
            if variables[rhs.v.idx].location.compare(variables[lhs.x.v.idx].location) == 0:
                return None
        elif rhs.op != hx.cot_num:
            return None
        return expr.ea, lhs.m, lhs.type.get_size()

    matches = []
    for item in cf.treeitems:
        if item.op != hx.cit_block:
            continue
        block = list(item.cinsn.cblock)
        for first, second in zip(block, block[1:]):
            if first.op != hx.cit_expr or first.cexpr.ea != site:
                continue
            high, low = field(first), field(second)
            if (high and low and site < low[0] and 0 < high[1] < size
                    and high[1] + high[2] == size and low[1:] == (0, high[1])):
                matches.append((high, low))
    if len(matches) == 1 and any(
        b.start_ea <= site < matches[0][1][0] < b.end_ea
        for b in ida_gdl.FlowChart(ida_funcs.get_func(cf.entry_ea))
    ):
        return matches[0]
    return None


def _out_argument_binding(cf, site, target, typ):
    """Match one direct &stack_local against the callee's writable parameter."""
    calls = [i.cexpr for i in cf.treeitems if i.ea == site and i.op == hx.cot_call]
    if len(calls) != 1:
        return None
    call = calls[0]
    signature = call.x.type
    if signature.is_funcptr():
        signature = signature.get_pointed_object()
    details = ti.func_type_data_t()
    if not signature.is_func() or not signature.get_func_details(details, ti.GTD_NO_ARGLOCS):
        return None
    matches = []
    variables = cf.get_lvars()
    for pos, arg in enumerate(call.a):
        ref = _bare(arg)
        if ref.op != hx.cot_ref or ref.x.op != hx.cot_var:
            continue
        slot = variables[ref.x.v.idx]
        if slot.location.compare(target.location) != 0:
            continue
        if pos >= len(details) or not details[pos].type.is_ptr():
            return None
        pointee = details[pos].type.get_pointed_object()
        if pointee.is_const() or not pointee.equals_to(typ):
            return None
        matches.append((pos, local_id(cf.entry_ea, slot)))
    return matches[0] if len(matches) == 1 else None


def _output_split_changes(before, current):
    """Report inference changes outside the new binding without pinning guesses."""
    changes = []
    for key, old in before.items():
        now = current.get(key)
        if now is None:
            if old.has_user_type or old.has_user_name:
                return None
            changes.append(dict(local_id=key, before=str(old.type()), after=None))
            continue
        if ((old.has_user_name and (not now.has_user_name or old.name != now.name))
                or (now.is_overlapped_var and not old.is_overlapped_var)):
            return None
        different = not now.type().equals_to(old.type())
        if old.has_user_type and (different or not now.has_user_type):
            return None
        if different:
            changes.append(dict(local_id=key, before=str(old.type()), after=str(now.type())))
    return changes


def _verify_split_rollback(ea, previous):
    """Check both saved overrides and register mappings after a failed or preview split."""
    restored = hx.lvar_uservec_t()
    hx.restore_user_lvar_settings(restored, ea)
    if (len(previous.lvvec) != len(restored.lvvec)
            or any(a != b for a, b in zip(previous.lvvec, restored.lvvec))):
        raise IDAError("Local overrides changed during split rollback. Inspect saved locals before retrying.")
    left, right = previous.lmaps, restored.lmaps
    error = "Local mappings changed during split rollback. Inspect saved locals before retrying."
    if left.size() != right.size():
        raise IDAError(error)
    if not left.size():
        return
    # SDK maps iterate in locator order. Compare both ends of each mapping.
    i, j = hx.lvar_mapping_begin(left), hx.lvar_mapping_begin(right)
    for _ in range(left.size()):
        for read in (hx.lvar_mapping_first, hx.lvar_mapping_second):
            a, b = read(i), read(j)
            if a.defea != b.defea or a.location.compare(b.location) != 0:
                raise IDAError(error)
        i, j = hx.lvar_mapping_next(i), hx.lvar_mapping_next(j)


def _split_storage(addr, local, at, preview, mode, new_type=""):
    cf = _tree(parse_address(addr))
    ea, site = cf.entry_ea, parse_address(at)

    def visible(tree):
        indices = {i.cexpr.v.idx for i in tree.treeitems if i.op == hx.cot_var}
        return [v for i, v in enumerate(tree.get_lvars()) if i in indices or v.is_arg_var]

    before = {local_id(ea, v): v for v in visible(cf)}
    var = before.get(local)
    if mode == "register" and var is None and any(local_id(ea, v) == local for v in cf.get_lvars()):
        return dict(ok=False, reason="This register binding has no visible ctree uses")
    if not var or (mode == "register" and not var.is_reg1()) or (mode != "register" and not var.is_stk_var()):
        raise IDAError("Select the correct current local_id and storage class")
    if not compat.function_contains(ida_funcs.get_func(ea), site) or not ida_bytes.is_code(
        ida_bytes.get_flags(site)
    ):
        raise IDAError("Expected an instruction in the selected function")
    if mode == "out_argument":
        if not new_type or var.is_arg_var or not ida_bytes.is_head(ida_bytes.get_flags(site)) or var.defea >= site:
            raise IDAError("Expected new_type and a call writing a non-argument stack slot")
        typ = get_type_by_name(new_type)
        if typ.is_const() or typ.get_size() != var.width:
            raise IDAError("Expected a writable type spanning the whole stack slot")
        binding = _out_argument_binding(cf, site, var, typ)
        if not binding:
            raise IDAError("Expected one direct stack address passed to a matching writable parameter")
        if binding[1] != local:
            existing = before.get(binding[1])
            if (existing and existing.is_split_var() and existing.defea == site and not existing.is_overlapped_var
                    and existing.width == var.width and existing.type().equals_to(typ)):
                return dict(ok=True, already_split=True, preview=preview, original=local,
                            argument_index=binding[0], new=api_types._local_row(ea, existing))
            raise IDAError("Call uses a different lifetime of the selected slot")
    if mode == "first_store":
        if not new_type or not var.type().is_udt():
            raise IDAError("first_store requires a struct or union stack slot and new_type")
        typ = get_type_by_name(new_type)
        if not typ.is_udt() or not 0 < typ.get_size() <= var.width:
            raise IDAError("new_type must be a fixed aggregate fitting the original slot")
        hits = 0
        cast_copy = False
        for item in cf.treeitems:
            if item.ea != site or item.op != hx.cot_asg:
                continue
            lhs = item.cexpr.x
            width = lhs.type.get_size()
            # Hex-Rays can render a whole-object copy as *(New *)&old.first.
            # Only unwrap the exact new aggregate and a direct address-of.
            if (lhs.op == hx.cot_ptr and lhs.type.equals_to(typ)
                    and lhs.x.op == hx.cot_cast and lhs.x.x.op == hx.cot_ref):
                cast_copy = True
                lhs = lhs.x.x.x
            while lhs.op == hx.cot_memref and lhs.m == 0:
                lhs = lhs.x
            if (lhs.op == hx.cot_var and local_id(ea, cf.get_lvars()[lhs.v.idx]) == local
                    and 0 < width <= typ.get_size() and site != var.defea):
                hits += 1
        pair = None
        if not hits and site != var.defea and typ.get_size() == var.width and sum(
            i.ea == site and i.op == hx.cot_asg for i in cf.treeitems
        ) == 1:
            pair = _tail_first_pair(cf, local, site, var.width)
        if hits != 1 and not pair:
            raise IDAError("Expected one field store at byte zero or a verified tail-first pair")
    if mode == "argument_home" and not var.is_arg_var:
        import ida_frame

        fn = ida_funcs.get_func(ea)
        off = var.get_stkoff() - cf.get_stkoff_delta()
        slot = off - ida_frame.frame_off_args(fn)
        if not (
            ida_ida.inf_is_64bit()
            and ida_ida.inf_get_procname() == "metapc"
            and slot in (0, 8, 16, 24)
            and var.defea < site
        ):
            raise IDAError("Select a stack argument or a Win64 home slot")
        spill = ida_ua.insn_t()
        if (
            not ida_ua.decode_insn(spill, ida_bytes.get_item_head(var.defea))
            or spill.get_canon_mnem() != "mov"
            or spill.ops[1].type != ida_ua.o_reg
            or spill.ops[1].reg != ida_idp.str2reg(("rcx", "rdx", "r8", "r9")[slot // 8])
            or ida_frame.calc_stkvar_struc_offset(fn, spill, 0) != off
        ):
            raise IDAError("Expected an incoming register spill in its home slot")
    if mode == "constructor":
        valid = False
        for item in cf.treeitems:
            if item.ea != site or item.op != hx.cot_call or not len(item.cexpr.a):
                continue
            first = _bare(item.cexpr.a[0])
            if first.op == hx.cot_ref:
                first = _bare(first.x)
                if first.op == hx.cot_var and first.type.is_union() and new_type:
                    # For a smaller arm the SDK may emit (Small *)&slot.
                    target = get_type_by_name(new_type)
                    if (target.get_size() != var.width
                            or not item.cexpr.a[0].type.get_pointed_object().equals_to(target)):
                        continue
                # Hex-Rays can render &slot as &slot.member for a union.
                # Only a full-width, explicitly typed arm owns the whole slot.
                if (first.op == hx.cot_memref and first.m == 0 and new_type
                        and first.x.op == hx.cot_var and first.x.type.is_union()
                        and first.type.is_udt() and first.type.get_size() == var.width
                        and first.type.equals_to(get_type_by_name(new_type))):
                    first = first.x
            if first.op == hx.cot_var and local_id(ea, cf.get_lvars()[first.v.idx]) == local:
                valid = True
        if not valid:
            raise IDAError("Expected a constructor-like call with the selected local as its first argument")
    previous = hx.lvar_uservec_t()
    hx.restore_user_lvar_settings(previous, ea)
    keep = False
    try:
        definition = site
        if mode == "register":
            # 9.2 exposes the free mapping functions only. Use them on both SDKs.
            active = hx.lvar_uservec_t()
            hx.restore_user_lvar_settings(active, ea)
            mapping = active.lmaps
            it = hx.lvar_mapping_begin(mapping)
            keys = []
            for _ in range(mapping.size()):
                source, dest = hx.lvar_mapping_first(it), hx.lvar_mapping_second(it)
                if (
                    ida_bytes.get_item_head(source.defea) == site
                    and dest.defea == var.defea
                    and dest.location.compare(var.location) == 0
                    and source.location.compare(var.location) == 0
                ):
                    keys.append(hx.lvar_locator_t(source.location, source.defea))
                it = hx.lvar_mapping_next(it)
            if len(keys) > 1:
                return dict(ok=False, reason="Ambiguous mapping at this instruction")
            if keys:
                definition = keys[0].defea
                hx.lvar_mapping_erase(mapping, hx.lvar_mapping_find(mapping, keys[0]))
                hx.save_user_lvar_settings(ea, active)
            elif ida_bytes.get_item_end(site) > site + 1:
                # Hex-Rays often records a call result at the first operand byte.
                ins = ida_ua.insn_t()
                if ida_ua.decode_insn(ins, site) and ida_idp.is_call_insn(ins):
                    definition = site + 1
        entry = hx.lvar_saved_info_t()
        entry.ll = hx.lvar_locator_t(var.location, definition)
        if mode == "register":
            entry.set_nomap_lvar()
        else:
            entry.set_split_lvar()
        if not hx.modify_user_lvar_info(ea, hx.MLI_SET_FLAGS, entry):
            return dict(ok=False, reason="SDK rejected this lifetime boundary")
        hx.mark_cfunc_dirty(ea)
        fresh = _tree(ea)
        shared = [v for v in visible(fresh) if v.location.compare(var.location) == 0]
        added = [v for v in shared if v.defea == definition and local_id(ea, v) not in before]
        # Hex-Rays can anchor the unsplit local inside the second store.
        # Accept a relocated first definition only for a unique unedited
        # slot, with the original name, type and width still present.
        if (mode == "first_store" and len(added) == 1 and len(shared) == 2
                and site <= var.defea < ida_bytes.get_item_end(site)
                and not var.has_user_type and not previous.lmaps.size()
                and not any(s.ll.location.compare(var.location) == 0 for s in previous.lvvec)
                and sum(v.location.compare(var.location) == 0 for v in before.values()) == 1):
            prior = [v for v in shared if v.defea < site and v.name == var.name
                     and v.type().equals_to(var.type()) and v.width == var.width]
            if len(prior) == 1:
                local = local_id(ea, prior[0])
        if len(added) != 1 or not any(local_id(ea, v) == local for v in shared):
            return dict(ok=False, preview=preview, original=local, definition=hex(definition),
                        visible_bindings=len(shared), new_bindings=len(added),
                        reason="No distinct new lifetime in fresh pseudocode. Saved settings restored.")
        if new_type:
            key = local_id(ea, added[0])
            # A redundant MLI_TYPE on a split slot can propagate the narrower
            # type to the earlier, wider object, creating a red local.
            if mode not in ("first_store", "out_argument") or not added[0].type().equals_to(typ):
                updated = api_types._set_local_type(ea, dict(local_id=key, ty=new_type))
                if not updated.get("ok"):
                    raise IDAError("New local type rejected")
            fresh = _tree(ea)
            current = {local_id(ea, v): v for v in visible(fresh)}
            if (
                key not in current
                or local not in current
                or not current[key].type().equals_to(get_type_by_name(new_type))
            ):
                raise IDAError("Typed split missing on readback")
            if mode == "first_store" and (
                not current[local].type().equals_to(var.type())
                or current[local].width != var.width
                or (current[local].is_overlapped_var and not var.is_overlapped_var)
                or current[key].is_overlapped_var
            ):
                return dict(ok=False, reason="Split changed the original type or introduced overlapping locals. Saved settings restored.")
            if mode == "out_argument":
                if (not current[key].is_split_var() or current[key].width != var.width
                        or current[key].is_overlapped_var
                        or _out_argument_binding(fresh, site, current[key], typ) != (binding[0], key)
                        or any(k not in current or current[k].width != old.width
                               or (old.has_user_name and current[k].name != old.name)
                               or (old.has_user_type and not current[k].type().equals_to(old.type()))
                               or (current[k].is_overlapped_var and not old.is_overlapped_var)
                               for k, old in before.items() if old.location.compare(var.location) == 0)):
                    return dict(ok=False, reason="Output binding or prior lifetime changed. Saved settings restored.")
            if mode == "first_store" and pair:
                if _tail_first_pair(fresh, key, site, var.width) != pair or any(
                    k not in current or current[k].width != old.width
                    or not current[k].type().equals_to(old.type())
                    or (current[k].is_overlapped_var and not old.is_overlapped_var)
                    for k, old in before.items() if old.location.compare(var.location) == 0
                ):
                    return dict(ok=False, reason="Unverified field pair or previous lifetime. Saved settings restored.")
            if mode == "first_store" and cast_copy:
                # A partially split aggregate may keep the high fields on
                # the old binding even when neither local is marked red.
                seen_new = False
                variables = fresh.get_lvars()
                for item in fresh.treeitems:
                    if item.op != hx.cot_var:
                        continue
                    binding = local_id(ea, variables[item.cexpr.v.idx])
                    if binding == key:
                        seen_new = True
                    elif binding == local and seen_new:
                        return dict(ok=False, reason="Mixed aggregate lifetimes after the copy. Saved settings restored.")
            added = [current[key]]
        result = dict(ok=True, preview=preview, original=local, new=api_types._local_row(ea, added[0]))
        if mode == "out_argument":
            result["argument_index"] = binding[0]
            changes = _output_split_changes(before, current)
            if changes is None:
                return dict(ok=False, reason="Another named or typed binding was lost or a local became overlapped. Saved settings restored.")
            if changes:
                result["inferred_changes"] = changes
        keep = not preview
        return result
    finally:
        if not keep:
            hx.save_user_lvar_settings(ea, previous)
            hx.mark_cfunc_dirty(ea)
            _verify_split_rollback(ea, previous)


def _compact_call_types(reply):
    """Factor equal evidence, preserving differing renderings and skipped sites."""
    results = reply["results"]
    # Leave exceptional outcomes and future result fields intact.
    fields = {"edit", "ok", "addr", "type", "applied", "argument_count", "expression"}
    if any(not isinstance(r, dict) or not fields.issubset(r) or not r["ok"] or r.get("error") for r in results):
        return reply
    preview = reply["preview"]
    by_site = {r["addr"]: r for r in results}
    if len(by_site) != len(results):
        return reply
    prototypes, ids, rows = [], {}, []
    for item in reply["evidence"]:
        site, expr = item["site"], item["expression"]
        details = {k: v for k, v in item.items() if k not in ("site", "expression")}
        key = json.dumps(details, sort_keys=True, separators=(",", ":"))
        if key not in ids:
            ids[key] = len(prototypes)
            prototypes.append(details)
        result = by_site.pop(site, None)
        row = [site, ids[key], expr, None, None]
        if result is not None:
            expected = dict(addr=site, kind="callsite", ty=item["type"], preview=preview,
                            verify_narrow=item["corrected_arguments"])
            if result["edit"] != expected:
                return reply
            row[3:5] = [result["applied"], result["argument_count"]]
            extra = {k: v for k, v in result.items() if k not in fields}
            if result["type"] != item["type"]:
                extra["type"] = result["type"]
            if result["expression"] != expr or extra:
                row.append(result["expression"] if result["expression"] != expr else None)
            if extra:
                row.append(extra)
        rows.append(row)
    if by_site:
        return reply
    return dict(preview=preview, prototypes=prototypes, rows=rows,
                columns=["site", "prototype_index", "expression", "applied", "argument_count", "result_expression", "result_details"])


@tool
@idasync
def apply_call_types(
    addrs: list[str] | str,
    by_value: dict | None = None,
    arg_index: int = 0,
    callee: str = "",
    preview: bool = True,
    sites: list[str] | None = None,
    convention: Annotated[str, "Explicit cdecl, stdcall, thiscall or fastcall at reviewed sites"] = "",
    repair_stack: Annotated[
        bool, "Use verified Win64 local types to correct wide reads of narrow integer stack arguments"
    ] = False,
    force_abi: Annotated[
        bool,
        "Pin reviewed fixed Win64 call types before argument recovery when outgoing stack writes interfere. Requires sites, persistent plugin and undo for apply.",
    ] = False,
    replace_override: Annotated[
        bool, "Allow replacing existing call operand types only at explicitly selected sites"
    ] = False,
    timeout_sec: Annotated[int, "IDA execution budget in seconds (1..900) for inference and application"] = 120,
    compact: Annotated[bool, "Share equal prototypes across successful rows. Null applied means no edit. Optional trailing result_expression and result_details preserve differences. Failures retain full details. Not for force_abi."] = False,
) -> dict:
    """Preview or apply operand prototypes inferred from typed method fields. Alternatively pass a callee and by_value mapping integer selectors to pointer typedefs. Verify every call in a single group. Unmatched sites remain unchanged."""
    entries, more = _entries(addrs, 0, 100)
    if more or arg_index < 0 or bool(by_value) != bool(callee):
        raise IDAError("Expected 1..100 callers and either field mode or both by_value and callee")
    from .recovery_extended import call_analysis, call_source, corrected_pointer

    if compact and force_abi:
        raise IDAError("Use compact without force_abi")
    if force_abi and not (
        sites
        and ida_ida.inf_is_64bit()
        and ida_ida.inf_get_filetype() == ida_ida.f_PE
        and ida_ida.inf_get_procname() == "metapc"
    ):
        raise IDAError("Select exact Win64 call sites")
    if replace_override and not sites:
        raise IDAError("Select exact sites before replacing operand types")
    if (repair_stack or convention) and (not sites or by_value):
        raise IDAError("Select explicit sites without a selector map for ABI corrections")
    allowed = {parse_address(s) for s in sites} if sites is not None else None
    target = parse_address(callee) if callee else None
    mapping = {int(k, 0): v for k, v in (by_value or {}).items()}
    edits, evidence = [], []
    inferred = {}
    unique_entries = dict.fromkeys(entries)
    for position, ea in enumerate(unique_entries, 1):
        operation_progress(ea, phase="infer_calls", function_index=position,
                           functions_total=len(unique_entries), matched_sites=len(evidence))
        cf = _tree(ea)
        for item in cf.treeitems:
            if item.op != hx.cot_call or item.ea == BAD or (allowed is not None and item.ea not in allowed):
                continue
            expr = item.cexpr
            fn = _bare(expr.x)
            if mapping:
                if fn.op != hx.cot_obj or fn.obj_ea != target or len(expr.a) <= arg_index:
                    continue
                selector = _bare(expr.a[arg_index])
                if selector.op != hx.cot_num or selector.numval() not in mapping:
                    continue
                ty = mapping[selector.numval()]
                origin = str(selector.numval())
            else:
                ptr, origin = call_source(fn)
                if ptr is None and (convention or repair_stack) and fn.type.is_funcptr():
                    ptr, origin = fn.type, "typed indirect target"
                if ptr is None:
                    continue
                ty = str(ptr)
            fixed = []
            if convention or repair_stack:
                ty, fixed = corrected_pointer(cf, expr, ptr, convention, repair_stack)
                if repair_stack and not fixed and not convention:
                    continue
            current = ti.tinfo_t()
            stored = ida_nalt.get_op_tinfo(current, item.ea, 0)
            candidate = dict(
                site=hex(item.ea), origin=origin, diagnosis=call_analysis(cf, expr),
                corrected_arguments=fixed, type=ty, current=str(current) if stored else None,
                expression=_text(expr, cf),
            )
            previous = inferred.get(item.ea)
            if previous is not None:
                if previous != candidate:
                    raise IDAError(f"Conflicting inferred calls at {item.ea:#x}. No edits attempted.")
                continue
            inferred[item.ea] = candidate
            evidence.append(candidate)
            # IDA may drop parameter names from an operand type on reopen.
            # Compare the original field pointer only for unmodified field inference.
            same = stored and candidate["current"] == ty
            if (stored and not same and (replace_override or force_abi)
                    and not (mapping or repair_stack or convention)):
                same = current.equals_to(ptr)
            if not stored or (replace_override and not same) or (force_abi and same):
                edits.append(
                    dict(addr=hex(item.ea), kind="callsite", ty=ty, preview=preview, verify_narrow=fixed)
                )
    if len(edits) > 100:
        raise IDAError("Narrow the selection to at most 100 call sites")
    operation_progress(phase="preview_calls" if preview else "apply_calls",
                       matched_sites=len(evidence), edits_total=len(edits))
    if force_abi:
        from .ctree_repairs import pin_calls

        if allowed != {int(e["addr"], 0) for e in edits}:
            raise IDAError("Unmatched site or protected operand")
        return pin_calls(edits, evidence, preview)
    reply = dict(
        preview=preview,
        evidence=evidence,
        results=api_types.set_type.__wrapped__(edits, atomic_calls=True) if edits else [],
    )
    return _compact_call_types(reply) if compact else reply


def _receiver_pointer(target, owner, offset):
    """Describe the existing address. Never insert an implicit pointer adjustment."""
    ptr = ti.tinfo_t()
    if not offset:
        if owner is not None or not ptr.create_ptr(target):
            raise IDAError("A parent requires a positive subobject offset")
        return ptr
    if not owner or offset < 0 or not target.is_udt() or target.is_union():
        raise IDAError("Expected a complete parent and a record subobject")
    current, pos = owner, offset * 8
    for _ in range(16):
        if not current.is_udt() or current.is_union():
            break
        _, member = current.get_udm_by_offset(pos)
        if not member or member.offset > pos:
            break
        pos -= member.offset
        current = member.type
        if not pos and current.equals_to(target) and member.size == target.get_size() * 8:
            info = ti.ptr_type_data_t()
            info.obj_type, info.parent, info.delta = target, owner, offset
            info.taptr_bits = ti.TAPTR_SHIFTED
            if ptr.create_ptr(info) and ptr.is_shifted_ptr():
                return ptr
            break
    raise IDAError("No matching embedded receiver at the requested byte offset")


@tool
@idasync
def derive_vtable(base: str, derived: str, name: str, preview: bool = True, receiver_offset: int = 0) -> dict:
    """Clone nested typed method tables without changing slot offsets. Replace explicit first receivers by Derived*. For a secondary table specify the positive byte offset of the original receiver embedded in Derived to build a verified __shifted pointer. Never overwrite an existing table."""
    from .api_formats import _undoable

    parent = get_type_by_name(base)
    receiver = get_type_by_name(derived)
    if not parent.is_udt() or parent.is_union() or not receiver.is_udt() or receiver.is_union():
        raise IDAError("Expected a base table and a declared derived record")
    _identifier(name)
    if ti.tinfo_t().get_named_type(None, name):
        raise IDAError("Destination type exists")
    slots, expected = [], []

    def clone(record, prefix, start):
        layout = ti.udt_type_data_t()
        if prefix.count(".") > 12 or not record.get_udt_details(layout):
            raise IDAError("Missing or deeply nested table details")
        for member in layout:
            path = prefix + member.name
            pos = start + member.offset // 8
            if member.type.is_udt() and not member.type.is_union():
                member.type = clone(member.type, path + ".", pos)
                continue
            if not member.type.is_funcptr() or member.offset % 8 or len(slots) >= 4096:
                raise IDAError(f"Expected up to 4096 function slots, check {path}")
            details = ti.func_type_data_t()
            if (
                not member.type.get_pointed_object().get_func_details(details, ti.GTD_NO_ARGLOCS)
                or not len(details)
                or not details[0].type.is_ptr()
            ):
                raise IDAError(f"Missing explicit receiver for {path}")
            details[0].type = (
                _receiver_pointer(details[0].type.get_pointed_object(), receiver, receiver_offset)
                if receiver_offset
                else _receiver_pointer(receiver, None, 0)
            )
            details[0].name = "self"
            fn, ptr = ti.tinfo_t(), ti.tinfo_t()
            if not fn.create_func(details) or not ptr.create_ptr(fn):
                raise IDAError(f"Could not derive {path}")
            member.type = ptr
            expected.append(ti.tinfo_t(ptr))
            slots.append(dict(field=path, offset=pos, type=str(ptr)))
        result = ti.tinfo_t()
        if not result.create_udt(layout, ti.BTF_STRUCT) or result.get_size() != record.get_size():
            raise IDAError("Invalid resulting table layout")
        return result

    def verify(check):
        for row, ty in zip(slots, expected):
            current, pos = check, 0
            for key in row["field"].split("."):
                _, slot = compat.tinfo_get_udm(current, key)
                if not slot:
                    raise IDAError("Missing derived slot")
                pos += slot.offset
                current = slot.type
            if pos != row["offset"] * 8 or not current.equals_to(ty):
                raise IDAError("Derived slot readback failed")

    table = clone(parent, "", 0)
    if not slots:
        raise IDAError("Empty table")
    verify(table)
    result = dict(name=name, applied=False, slots=slots, receiver_offset=receiver_offset)
    if preview:
        return result

    def install():
        if table.set_named_type(None, name) != ti.TERR_OK:
            raise IDAError("Failed to install table")
        verify(get_type_by_name(name))

    return _undoable(result, install)


def _case_map(ea, si):
    import ida_xref

    table = ida_xref.calc_switch_cases(ea, si)
    if not table:
        raise IDAError("IDA could not decode the requested table")
    return {
        int(number): int(target) for target, values in zip(table.targets, table.cases) for number in values
    }


def _selector_projection(previous, expected, default, low, width, jumps, origin, signed):
    """Prove that a direct switch preserves every recorded byte-indexed case."""
    if (not previous.is_indirect() or previous.get_vtable_element_size() != 1
            or not 1 <= previous.ncases <= 16384 or default == BAD or previous.defjump != default
            or previous.get_jtable_element_size() != width or previous.elbase != origin
            or low < 0 or low + len(expected) > previous.jcases
            or jumps != previous.jumps + low * width or signed):
        return False
    return True


def _preserves_selector_cases(current, expected, default, first, order):
    if not order or len(order) != len(current) or set(current.values()) != set(expected.values()) | {default}:
        return False
    return set(expected).issubset(order) and all(
        current.get(first + offset) == expected.get(slot, default)
        for offset, slot in enumerate(order))


def _switch_undefined_returns(cf):
    from .api_decomp_scan import Inspection, _return_reads

    variables = cf.get_lvars()
    candidates = [(idx, site) for _, idx, site in _return_reads(cf)
                  if not variables[idx].is_arg_var and variables[idx].is_reg_var()]
    if not candidates:
        return set()
    scan = Inspection(ida_funcs.get_func(cf.entry_ea), {"uninitialized_local"}, set())
    failure = scan.inspect(cf)
    if failure:
        raise IDAError(failure)
    subjects = {row.get("subject") for row in scan.rows.values()
                if row["rule"] == "uninitialized_local" and row["status"] != "remnant"}
    return {(site, variables[idx].get_reg1(), variables[idx].width)
            for idx, site in candidates
            if variables[idx].name in subjects or f"lvar {idx}" in subjects}


def _switch_rendered_labels(ea, cases):
    # Hex-Rays can retain all labels yet replace their bodies with one
    # synthetic abort at the indirect jump itself. A real handler call
    # has its own instruction address and must not trigger this guard.
    values, aborted = set(), set()
    for arm in cases:
        suspect = False
        if arm.ea == ea and arm.op == hx.cit_block and len(arm.cblock) == 1:
            stmt = arm.cblock[0]
            if stmt.ea == ea and stmt.op == hx.cit_expr:
                call = stmt.cexpr
                suspect = (call.op == hx.cot_call and call.ea == ea
                           and call.x.op == hx.cot_helper and call.x.helper == "abort")
        for value in arm.values:
            label = int(value) & 0xFFFFFFFFFFFFFFFF
            values.add(label)
            if suspect:
                aborted.add(label)
    return values, aborted


def _switch_label_changes(current, expected):
    # IDA may expose negative labels as unsigned 64-bit values.
    before = {k & 0xFFFFFFFFFFFFFFFF: v for k, v in current.items()}
    after = {k & 0xFFFFFFFFFFFFFFFF: v for k, v in expected.items()}
    changed = sorted(k for k in before.keys() | after.keys() if before.get(k) != after.get(k))
    if not changed:
        return None
    return dict(changed_count=len(changed), changed_cases=[
        [k, hex(before[k]) if k in before else None, hex(after[k]) if k in after else None]
        for k in changed[:8]])


def _check_jump_entries(decoded, order, low, jumps, width, valid):
    # Check every physical slot, even unused entries in indexed tables.
    # Shared destinations need only one IDA lookup per request.
    checked = {}
    bad = []
    for index, target in enumerate(decoded):
        if target not in checked:
            checked[target] = 0 <= target < BAD and valid(target)
        if not checked[target]:
            bad.append(index)
    if bad:
        # Prioritize referenced slots even when a long unused prefix is bad.
        # The byte index table has at most 256 distinct targets. Direct
        # tables need no reverse map, even at the 16384-entry limit.
        if isinstance(order, range) and order == range(len(decoded)):
            sample = {i: [low + i] for i in bad[:8]}
            used, cases_count = len(bad), len(bad)
        else:
            labels = {}
            cases_count = 0
            for offset, index in enumerate(order):
                if not checked[decoded[index]]:
                    cases_count += 1
                    values = labels.setdefault(index, [])
                    if len(values) < 4:
                        values.append(low + offset)
            used = len(labels)
            sample = {i: labels[i] for i in sorted(labels)[:8]}
            for i in bad:
                if len(sample) == 8:
                    break
                sample.setdefault(i, [])
        details = "; ".join(
            f"slot {i} at {jumps + i * width:#x} -> {decoded[i]:#x} cases {cases}"
            for i, cases in sample.items()
        )
        raise IDAError(f"Expected an instruction in the selected function at {decoded[next(iter(sample))]:#x}. "
                       f"Invalid jump entries: {len(bad)}/{len(decoded)}. "
                       f"Proposed mapping. Referenced slots: {used}, selector count: {cases_count}. Sample: {details}")
    return {low + i: decoded[index] for i, index in enumerate(order)}


def _set_nested_switch(entry, site, previous, spec, jumps, count, low, start, default,
                       base, register, marks, preview, replace):
    import ida_xref
    from . import ctree_repairs as repairs
    from .api_formats import _undoable

    keys = {"outer", "dispatch", "branch", "loop", "skip", "trap"}
    if (not previous or not isinstance(spec, dict) or set(spec) != keys or not register
            or not marks or not base or not default or previous.jumps != parse_address(jumps)
            or previous.startea != parse_address(start) or previous.defjump != parse_address(default)
            or previous.elbase != parse_address(base) or previous.get_lowcase() != low):
        raise IDAError("Expected matching direct prefix, register, marks and nested loop addresses")
    rec = {key: hex(parse_address(spec[key])) for key in keys}
    rec.update(site=hex(site), count=count)
    pairs, _ = repairs._nested_plan(entry, rec)
    ri = ida_idp.reg_info_t()
    if not ida_idp.parse_reg_name(ri, register) or ri.size != 4:
        raise IDAError("Expected a 32-bit selector")
    extra = [parse_address(mark) for mark in marks]
    if (len(set(extra)) != len(extra) or any(
            not previous.startea <= p < site or not ida_bytes.is_code(ida_bytes.get_flags(p))
            or ida_funcs.get_func_start(p) != entry for p in extra)):
        raise IDAError("Expected unique instruction marks inside the dispatch")
    targets = {t for _, t in pairs}
    existing = set(idautils.CodeRefsFrom(site, False))
    if not existing.issubset(targets) or not set(t for _, t in pairs[:previous.ncases]) <= existing:
        raise IDAError("Unexpected existing nested jump references")
    result = dict(addr=hex(site), preview=preview, applied=False, native_prefix=previous.ncases,
                  labels=[v for v, _ in pairs], new_edges=len(targets-existing))
    if preview:
        return result
    if not replace:
        raise IDAError("Review nested prefix first and pass replace=true")
    before = _tree(entry)
    prior = _switch_undefined_returns(before)
    warnings = Counter((w.ea, w.id) for w in before.get_warnings())
    del before

    def apply():
        for target in sorted(targets-existing):
            if not ida_xref.add_cref(site, target, ida_xref.fl_JN | ida_xref.XREF_USER):
                raise IDAError("Cannot create nested jump reference")
        previous.flags |= ida_nalt.SWI_USER
        previous.flags &= ~ida_nalt.SWI_HXNOLOWCASE
        previous.set_expr(ri.reg, ida_ua.get_dtype_by_size(ri.size))
        for mark in extra:
            if mark not in previous.marks:
                previous.marks.push_back(mark)
        ida_nalt.set_switch_info(site, previous)
        if set(idautils.CodeRefsFrom(site, False)) != targets:
            raise IDAError("Unexpected nested edges")
        current, rec["proof"] = repairs._nested_plan(entry, rec, capture=True)
        if current != pairs:
            raise IDAError("Nested targets changed")
        repairs.save(entry, "nested_loops", [rec])
        cf = _tree(entry)
        switches = [i.cinsn.cswitch for i in cf.treeitems if i.op == hx.cit_switch and i.ea == site]
        if len(switches) != 1:
            raise IDAError("Missing nested switch")
        values, aborted = _switch_rendered_labels(site, switches[0].cases)
        if (aborted or set(values) != set(dict(pairs)) or _switch_undefined_returns(cf) - prior
                or any(i.ea == int(rec["trap"], 0) and i.op == hx.cit_return for i in cf.treeitems)
                or Counter((w.ea, w.id) for w in cf.get_warnings()) - warnings
                or repairs.status(entry)["inactive"]):
            raise IDAError("Nested loop verification failed")
        result["rendered_cases"] = len(values)

    return _undoable(result, apply)


@tool
@idasync
def set_switch(
    addr: str,
    jumps: str,
    count: int,
    start: str,
    default: str = "",
    low: int = 0,
    width: int = 4,
    base: str = "",
    signed: bool = False,
    indices: Annotated[str, "Optional byte index table with one entry per case"] = "",
    targets: Annotated[int, "Number of jump entries when indices is supplied"] = 0,
    register: str = "",
    marks: list[str] | None = None,
    preview: bool = True,
    replace: bool = False,
    nested_loop: Annotated[dict | None, "Reviewed x64 direct RVA prefix only. Supply outer, dispatch, branch, loop, skip and trap addresses. Count spans zero holes. Marks are additional instructions. Preview validates the map. Apply retains the native prefix and adds guarded Hex-Rays cases and loop exit."] = None,
) -> dict:
    """Describe an indirect jump with a dense or byte-indexed jump table. Validate every mapped target in the same function and compare with IDA's decoder before editing. Existing metadata requires replace. A direct subtable may fold explicit default cases only after checking every previous byte index against its destination. Changes to default or individual case mappings are blocked. changed_cases samples up to 8 rows [unsigned label, old address, new address] with null for missing labels. Other destination mismatches return blocked=true before any write, with removed_count, added_count and up to 16 removed_targets and added_targets each, including during preview. Apply requires an undo point and fresh ctree switch. Roll back new direct returns of undefined register locals and report their instruction addresses. Apply also rolls back explicit labels replaced by a synthetic abort at the jump, reporting aborted_count and up to eight aborted_labels."""
    import ida_idp
    import ida_undo
    import ida_xref
    import uuid

    ea = parse_address(addr)
    f = ida_funcs.get_func(ea)
    insn = ida_ua.insn_t()
    if not (f and ida_ua.decode_insn(insn, ea) and ida_idp.is_indirect_jump_insn(insn)):
        raise IDAError("Expected an indirect jump in a function")
    if not 1 <= count <= 16384 or width not in (1, 2, 4, 8) or not -(1 << 31) <= low < (1 << 31) - count:
        raise IDAError("Expected 1..16384 cases, 1/2/4/8 byte entries and signed 32-bit case values")

    def valid_target(target):
        return compat.function_contains(f, target) and ida_bytes.is_code(ida_bytes.get_flags(target))

    def check_target(target):
        if not valid_target(target):
            raise IDAError(f"Expected an instruction in the selected function at {target:#x}")
        return target

    previous = ida_nalt.get_switch_info(ea)
    if nested_loop is not None:
        if width != 4 or signed or indices or targets or ida_ida.inf_is_be() or not ida_ida.inf_is_64bit() or ida_ida.inf_get_procname() != "metapc":
            raise IDAError("Expected a direct unsigned x64 RVA table")
        return _set_nested_switch(f.start_ea, ea, previous, nested_loop, jumps, count, low,
                                  start, default, base, register, marks, preview, replace)
    si = ida_nalt.switch_info_t()
    si.flags |= ida_nalt.SWI_USER | ida_nalt.SWI_STDTBL
    if register:
        ri = ida_idp.reg_info_t()
        if not ida_idp.parse_reg_name(ri, register):
            raise IDAError("Unknown selector register")
        si.set_expr(ri.reg, ida_ua.get_dtype_by_size(ri.size))
    elif previous:
        si.set_expr(previous.regnum, previous.regdtype)
    if marks is None and previous:
        marks = [hex(e) for e in previous.marks]
    for mark in marks or []:
        si.marks.push_back(check_target(parse_address(mark)))
    si.startea = check_target(parse_address(start))
    si.defjump = check_target(parse_address(default)) if default else BAD
    si.jumps = parse_address(jumps)
    si.ncases = count
    si.set_jtable_element_size(width)
    if base:
        si.set_elbase(parse_address(base))
    if signed:
        si.flags |= ida_nalt.SWI_SIGNED
    if indices:
        if not 1 <= targets <= 256:
            raise IDAError("Expected 1..256 indexed targets")
        si.flags |= ida_nalt.SWI_INDIRECT | ida_nalt.SWI_SPARSE
        si.values, si.ind_lowcase, si.jcases = parse_address(indices), low, targets
        si.set_vtable_element_size(1)
        order = ida_bytes.get_bytes(si.values, count)
        if not order or len(order) != count or max(order) >= targets:
            raise IDAError("Invalid byte indices")
    else:
        if targets:
            raise IDAError("targets is only used with indices")
        targets, order, si.lowcase = count, range(count), low
    raw = ida_bytes.get_bytes(si.jumps, width * targets)
    if not raw or len(raw) != width * targets:
        raise IDAError("Unreadable jump table")
    endian = "big" if ida_ida.inf_is_be() else "little"
    origin = parse_address(base) if base else 0
    decoded = [
        origin + int.from_bytes(raw[i : i + width], endian, signed=signed)
        for i in range(0, len(raw), width)
    ]
    expected = _check_jump_entries(decoded, order, low, si.jumps, width, valid_target)

    def matches(info):
        return info is not None and {k & 0xFFFFFFFFFFFFFFFF: v for k, v in _case_map(ea, info).items()} == {
            k & 0xFFFFFFFFFFFFFFFF: v for k, v in expected.items()
        }

    if not matches(si):
        raise IDAError("IDA decoded different case targets")
    result = dict(
        addr=hex(ea),
        preview=preview,
        applied=False,
        existing=bool(previous),
        count=count,
        targets=[hex(t) for t in decoded[:64]],
        indexed=bool(indices),
    )
    if previous and not preview and not replace:
        raise IDAError("Review existing metadata and pass replace=true")
    if previous:
        try:
            previous_cases = _case_map(ea, previous)
            current = set(previous_cases.values())
        except IDAError as exc:
            return dict(result, blocked=True, reason=f"Existing switch cannot be compared: {exc}")
        proposed = set(expected.values())
        if (not indices and current - proposed == {si.defjump} and not proposed - current
                and _selector_projection(previous, expected, si.defjump, low, width, si.jumps, origin, signed)
                and _preserves_selector_cases(previous_cases, expected, si.defjump, previous.ind_lowcase,
                                               ida_bytes.get_bytes(previous.values, previous.ncases))):
            result["verified_indices"] = len(previous_cases)
        elif current != proposed:
            removed, added = current - proposed, proposed - current
            return dict(result, blocked=True,
                        reason="Existing case destinations differ. Review stale control-flow edges first.",
                        removed_count=len(removed), added_count=len(added),
                        removed_targets=[hex(x) for x in sorted(removed)[:16]],
                        added_targets=[hex(x) for x in sorted(added)[:16]])
        elif previous.defjump != si.defjump:
            return dict(result, blocked=True, reason="Existing default destination differs.",
                        old_default=None if previous.defjump == BAD else hex(previous.defjump),
                        new_default=None if si.defjump == BAD else hex(si.defjump))
        else:
            changes = _switch_label_changes(previous_cases, expected)
            if changes:
                return dict(result, blocked=True, reason="Existing case labels or mappings differ.", **changes)
    if preview:
        return result
    from .utils import DecompilationError
    try:
        baseline = _tree(f.start_ea)
    except DecompilationError:
        # A broken table can prevent decompilation before repair.
        baseline = None
    prior_returns = _switch_undefined_returns(baseline) if baseline is not None else set()
    del baseline
    token = "ida-auto-mcp-" + uuid.uuid4().hex
    if not compat.SDK.create_undo(ida_undo, token):
        raise IDAError("Undo unavailable")
    try:
        ida_nalt.set_switch_info(ea, si)
        ida_xref.create_switch_xrefs(ea, si)
        stored = ida_nalt.get_switch_info(ea)
        if not matches(stored) or stored.defjump != si.defjump:
            raise IDAError("Stored cases or default did not match")
        cf = _tree(f.start_ea)
        switches = [i.cinsn.cswitch for i in cf.treeitems if i.op == hx.cit_switch and i.ea == ea]
        if len(switches) != 1:
            raise IDAError("No matching ctree switch after refresh")
        values, aborted = _switch_rendered_labels(ea, switches[0].cases)
        if aborted:
            result.update(aborted_count=len(aborted), aborted_labels=sorted(aborted)[:8])
            raise IDAError("Pseudocode replaced explicit switch cases with a synthetic abort at the jump")
        expected_values = {n & 0xFFFFFFFFFFFFFFFF for n in expected}
        if (not values or not values.issubset(expected_values)
                or ("verified_indices" in result and values != expected_values)):
            raise IDAError("Unexpected pseudocode case labels")
        introduced = _switch_undefined_returns(cf) - prior_returns
        if introduced:
            result["undefined_returns"] = [hex(site) for site in sorted({s for s, _, _ in introduced})[:8]]
            raise IDAError("New return of a register local with no ctree definition")
        return dict(result, applied=True, undo_token=compat.SDK.finish_undo(ida_undo, token), rendered_cases=len(values))
    except BaseException as exc:
        rolled_back = compat.SDK.finish_undo(ida_undo, token) == compat.SDK.current_undo(ida_undo) and api_recovery._undo(token)
        hx.mark_cfunc_dirty(f.start_ea)
        if isinstance(exc, (ValueError, RuntimeError, IDAError)):
            return dict(result, reason=str(exc), rolled_back=rolled_back)
        raise


@tool
@idasync
@tool_timeout(120)
def apply_constants(
    addrs: list[str] | str,
    enum_name: str = "",
    members: list[str] | None = None,
    bitwise: bool = False,
    preview: bool = True,
    offset: int = 0,
    count: int = 100,
    overwrite: bool = False,
) -> dict:
    """Page exact enum labels, inverse masks and unambiguous bitmask combinations across selected functions, optionally only at bit operations. Omit enum_name to infer a named enum from the other operand of assignments, comparisons and bit operations. Skip ambiguous aliases, shared operands and saved formats unless overwrite. Verify each edit in fresh pseudocode. Resubmit the same selection with the returned offset."""
    from .api_annotations import set_pseudocode_constant

    entries, more = _entries(addrs, 0, 500)
    if more or offset < 0 or not 1 <= count <= 500:
        raise IDAError("Select up to 500 functions and 1..500 results")
    if members and not enum_name:
        raise IDAError("Select a named enum before filtering members")
    cache = {}

    def lookup(name):
        if name not in cache:
            typ, details = ti.tinfo_t(), ti.enum_type_data_t()
            if (
                not typ.get_named_type(name)
                or not typ.get_enum_details(details)
                or typ.get_size() not in (1, 2, 4, 8)
            ):
                raise IDAError("Expected a complete named enum")
            labels = defaultdict(list)
            mask = (1 << (8 * typ.get_size())) - 1
            for field in details:
                if members is None or field.name in members:
                    labels[field.value & mask].append(field.name)
            if members and set(members) - {label for names in labels.values() for label in names}:
                raise IDAError("Unknown member in selection")
            cache[name] = labels, mask, typ.is_bitmask_enum()
        return cache[name]

    if enum_name:
        lookup(enum_name)
    sites = {}
    ops = {hx.cot_band, hx.cot_bor, hx.cot_xor, hx.cot_asgband, hx.cot_asgbor, hx.cot_asgxor}
    peers = ops | {
        hx.cot_asg,
        hx.cot_eq,
        hx.cot_ne,
        hx.cot_sge,
        hx.cot_uge,
        hx.cot_sle,
        hx.cot_ule,
        hx.cot_sgt,
        hx.cot_ugt,
        hx.cot_slt,
        hx.cot_ult,
    }
    for entry in entries:
        cf = _tree(entry)
        parents = _parents(cf)
        for item in cf.treeitems:
            if item.op != hx.cot_num or item.ea == BAD:
                continue
            expr = item.cexpr
            parent = parents.get(item.index)
            subject = item.index
            while parent is not None and parent.op in (hx.cot_cast, hx.cot_bnot):
                subject = parent.index
                parent = parents.get(parent.index)
            if bitwise and (parent is None or parent.op not in ops):
                continue
            name = enum_name
            if not name:
                if parent is None or parent.op not in peers:
                    continue
                other = _bare(parent.y if parent.x.index == subject else parent.x)
                if not other.type.is_enum() or not other.type.get_final_type_name():
                    continue
                name = other.type.get_final_type_name()
            labels, mask, bitmask = lookup(name)
            value = expr.numval() & mask
            names = labels.get(value, [])
            if bitmask and not names and value:
                bits = [1 << i for i in range(value.bit_length()) if value & (1 << i)]
                if all(len(labels.get(b, [])) == 1 for b in bits):
                    names = ["|".join(labels[b][0] for b in bits)]
            if len(names) != 1:
                continue
            op = ord(expr.n.nf.opnum)
            spec = name, names[0], hx.operand_locator_t(item.ea, op) in cf.numforms
            key = item.ea, op
            sites[key] = spec if sites.get(key, spec) == spec else None
    sites = {k: v for k, v in sites.items() if v is not None}
    rows = []
    for (ea, op), (name, member, saved) in sorted(sites.items())[offset : offset + count]:
        row = dict(addr=hex(ea), operand=op, member=member, enum_name=name)
        rows.append(row)
        if saved and not overwrite:
            row.update(skipped="saved format")
            continue
        try:
            change = set_pseudocode_constant.__wrapped__(
                hex(ea), op, name, member, action="preview" if preview else "apply"
            )
            row.update(ok=True, changed=change["changed"])
        except (CancelledError, IDASyncError):
            raise
        except Exception as exc:
            row.update(ok=False, reason=str(exc))
    return dict(
        preview=preview,
        results=rows,
        total=len(sites),
        next_offset=offset + count if offset + count < len(sites) else None,
    )


@tool
@idasync
def register_evidence(
    addrs: list[str] | str,
    offsets: str = "inspect",
    spoils: Annotated[
        str,
        "preview or apply explicit __spoils for verified typed x86/x64 functions with fully decoded direct and read-only static pointer call trees, separately from offsets",
    ] = "",
    sites: Annotated[list[str] | None, "Required exact instruction addresses for offset edits"] = None,
    conditions: Annotated[list[str] | None, "Up to 100 x86 compare/test, low-bit AND or conditional branch sites. Repeated sites appear once. For deduplicated evidence, occurrences gives original totals by field. Check earlier identical comparisons and writes on every incoming path. For x64 zero tests, zero_paths traces clears, copies and zero edges. When calls are listed verify the Win64 preservation assumption. This does not change the comparison status. For low-bit AND masks, bounded_mask reports direct unsigned guards on all known incoming edges. At x64 CMOVB, bounded_subtraction identifies an unsigned lower bound that makes the subtraction smaller than UINT64_MAX."] = None,
    caller_limit: Annotated[
        int, "Direct and static pointer-slot calls to inspect for missing register results, 1..512"
    ] = 64,
    timeout_sec: Annotated[int, "IDA execution budget in seconds (1..900)"] = 120,
    conditions_only: Annotated[bool, "Inspect only conditions. Requires sites in conditions and excludes edits, spoils and offsets."] = False,
) -> dict:
    """Inspect x86/x64 volatile GP writes, missing return writes with direct or static pointer-slot caller reads, argument overwrites, stack conflicts, reaching image-base loads across blocks, target names and offsets_without_load. Leaf completeness excludes calls and unknown accesses. For confirmed image operands use offsets=preview/apply with explicit sites. Verify operand references independently."""
    from .recovery_evidence import machine, located
    from .api_operand_offset import operand_offset

    entries, more = _entries(addrs, 0, 100)
    if not 1 <= caller_limit <= 512:
        raise IDAError("Expected 1..512 caller sites")
    if conditions_only and (not conditions or offsets != "inspect" or spoils or sites):
        raise IDAError("conditions_only requires conditions alone in inspect mode")
    if more or offsets not in ("inspect", "preview", "apply") or (offsets != "inspect" and not sites):
        raise IDAError("Select 1..100 functions. Provide exact sites before preview or apply.")
    if spoils:
        from .recovery_extended import spoils_plan

        if spoils not in ("preview", "apply") or offsets != "inspect" or sites or not entries:
            raise IDAError("Use spoils=preview or apply separately from offset edits")
        return spoils_plan(entries, spoils == "preview")
    rows, changes = [], []
    selected = {parse_address(s) for s in sites or []}
    if len(conditions or []) > 100:
        raise IDAError("Select up to 100 conditions")
    condition_sites = list(dict.fromkeys(parse_address(s) for s in conditions or []))
    for ea in entries:
        operation_progress(ea)
        f = ida_funcs.get_func(ea)
        if not f or f.start_ea != ea:
            raise IDAError(f"Expected a function at {ea:#x}")
        if conditions_only:
            row = dict(addr=hex(ea))
        else:
            typ = ti.tinfo_t()
            row = machine(
                f, located(typ) if ida_nalt.get_tinfo(typ, ea) and typ.is_func() else None, caller_limit
            )
        if conditions:
            from .control_evidence import condition, zero_paths
            row["conditions"] = []
            for site in condition_sites:
                if compat.function_contains(f, site):
                    evidence = condition(site)
                    # Compact only the response. Persisted warning evidence
                    # retains its original path order and multiplicity.
                    for field in ("unresolved", "writes", "comparisons"):
                        values = evidence[field]
                        unique = list(dict.fromkeys(values))
                        if len(unique) < len(values):
                            evidence.setdefault("occurrences", {})[field] = len(values)
                        evidence[field] = unique
                    paths = zero_paths(site)
                    if paths:
                        evidence["zero_paths"] = paths
                    row["conditions"].append(evidence)
        if conditions_only:
            rows.append(row)
            continue
        row["stores"] = [dict(addr=hex(a), offset=p, width=w) for a, p, w in row["stores"]]
        if row["image_offsets"] or row["offsets_without_load"]:
            try:
                cf = _tree(ea)
                sites = {
                    int(item["addr"], 0): item for item in row["image_offsets"] + row["offsets_without_load"]
                }
                for e in cf.treeitems:
                    if e.is_expr() and e.ea in sites:
                        sites[e.ea].setdefault("pseudocode", _text(e.cexpr, cf)[:400])
            except (CancelledError, IDASyncError):
                raise
            except Exception as exc:
                row["pseudocode_error"] = str(exc)
        rows.append(row)
        for item in row["image_offsets"]:
            if not item["formatted"] and int(item["addr"], 0) in selected:
                changes.append(item)
    if offsets != "inspect":
        if len(changes) != len(selected) or {int(x["addr"], 0) for x in changes} != selected:
            raise IDAError("Missing or ambiguous address proof. Inspect the sites again.")
        for item in changes:
            try:
                item["result"] = operand_offset.__wrapped__(
                    item["addr"], item["operand"], action=offsets, target=item["target"], base=item["base"]
                )
            except (CancelledError, IDASyncError):
                raise
            except Exception as exc:
                item["reason"] = str(exc)
    if conditions_only:
        seen = {int(r["site"], 16) for row in rows for r in row["conditions"]}
        return dict(rows=rows, conditions_only=True, unmatched=[hex(s) for s in condition_sites if s not in seen])
    return dict(rows=rows, offsets=offsets)


@tool
@idasync
def narrow_parameter(
    addr: str, argument: int, base: str, preview: bool = True, parent_type: str = "", receiver_offset: int = 0
) -> dict:
    """Check a record pointer argument against a smaller named base. Require exact type and offset matches on direct members or equivalent virtual slots with an explicit first receiver. Reject escaping pointers, casts and unobserved arguments. For a pointer already addressing an embedded secondary base, pass parent_type and its positive byte receiver_offset. Never rebase the physical pointer. Verify after apply."""
    from .api_decomp_scan import _function_details
    from .api_formats import _undoable
    from .transfer_metadata import _type_at

    ea = api_recovery._entry(parse_address(addr)).start_ea
    declared = _type_at(ea)
    params = _function_details(declared) if declared else None
    target = get_type_by_name(base)
    if (
        not params
        or not 0 <= argument < len(params)
        or not params[argument].type.is_ptr()
        or not target.is_udt()
    ):
        raise IDAError("Select a declared pointer argument and a named base record")
    origin = params[argument].type.get_pointed_object()
    if (
        not origin.is_udt()
        or origin.is_union()
        or target.is_union()
        or not 0 < target.get_size() <= origin.get_size()
    ):
        raise IDAError("Expected a complete base record that fits in the original")
    cf = _tree(ea)
    parents = _parents(cf)
    if argument >= len(cf.argidx):
        raise IDAError("Decompiler arguments differ from the declaration")
    idx = cf.argidx[argument]
    # Match the entire dispatch, including both references to the argument.
    # A pointer to a different table is permitted only for this exact use.
    dispatch = {}
    for item in cf.treeitems:
        if item.op != hx.cot_call:
            continue
        call = item.cexpr
        method = _bare(call.x)
        if not len(call.a) or method.op != hx.cot_memptr or _bare(method.x).op != hx.cot_memptr:
            continue
        table = _bare(method.x)
        receiver = _bare(call.a[0])
        table_owner = _bare(table.x)
        if not all(v.op == hx.cot_var and v.v.idx == idx for v in (receiver, table_owner)):
            continue
        original_slot = _member(method)
        _, base_member = target.get_udm_by_offset(table.m * 8)
        if (
            not original_slot
            or not original_slot[3].is_funcptr()
            or not base_member
            or base_member.offset != table.m * 8
            or not base_member.type.is_ptr()
        ):
            continue
        slots = base_member.type.get_pointed_object()
        if not slots.is_udt() or slots.is_union():
            continue
        _, slot = slots.get_udm_by_offset(method.m * 8)
        if not slot or slot.offset != method.m * 8 or not slot.type.is_funcptr():
            continue
        previous = _function_details(original_slot[3])
        proposed = _function_details(slot.type)
        if (
            not previous
            or not proposed
            or not previous[0].type.is_ptr()
            or not (
                previous[0].type.equals_to(params[argument].type)
                or previous[0].type.get_pointed_object().equals_to(target)
                or previous[0].type.get_pointed_object().is_void()
            )
            or not proposed[0].type.is_ptr()
            or not proposed[0].type.get_pointed_object().equals_to(target)
            or len(previous) != len(call.a)
        ):
            continue
        previous[0].type = ti.tinfo_t(proposed[0].type)
        adjusted = ti.tinfo_t()
        if not adjusted.create_func(previous) or not adjusted.equals_to(slot.type.get_pointed_object()):
            continue
        dispatch[table_owner.index] = dict(
            ea=hex(call.ea),
            offset=table.m,
            slot_offset=method.m,
            method=original_slot[1],
            base_method=slot.name,
        )
        dispatch[receiver.index] = None
    uses, rejected = [], []
    for item in cf.treeitems:
        if item.op != hx.cot_var or item.cexpr.v.idx != idx:
            continue
        if item.index in dispatch:
            if dispatch[item.index]:
                uses.append(dispatch[item.index])
            continue
        parent = parents.get(item.index)
        member = _member(parent) if parent is not None else None
        if not member or parent.op != hx.cot_memptr:
            rejected.append(dict(ea=hex(item.ea), reason="pointer escapes or is cast"))
            continue
        owner, name, pos, typ = member
        _, alternate = target.get_udm_by_offset(pos * 8)
        row = dict(ea=_anchor(parent, parents), offset=pos, member=name, type=str(typ))
        if (
            alternate is None
            or alternate.offset != pos * 8
            or not alternate.type.equals_to(typ)
            or alternate.size != 8 * typ.get_size()
        ):
            rejected.append(dict(row, reason="no compatible base member"))
        else:
            uses.append(dict(row, base_member=alternate.name))
    slots = [r["slot_offset"] for r in uses if "slot_offset" in r]
    result = dict(
        uses=uses,
        rejected=rejected,
        applied=False,
        preview=preview,
        before=str(declared),
        highest_slot=max(slots) // (8 if ida_ida.inf_is_64bit() else 4) if slots else None,
    )
    if rejected or not uses:
        return result
    ptr = _receiver_pointer(target, get_type_by_name(parent_type) if parent_type else None, receiver_offset)
    params[argument].type = ptr
    wanted = ti.tinfo_t()
    if not wanted.create_func(params):
        raise IDAError("Could not create the proposed signature")
    result["proposed"] = str(wanted)
    if preview:
        return result

    expected_calls = {row["ea"]: row["base_method"] for row in uses if "base_method" in row}

    def apply():
        if _install_prototype(ea, wanted, False, True)["status"] != "applied":
            raise IDAError("Type readback failed")
        after = _tree(ea)
        if not after.get_lvars()[after.argidx[argument]].type().equals_to(ptr):
            raise IDAError("Hex-Rays retained a different argument type")

        if expected_calls:
            confirmed = {}
            for item in after.treeitems:
                if item.op == hx.cot_call and hex(item.ea) in expected_calls:
                    member = _member(item.cexpr.x)
                    if member:
                        confirmed[hex(item.ea)] = member[1]
            if confirmed != expected_calls:
                raise IDAError("Fresh pseudocode did not confirm the requested base methods")

    return _undoable(result, apply)


@tool
@idasync
def constant_stores(
    addrs: str | list[str],
    decode: bool = False,
    bits: int = 0,
    combine: bool = False,
    arguments: Annotated[
        dict | None, "Optional integer parameters by argument name for evaluating simple generated bytes"
    ] = None,
) -> dict:
    """Read x86 ctree literal stores to pointer destinations, including little-endian bytes and source expressions. Set combine=true for contiguous runs on a single path. Unknown bytes appear as ?? with a bit mask in unresolved and partial_runs. Only fully known bytes are decoded. Optionally disassemble each store and run with local Capstone in 16, 32 or 64 bit mode. No execution, control-flow reconstruction or database edits."""
    entries, more = _entries(addrs, 0, 100)
    if more or bits not in (0, 16, 32, 64):
        raise IDAError("Select up to 100 functions and 16, 32 or 64 bits")
    disassembler = None
    if decode:
        try:
            import capstone as cs
        except ImportError:
            raise IDAError("Optional decoding requires capstone in IDAPython")
        bits = bits or (64 if ida_ida.inf_is_64bit() else 32)
        disassembler = cs.Cs(cs.CS_ARCH_X86, {16: cs.CS_MODE_16, 32: cs.CS_MODE_32, 64: cs.CS_MODE_64}[bits])
    rows = []
    for ea in entries:
        operation_progress(ea)
        cf = _tree(ea)
        for item in cf.treeitems:
            if item.op != hx.cot_asg:
                continue
            expr = item.cexpr
            left = expr.x
            if left.op not in (hx.cot_ptr, hx.cot_memptr, hx.cot_idx):
                continue
            from .recovery_extended import emitted_value

            value = emitted_value(cf, expr.y, arguments or {})
            if value is None and not combine:
                continue
            width = left.type.get_size()
            if width not in (1, 2, 4, 8):
                continue
            mask=None
            if value is None:
                from .recovery_extended import known_bits
                value,mask=known_bits(cf,expr.y,arguments or {})
                mask=(mask & ((1<<(8*width))-1)).to_bytes(width,"big" if ida_ida.inf_is_be() else "little")
            data = (value & ((1 << (8 * width)) - 1)).to_bytes(
                width, "big" if ida_ida.inf_is_be() else "little"
            )
            row = dict(function=hex(ea), addr=hex(item.ea), expr=_text(expr, cf), data=data.hex())
            if combine:
                from .recovery_extended import store_position

                row.update(store_position(cf, left))
            if mask is not None and not all(x==255 for x in mask):
                row.update(unresolved=True,known_mask=mask.hex(),known_bits=data.hex(),
                           data="".join(f"{x:02x}" if m==255 else "??" for x,m in zip(data,mask)))
            elif disassembler:
                decoded = list(disassembler.disasm_lite(data, 0))
                row.update(
                    instructions=[f"{mn} {operands}".rstrip() for _, _, mn, operands in decoded],
                    undecoded=len(data) - sum(n for _, n, _, _ in decoded),
                )
            rows.append(row)
            if len(rows) >= 1000:
                break
        if len(rows) >= 1000:
            break
    result = dict(rows=rows, truncated=len(rows) >= 1000)
    if combine:
        from .recovery_extended import store_runs

        runs=store_runs(rows, disassembler)
        result["rows"]=[row for row in rows if not row.get("unresolved")]
        result["unresolved"]=[row for row in rows if row.get("unresolved")]
        result["runs"]=[run for run in runs if not run.get("unresolved")]
        result["partial_runs"]=[run for run in runs if run.get("unresolved")]
    return result


@tool
@idasync
def reconstruct_stack_store(
    addr: str, sites: list[str] | None = None, preview: bool = True, insert: bool = False,
    timeout_sec: Annotated[int, "IDA execution budget in seconds (1..900)"] = 120,
) -> dict:
    """Compare x86/x64 stack stores with ctree assignments. Preview little-endian immediate MOVs covering complete integer fields of nested records or arrays. To annotate, select exact instruction sites and set preview=false. Persist verified disassembly and pseudocode comments next to a following assignment in the same basic block. Set insert=true instead to persist actual ctree field assignments for a verified struct store. Requires the plugin on reopen. Never changes machine code."""
    from .recovery_evidence import store_plan
    from .api_formats import _undoable

    func = api_recovery._entry(parse_address(addr))
    ea = func.start_ea
    selected = {parse_address(s) for s in sites} if sites else None
    if not preview and not selected or selected and len(selected) > 100:
        raise IDAError("Select 1..100 exact machine stores to annotate")
    cf = _tree(ea)
    rows = store_plan(cf, func, selected)
    result = dict(rows=rows[:100], truncated=len(rows) > 100, preview=preview, applied=False)
    if preview:
        return result
    if (
        len(rows) != len(selected)
        or {int(r["site"], 0) for r in rows} != selected
        or any("reason" in r for r in rows)
    ):
        return dict(result, reason="Missing, ambiguous or unsupported sites")
    if insert:
        from .ctree_repairs import save

        def apply_store():
            records = []
            for row in rows:
                (var,) = [v for v in cf.get_lvars() if v.name == row["local"] and v.is_stk_var()]
                records.append(
                    dict(
                        site=row["site"],
                        anchor=row["anchor"],
                        offset=row["offset"],
                        width=row["width"],
                        stack=var.get_stkoff(),
                        type=str(var.type()),
                    )
                )
            save(ea, "stores", records)
            fresh = _tree(ea)
            for row in rows:
                stored = [i for i in fresh.treeitems if i.ea == int(row["site"], 0) and i.op == hx.cot_asg]
                if len(stored) != len(row["assignments"]):
                    raise IDAError("Missing assignment after decompilation")

        return _undoable(result, apply_store)
    pending = [r for r in rows if not r["already_visible"]]
    if not pending:
        return dict(result, unchanged=True)

    def install():
        for r in pending:
            x, y = int(r["site"], 0), int(r["anchor"], 0)
            text = r["comment"]
            old = ida_bytes.get_cmt(x, False) or ""
            if not ida_bytes.set_cmt(x, text, False) or not api_modify._set_tree_comment(cf, y, x, old, text):
                raise IDAError("Failed to place the store note")
        fresh = str(_tree(ea))
        for r in rows:
            text = r["comment"]
            if text != ida_bytes.get_cmt(int(r["site"], 0), False) or text not in fresh:
                raise IDAError("Store note failed readback")

    return _undoable(result, install)


def _store_pair(func, site):
    if ida_ida.inf_get_procname() != "metapc":
        raise IDAError("Expected x86 or x64 instructions")
    insns = []
    pos = site
    for _ in range(3):
        ins = ida_ua.insn_t()
        if (not ida_bytes.is_code(ida_bytes.get_flags(pos))
                or not compat.function_contains(func, pos) or not ida_ua.decode_insn(ins, pos)
                or ins.get_canon_mnem() != "mov"
                or (insns and (not ida_bytes.is_flow(ida_bytes.get_flags(pos))
                               or any(True for _ in idautils.CodeRefsTo(pos, False))))):
            raise IDAError(f"Expected contiguous MOV store/load/store at {site:#x}")
        insns.append(ins)
        pos += ins.size
    first, load, second = insns
    memory = (ida_ua.o_phrase, ida_ua.o_displ)
    if (first.ops[0].type not in memory or first.ops[1].type != ida_ua.o_reg
            or load.ops[0].type != ida_ua.o_reg or load.ops[1].type not in memory
            or second.ops[0].type not in memory or second.ops[1].type != ida_ua.o_reg
            or load.ops[0].reg != second.ops[1].reg):
        raise IDAError("Expected two indirect MOV stores with an intervening load into the second source register")
    widths = {ida_ua.get_dtype_size(ins.ops[i].dtype) for ins in insns for i in (0, 1)}
    if len(widths) != 1 or next(iter(widths)) not in (1, 2, 4, 8):
        raise IDAError("Expected equal scalar store and load widths")
    return dict(site=hex(site), load=hex(load.ea), second=hex(second.ea), width=widths.pop())


@tool
@idasync
def repair_pointer_index(
    addr: str, sites: list[str], preview: bool = True,
    timeout_sec: Annotated[int, "IDA execution budget in seconds (1..900)"] = 120,
    base_lea: str = "", target_array: str = "",
) -> dict:
    """For x64 indexed MOV loads pass both base_lea (RIP-relative LEA address) and target_array (typed struct array address). Only the base and field displacement change, preserving the effective address. Confirm the array stride and index range in the caller.
    Preview or persist signed array indexes at x64 SUB sites or restore a truncated stack address at an x64 LEA site. For LEA, require the same frame slot and displacement at a separate byte-array reference. Accept the array base at offset zero when all matching base references identify one stack local. Submit SUB and LEA sites separately.
    Supply 1..32 exact instruction addresses. Check that the signed byte offset is
    an aligned multiple of the element size before applying. Requires the plugin
    on reopen. Does not change instructions. Verify with repair_status.
    """
    from . import ctree_repairs as fixes
    from .api_formats import _undoable

    if not hasattr(fixes, "_stack_plan"):
        raise IDAError("Restart this IDA instance to load the new pointer-index repair hook")
    if (type(preview) is not bool or not isinstance(sites, list) or not 1 <= len(sites) <= 32
            or any(not isinstance(s, str) or not s.strip() for s in sites)):
        raise IDAError("Expected 1..32 SUB, LEA or indexed MOV addresses and a boolean preview")
    fn = api_recovery._entry(parse_address(addr))
    ea = fn.start_ea
    addresses = [parse_address(s) for s in sites]
    if len(set(addresses)) != len(addresses) or not all(compat.function_contains(fn, s) for s in addresses):
        raise IDAError("Expected distinct sites inside the selected function")
    if base_lea or target_array:
        if not base_lea or not target_array or not hasattr(fixes, "array_preview"):
            raise IDAError("Provide both base_lea and target_array with updated repair hooks")
        kind = "array_loads"
        records = fixes.array_preview(ea, parse_address(base_lea), parse_address(target_array), addresses)
    else:
        cf = _tree(ea)
        records = []
        kind = None
        for site in addresses:
            plan = fixes._index_plan(cf, site)
            current = "indexes"
            if not plan:
                plan = fixes._stack_plan(cf, site)
                current = "stack_addresses"
            if kind and current != kind and plan:
                raise IDAError("Submit SUB and LEA sites separately")
            kind = current
            if not plan:
                raise IDAError(f"Unverified signed index or stack address at {site:#x}")
            records.append(plan[0])
    result = dict(preview=preview, indexes=records)
    if preview:
        return result

    def apply():
        fixes.save(ea, kind, records)
        status = fixes.status(ea)
        if status["active"] != status["records"]:
            raise IDAError("Repair verification failed")

    return _undoable(result, apply)


@tool
@idasync
def separate_stores(
    addr: str, sites: list[str], preview: bool = True,
    timeout_sec: Annotated[int, "IDA execution budget in seconds (1..900)"] = 120,
    mode: Annotated[str, "pairs, stream64, low_byte, register_copy, setcc_result or movd_zext"] = "pairs",
) -> dict:
    """Preview or persist x86/x64 store corrections. Use setcc_result for a standalone 8-byte Boolean assignment through the address of a 4-byte EAX result at XOR EAX,EAX / TEST / SETcc AL / RET. Requires plugin on reopen. Use mode=register_copy on an x64 MOV between distinct 32-bit general registers to keep a folded copy as a local assignment. Check the preview and rescan for uninitialized locals. Use mode=movd_zext for an x64 MOVD, VMOVD, MOVMSKPS or VMOVMSKPS to a 32-bit general register rendered as a partial LODWORD write. Verify a separate zero-extended 64-bit assignment. Use mode=low_byte for one x64 byte MOV store fed by overlapping register lifetimes in a leaf function. Mirror the byte on entry and after writes. Use mode=stream64 with exact MOVNTI sites when Hex-Rays renders 64-bit stores as _mm_stream_si32. The default pairs mode handles incorrectly folded copies. Supply the first store of each contiguous MOV store/load/store sequence. Prevent propagation of the second load and verify both store addresses and widths. Pass preview=false to persist in this database with undo. Requires the plugin on reopen. Does not patch machine code."""
    from . import ctree_repairs as repairs
    from .api_formats import _undoable

    if type(preview) is not bool or not isinstance(sites, list) or not 1 <= len(sites) <= 100:
        raise IDAError("Expected 1..100 exact store sites and a boolean preview")
    func = api_recovery._entry(parse_address(addr))
    ea = func.start_ea
    if any(not isinstance(s, str) or not s.strip() for s in sites):
        raise IDAError("Expected instruction addresses")
    if mode == "setcc_result":
        if not hasattr(repairs, "setcc_plan"):
            raise IDAError("Restart this IDA instance for setcc_result")
        addresses = [parse_address(s) for s in sites]
        if len(set(addresses)) != len(addresses):
            raise IDAError("Duplicate store site")
        existing = repairs._read(ea, strict=True).get(mode, {})
        if any(hex(site) in existing for site in addresses):
            status = repairs.status(ea)
            if status["active"] != status["records"]:
                raise IDAError("Existing repair inactive. Check repair_status")
            addresses = [site for site in addresses if hex(site) not in existing]
            if not addresses:
                return dict(preview=preview, applied=False, rows=[], unchanged=True)
        cf = _tree(ea)
        records = []
        for site in addresses:
            plan = repairs.setcc_plan(cf, site) if compat.function_contains(func, site) else None
            if not plan:
                raise IDAError(f"Unverified SETcc return assignment at {site:#x}")
            records.append(plan[0])
        result = dict(preview=preview, applied=False, rows=records)
        if preview:
            return result

        def apply_setcc():
            repairs.save(ea, mode, records)
            status = repairs.status(ea)
            if status["active"] != status["records"]:
                raise IDAError("SETcc repair verification failed")

        return _undoable(result, apply_setcc)
    if mode == "pairs":
        records = [_store_pair(func, parse_address(s)) for s in sites]
        check = repairs.separated
    elif mode == "register_copy":
        records = []
        for s in sites:
            site = parse_address(s)
            if not compat.function_contains(func, site) or not repairs.register_copy(site):
                raise IDAError(f"Expected an x64 register-to-register MOV of distinct 32-bit registers at {s}")
            records.append(dict(site=hex(site), register_copy=True))
        check = repairs.copy_assignment
    elif mode == "movd_zext":
        records = []
        for s in sites:
            site = parse_address(s)
            if not compat.function_contains(func, site) or repairs.movd_dest(site) is None:
                raise IDAError(f"Expected x64 MOVD/VMOVD or MOVMSKPS/VMOVMSKPS to a 32-bit general register at {s}")
            records.append(dict(site=hex(site), movd_zext=True))
        check = repairs.movd_assignment
    elif mode == "stream64":
        records = []
        for s in sites:
            site = parse_address(s)
            if not compat.function_contains(func, site) or not repairs.is_stream64(site):
                raise IDAError(f"Expected a 64-bit MOVNTI in this function at {s}")
            records.append(dict(site=hex(site)))
        check = repairs.stream_assignment
    elif mode == "low_byte":
        site = parse_address(sites[0])
        if len(sites) != 1 or not compat.function_contains(func, site) or repairs.byte_source(site) is None:
            raise IDAError("Expected one x64 MOV store from a byte register")
        existing = repairs._read(ea, strict=True).get("low_byte", {})
        if existing and hex(site) not in existing:
            raise IDAError("A different byte store is already selected")
        records = [dict(site=hex(site), low_byte=True)]
        check = repairs.byte_assignment
    else:
        raise IDAError("Expected pairs, stream64, low_byte, register_copy, setcc_result or movd_zext")
    if len({r["site"] for r in records}) != len(records):
        raise IDAError("Duplicate store site")
    before = _tree(ea)
    pending = []
    for row in records:
        if check(before, row):
            continue
        if mode == "register_copy":
            pending.append(row)
            continue
        if mode == "movd_zext":
            if not any(x.op == hx.cot_asg and x.ea == int(row["site"], 0)
                       and repairs.partial_movd(x.cexpr) for x in before.treeitems):
                raise IDAError(f"No partial MOVD assignment or mask extraction at {row['site']}")
            pending.append(row)
            continue
        if mode == "low_byte":
            if not any("variables would overlap" in (w.text or "") for w in before.get_warnings()):
                raise IDAError("No overlapping register warning")
            pending.append(row)
            continue
        if mode == "stream64":
            calls = [x.cexpr for x in before.treeitems if x.op == hx.cot_call and x.ea == int(row["site"], 0)]
            if len(calls) != 1 or calls[0].x.op != hx.cot_helper or calls[0].x.helper != "_mm_stream_si32":
                raise IDAError(f"No mismatched MOVNTI helper at {row['site']}")
            pending.append(row)
            continue
        stores = [x.cexpr for x in before.treeitems
                  if x.op == hx.cot_asg and x.ea == int(row["site"], 0)]
        if len(stores) != 1 or stores[0].x.type.get_size() != 2 * row["width"]:
            raise IDAError(f"No double-width assignment at {row['site']}")
        pending.append(row)
    result = dict(preview=preview, applied=False, rows=[])
    if not pending:
        return dict(result, unchanged=True)

    def verify():
        fresh = _tree(ea)
        for row in records:
            lines = check(fresh, row)
            if not lines:
                raise IDAError(f"Could not verify corrected stores at {row['site']}")
            result["rows"].append(dict(row, assignments=lines))

    if preview:
        repairs.install()
        repairs._store_preview[ea] = pending
        try:
            verify()
        finally:
            repairs._store_preview.pop(ea, None)
            hx.mark_cfunc_dirty(ea)
        return result

    def apply():
        repairs.save(ea, "separate" if mode == "pairs" else mode, pending)
        verify()

    return _undoable(result, apply)
