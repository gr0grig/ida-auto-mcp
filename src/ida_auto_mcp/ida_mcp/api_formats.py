"""Bounded format readers and reviewed, reversible data definitions."""

import struct
import uuid
from typing import Annotated

import ida_bytes
import ida_funcs
import ida_idaapi
import ida_name
import ida_nalt
import ida_segment
import ida_typeinf as ti
import idautils

from . import api_recovery, api_types, compat
from .rpc import tool
from .sync import IDAError, idasync, operation_progress
from .utils import get_type_by_name, parse_address


def _bytes(ea, size):
    if not 0 < size <= 0x1000000:
        raise IDAError("Expected a mapped range of 1 byte to 16 MiB")
    seg = ida_segment.getseg(ea)
    if not seg or ea + size > seg.end_ea:
        raise IDAError(f"Range crosses a segment boundary at {ea:#x}")
    data = ida_bytes.get_bytes(ea, size)
    if not data or len(data) != size:
        raise IDAError(f"Unavailable range at {ea:#x}")
    return data


def _undoable(result, apply, *, checkpoint=None):
    import ida_undo

    token = "ida-auto-mcp-" + uuid.uuid4().hex
    if not compat.SDK.create_undo(ida_undo, token):
        raise IDAError("Undo unavailable")
    finished = None
    try:
        if checkpoint:
            checkpoint()
        apply()
        api_types._invalidate_type_users()
        if checkpoint:
            checkpoint()
        finished = compat.SDK.finish_undo(ida_undo, token)
        if checkpoint:
            checkpoint()
        return dict(result, applied=True, undo_token=finished)
    except BaseException as exc:
        if finished is None:
            finished = compat.SDK.finish_undo(ida_undo, token)
        rolled_back = finished == token == compat.SDK.current_undo(ida_undo) and api_recovery._undo(token)
        if isinstance(exc, (ValueError, RuntimeError, IDAError)):
            return dict(result, applied=False, reason=str(exc), rolled_back=rolled_back)
        raise


@tool
@idasync
def define_records(
    addr: str,
    ty: str,
    count: int = 1,
    preview: bool = True,
    remove_functions: Annotated[
        list[str] | None, "Exact entries of reviewed false functions inside the range"
    ] = None,
) -> dict:
    """Preview a fixed data array including possible false functions. Apply only with an exact function list, no external code edges, protected metadata or outbound references. Verify the materialized item size and IDB type, including in XTRN."""
    ea = parse_address(addr)
    typ = get_type_by_name(ty)
    if not 1 <= count <= 65536 or not 1 <= typ.get_size() <= 1048576 // count or typ.is_func():
        raise IDAError("Expected 1..65536 fixed records in at most 1 MiB")
    end = ea + typ.get_size() * count
    if count > 1:
        array = ti.tinfo_t()
        if not array.create_array(typ, count):
            raise IDAError("Invalid array")
        typ = array
    seg = ida_segment.getseg(ea)
    if (
        not seg
        or end > seg.end_ea
        or ida_bytes.get_item_head(ea) != ea
        or ida_bytes.get_item_end(end - 1) > end
    ):
        raise IDAError("Range cuts a segment or an existing item")
    obstacles, functions = [], {}
    for head in idautils.Heads(ea, end):
        flags = ida_bytes.get_flags(head)
        func = ida_funcs.get_func(head)
        if func and func.start_ea not in functions:
            functions[func.start_ea] = ida_name.get_ea_name(func.start_ea)
            if any(lo < ea or hi > end for lo, hi in idautils.Chunks(func.start_ea)):
                obstacles.append((hex(head), "outside chunk"))
        if ida_bytes.is_code(flags):
            if not func:
                obstacles.append((hex(head), "unowned code"))
            if any(not ea <= source < end for source in idautils.CodeRefsTo(head, True)):
                obstacles.append((hex(head), "external code reference"))
        if (
            ida_nalt.is_userti(head)
            or (head != ea and (ida_bytes.has_user_name(flags) or ida_bytes.has_cmt(flags)))
            or next(idautils.DataRefsFrom(head), None) is not None
        ):
            obstacles.append((hex(head), "protected metadata or outbound reference"))
    result = dict(
        addr=hex(ea),
        size=end - ea,
        type=str(typ),
        preview=preview,
        applied=False,
        functions={hex(k): v for k, v in functions.items()},
        blockers=obstacles[:50],
        blocked_count=len(obstacles),
    )
    if preview or obstacles:
        return result
    if {parse_address(s) for s in remove_functions or []} != set(functions):
        raise IDAError("Review and explicitly select every overlapping function")

    def apply():
        for entry in functions:
            if not ida_funcs.del_func(entry):
                raise IDAError("Cannot remove selected function")
        if not ida_bytes.del_items(ea, ida_bytes.DELIT_SIMPLE, end - ea):
            raise IDAError("IDA rejected the selected item range")
        if not ti.apply_tinfo(ea, typ, ti.TINFO_DEFINITE):
            raise IDAError("Type rejected")
        if not ida_bytes.is_data(ida_bytes.get_flags(ea)) or ida_bytes.get_item_size(ea) != end - ea:
            element = typ.get_array_element() if typ.is_array() else typ
            if (
                not element.is_udt()
                or element.get_tid() == ida_idaapi.BADADDR
                or not ida_bytes.create_struct(ea, end - ea, element.get_tid())
                or not ida_nalt.set_tinfo(ea, typ)
            ):
                raise IDAError("IDA stored only a type annotation")
        fresh = ti.tinfo_t()
        if (
            not ida_bytes.is_data(ida_bytes.get_flags(ea))
            or ida_bytes.get_item_size(ea) != end - ea
            or not ida_nalt.get_tinfo(fresh, ea)
            or not fresh.equals_to(typ)
        ):
            raise IDAError("Data item failed readback")

    return _undoable(result, apply)


_PE = {
    0: (
        "exports",
        40,
        "unsigned int flags,time; unsigned short major,minor; unsigned int name,base,functions,names,addresses,strings,ordinals;",
    ),
    1: ("imports", 20, "unsigned int lookup,time,forwarder,name,iat;"),
    3: ("pdata", 12, "unsigned int begin_rva,end_rva,unwind_rva;"),
    5: ("reloc", 8, "unsigned int page_rva,block_size;"),
}


def _directories():
    import ida_netnode

    base = ida_nalt.get_imagebase()
    data = ida_netnode.netnode("$ PE header").valobj() or b""
    if not data.startswith(b"PE\0\0"):
        offset = struct.unpack_from("<I", _bytes(base, 64), 60)[0]
        data = _bytes(base + offset, 168)
        if not data.startswith(b"PE\0\0"):
            raise IDAError("No PE header")
        if data[24:26] == b"\x0b\x02":
            data = _bytes(base + offset, 184)
            data = data[:116] + data[132:]
    if len(data) < 120 or data[24:26] not in (b"\x0b\x02", b"\x0b\x01"):
        raise IDAError("Invalid PE optional header")
    rows = {}
    for idx, (name, width, _) in _PE.items():
        if idx >= min((len(data) - 120) // 8, struct.unpack_from("<I", data, 116)[0]):
            continue
        if idx == 3 and data[4:6] != b"\x64\x86":
            continue
        rva, size = struct.unpack_from("<II", data, 120 + 8 * idx)
        if rva and size >= width:
            seg = ida_segment.getseg(base + rva)
            rows[name] = dict(
                addr=hex(base + rva), size=size, mapped=bool(seg and base + rva + size <= seg.end_ea)
            )
    return rows


def _pe_edit(ea, name, width, body, label, materialize):
    if ida_bytes.get_item_head(ea) != ea or ida_funcs.get_func(ea):
        return dict(skipped="not an independent data head")
    flags = ida_bytes.get_flags(ea)
    if ida_bytes.is_code(flags):
        return dict(skipped="code at data head")
    change = {}
    if label and not ida_bytes.has_user_name(flags):
        change["label"] = label
    if materialize and body:
        heads = range(ea, ea + width)
        if ida_bytes.get_item_end(ea + width - 1) <= ea + width and all(
            not (
                ida_bytes.is_code(ida_bytes.get_flags(h))
                or ida_nalt.is_userti(h)
                or ida_bytes.has_user_name(ida_bytes.get_flags(h))
                or (
                    h != ea
                    and (
                        ida_bytes.has_xref(ida_bytes.get_flags(h))
                        or ida_bytes.has_cmt(ida_bytes.get_flags(h))
                    )
                )
                or (h != ea and (ida_name.get_ea_name(h) or ida_bytes.has_cmt(ida_bytes.get_flags(h))))
                or next(idautils.DataRefsFrom(h), None) is not None
            )
            for h in heads
        ):
            change["record"] = "McpPe_" + name
        else:
            change["protected_range"] = True
    return change


def _pe_arrays(row, lo, hi, base, materialize):
    arrays = []
    if "functions" in row:
        for key, count, size in (
            ("eat", row["functions"], 4),
            ("name_table", row["names"], 4),
            ("ordinals", row["names"], 2),
        ):
            if count:
                arrays.append((key, int(row[key], 0), count, size))
    elif row.get("entries"):
        arrays.append(("relocations", int(row["addr"], 0) + 8, row["entries"], 2))
    bounds = []
    plans = {}
    for key, ea, count, size in arrays:
        end = ea + count * size
        lower = lo + 40 if "functions" in row else lo
        if not (lower <= ea < end <= hi and count <= 65536) or any(ea < b and a < end for a, b in bounds):
            raise ValueError(f"Invalid or overlapping {key} range")
        bounds.append((ea, end))
        data = _bytes(ea, end - ea)
        if key == "ordinals" and any(n >= row["functions"] for (n,) in struct.iter_unpack("<H", data)):
            raise ValueError("Invalid export ordinal index")
        if key in ("eat", "name_table"):
            for (rva,) in struct.iter_unpack("<I", data):
                if not rva and key == "eat":
                    continue
                if not rva or not ida_bytes.is_mapped(base + rva):
                    raise ValueError(f"Invalid {key} RVA")
        label = f"McpPe_{key}_{ea - lo:X}"
        plan = _pe_edit(ea, key, end - ea, True, label, materialize)
        if plan.pop("record", None):
            plan["array"] = "unsigned int" if size == 4 else "unsigned short"
        plan.update(kind=key, count=count, element_size=size)
        plans[ea] = plan
    return plans


def _export_field_labels(start, linked):
    """Keep the loader's independently defined fields, comments and RVA operands."""
    names = ("Characteristics", "TimeDateStamp", "MajorVersion", "MinorVersion",
             "NameRva", "OrdinalBase", "NumberOfFunctions", "NumberOfNames",
             "AddressOfFunctionsRva", "AddressOfNamesRva", "AddressOfNameOrdinalsRva")
    tables = {"eat": "AddressTable", "name_table": "NamePointerTable",
              "ordinals": "OrdinalTable"}
    actions = {}
    for ea, plan in linked.items():
        if "label" in plan:
            plan["label"] = "peExport" + tables[plan["kind"]]
        actions[ea] = plan
    ea = start
    for name in names:
        size = 2 if name in ("MajorVersion", "MinorVersion") else 4
        if not ida_bytes.is_data(ida_bytes.get_flags(ea)) or ida_bytes.get_item_size(ea) != size:
            plan = dict(skipped="expected an existing export field of matching size")
        else:
            plan = _pe_edit(ea, name, size, "", "peExport" + name, False)
        actions[ea] = dict(plan, field=name, size=size)
        ea += size
    return actions


def _align_runtime_padding(addresses, lo, hi, preview):
    from .api_decomp_scan import _runtime_end_padding

    if not isinstance(addresses, list) or not 1 <= len(addresses) <= 100:
        raise IDAError("Expected 1..100 padding addresses")
    def nop_suffix(p):
        # The final aligned block is six INT3 bytes and an existing ten-byte NOP.
        # The NOP already has its own IDA alignment item. Never undefine it.
        nop = bytes.fromhex("66 66 0f 1f 84 00 00 00 00 00")
        return (ida_bytes.get_item_head(p) == p and ida_bytes.is_align(ida_bytes.get_flags(p))
                and ida_bytes.get_item_size(p) == 10 and ida_nalt.get_alignment(p) == 4
                and _bytes(p, 10) == nop and all(
                    ida_bytes.is_loaded(p + i) and ida_bytes.get_original_byte(p + i) == b
                    for i, b in enumerate(nop)))

    rows = []
    seen = set()
    for addr in addresses:
        ea = parse_address(addr)
        flags = ida_bytes.get_flags(ea)
        n = ida_bytes.get_item_size(ea)
        limit = ea + n
        end = limit
        extra = {}
        if 6 < n < 22 and limit % 16 == 6 and nop_suffix(limit):
            end += 10
            extra = dict(retained_bytes=6, nop=hex(limit))
        size = n - extra.get("retained_bytes", 0)
        if (ea in seen or ida_bytes.get_item_head(ea) != ea or not ida_bytes.is_byte(flags)
                or not 1 <= size < 16 or end % 16 or ida_funcs.get_fchunk(ea)
                or not _runtime_end_padding(ea, flags, minimum=1)):
            raise IDAError(f"Expected a distinct AMD64 runtime end with supported INT3 padding at {ea:#x}")
        seen.add(ea)
        src, = idautils.DataRefsTo(ea)
        func = ida_funcs.get_func(end)
        seg = ida_segment.getseg(ea)
        if (not lo <= src <= hi - 12 or (src - lo) % 12 or not func or func.start_ea != end
                or not seg or end >= seg.end_ea or not seg.perm & ida_segment.SEGPERM_EXEC):
            raise IDAError(f"Missing pdata record or aligned next function at {ea:#x}")
        for p in range(ea, limit):
            f = ida_bytes.get_flags(p)
            if (not ida_bytes.is_loaded(p) or ida_bytes.get_original_byte(p) != 0xCC
                    or ida_bytes.has_name(f) or ida_bytes.has_cmt(f) or ida_bytes.has_extra_cmts(f)
                    # Tail flags encode item position, not operand formatting.
                    or (p == ea and (ida_bytes.is_off(f, 0) or ida_bytes.is_manual(f, 0)))
                    or ida_nalt.get_refinfo(ida_nalt.refinfo_t(), p, 0) or ida_nalt.has_ti(p)
                    or next(iter(idautils.DataRefsFrom(p)), None) is not None):
                raise IDAError(f"Protected metadata or changed padding at {p:#x}")
        rows.append(dict(addr=hex(ea), size=size, next_function=hex(end), pdata=hex(src), **extra))

    def apply():
        for row in rows:
            ea, size = int(row["addr"], 16), row["size"]
            if not ida_bytes.create_align(ea, size, 4):
                raise IDAError(f"Could not align at {ea:#x}")
            if "nop" in row:
                # create_align may undefine the remainder of the byte array.
                tail = ea + size
                if ida_bytes.is_unknown(ida_bytes.get_flags(tail)):
                    if not ida_bytes.create_data(tail, ida_bytes.FF_BYTE, 6, ida_idaapi.BADADDR):
                        raise IDAError(f"Could not preserve byte array at {tail:#x}")
        for row in rows:
            ea, size = int(row["addr"], 16), row["size"]
            flags = ida_bytes.get_flags(ea)
            if (not ida_bytes.is_align(flags) or ida_bytes.get_item_size(ea) != size
                    or not _runtime_end_padding(ea, flags, minimum=1)
                    or list(idautils.DataRefsTo(ea)) != [int(row["pdata"], 16)]
                    or _bytes(ea, size) != bytes([0xCC]) * size):
                raise IDAError(f"Alignment verification failed at {ea:#x}")
            if "nop" in row:
                tail = ea + size
                if (ida_bytes.get_item_head(tail) != tail or not ida_bytes.is_byte(ida_bytes.get_flags(tail))
                        or ida_bytes.get_item_size(tail) != 6 or _bytes(tail, 6) != bytes([0xCC]) * 6
                        or not nop_suffix(tail + 6)):
                    raise IDAError(f"Padding suffix verification failed at {tail:#x}")

    result = dict(preview=preview, applied=False, rows=rows)
    return result if preview else _undoable(result, apply)


@tool
@idasync
def pe_metadata(
    directory: str = "pdata",
    start: str = "",
    count: int = 100,
    preview: bool = True,
    materialize: bool = False,
    align_padding: Annotated[list[str] | None, "Separate pdata mode. Supply 1..100 data heads for original INT3 padding before a 16-byte aligned function. If followed by an aligned ten-byte NOP after six INT3 bytes, preserve that final block as data and NOP. Preview by default. Apply as one undoable edit. Omit start, count and materialize."] = None,
    export_fields: Annotated[bool, "Only with exports and materialize=false. Label existing separate PE export fields and linked tables by role, preserving typed layout and user names."] = False,
) -> dict:
    """Inspect PE exports, imports, reloc blocks or AMD64 pdata and reconcile runtime ranges against IDA. Preview directory, unwind and C++ FuncInfo labels. Apply names to unprotected heads only. Optional materialize defines fixed records, linked export tables and relocation words within verified bounds, preserving existing references. Page with next_start."""
    from . import cpp_win_eh as eh
    from .cpp_rtti import InvalidLayout

    if type(export_fields) is not bool or (export_fields and (directory != "exports" or materialize)):
        raise IDAError("export_fields requires exports without materialize")
    if align_padding is not None and (directory != "pdata" or start or count != 100 or materialize):
        raise IDAError("align_padding requires pdata without paging or materialize")
    directories = _directories()
    if directory not in {v[0] for v in _PE.values()} or not 1 <= count <= 500:
        raise IDAError("Select exports, imports, pdata or reloc and count 1..500")
    result = dict(directories=directories, preview=preview, applied=False, rows=[], next_start=None)
    info = directories.get(directory)
    if not info or not info["mapped"]:
        return dict(result, reason="Directory absent or not fully mapped")
    lo = int(info["addr"], 0)
    hi = lo + info["size"]
    if align_padding is not None:
        return _align_runtime_padding(align_padding, lo, hi, preview)
    _, width, body = next(v for v in _PE.values() if v[0] == directory)
    ea = parse_address(start) if start else lo
    if (
        not lo <= ea < hi
        or (directory != "reloc" and (ea - lo) % width)
        or (directory == "exports" and ea != lo)
    ):
        raise IDAError("Invalid directory cursor")
    if directory == "reloc":
        cursor = lo
        while cursor < ea:
            stride = struct.unpack("<II", _bytes(cursor, 8))[1]
            if stride < 8 or stride % 2:
                break
            cursor += stride
        if cursor != ea:
            raise IDAError("Invalid relocation cursor")
    base = ida_nalt.get_imagebase()
    actions = {}
    while ea + width <= hi and len(result["rows"]) < count:
        operation_progress(ea)
        raw = _bytes(ea, width)
        row = dict(addr=hex(ea))
        result["rows"].append(row)
        stride = width
        extra = []
        label = f"McpPe_{directory}_{ea - lo:X}"
        if directory == "pdata":
            try:
                meta, _ = eh._row(ea, base)
                row.update(meta)
                entry = int(meta["range_start"], 0)
                f = ida_funcs.get_func(entry)
                row["coverage"] = "missing" if not f else "entry" if f.start_ea == entry else "interior"
                if f:
                    row["owner"] = hex(f.start_ea)
                name = ida_name.get_ea_name(entry) or f"rva_{entry - base:X}"
                label = "$pdata$" + name
                if "prolog_size" in meta:
                    extra.append((int(meta["unwind_info"], 0), "$unwind$" + name))
                if "func_info" in meta:
                    extra.append((int(meta["func_info"], 0), "$cppxdata$" + name))
            except InvalidLayout as exc:
                row.update(reason=str(exc))
                ea += stride
                continue
        elif directory == "exports":
            fields = struct.unpack("<IIHH7I", raw)
            row.update(
                functions=fields[6],
                names=fields[7],
                eat=hex(base + fields[8]),
                name_table=hex(base + fields[9]),
                ordinals=hex(base + fields[10]),
            )
            stride = hi - ea
        elif directory == "imports":
            lookup, _, _, dll, iat = struct.unpack("<5I", raw)
            if not any(raw):
                row.update(terminator=True)
                ea = hi
                break
            if not all(x and ida_bytes.is_mapped(base + x) for x in (dll, iat)):
                row.update(reason="Unmapped DLL name or IAT")
                ea += stride
                continue
            row.update(iat=hex(base + iat), dll_name=hex(base + dll), lookup=hex(base + (lookup or iat)))
        else:
            page, stride = struct.unpack("<II", raw)
            if stride < 8 or stride % 2 or ea + stride > hi:
                row.update(reason="Invalid relocation block size")
                ea = hi
                break
            row.update(page=hex(base + page), entries=(stride - 8) // 2)
        if directory in ("exports", "reloc"):
            try:
                linked = _pe_arrays(row, lo, hi, base, materialize)
            except ValueError as exc:
                row["reason"] = str(exc)
                ea += stride
                continue
            if export_fields:
                linked = _export_field_labels(ea, linked)
            actions.update(linked)
            row["plan"] = {hex(k): v for k, v in linked.items()}
        for target, proposed in [(ea, label), *extra]:
            if target not in actions:
                plan = _pe_edit(target, directory, width, body if target == ea else "", proposed, materialize)
                actions[target] = plan
                row.setdefault("plan", {})[hex(target)] = plan
        ea += stride
    if ea + width <= hi:
        result["next_start"] = hex(ea)
    elif ea != hi:
        result["trailing_bytes"] = hi - ea
    if preview or not any(
        "label" in plan or "record" in plan or "array" in plan for plan in actions.values()
    ):
        return result

    def apply():
        for addr, plan in actions.items():
            if "array" in plan:
                declaration = f"{plan['array']} entries[{plan['count']}];"
                array = compat.parse_type(declaration)
                actual = ti.tinfo_t()
                length = plan["count"] * plan["element_size"]
                if (
                    array is None
                    or array.get_size() != length
                    or not ti.apply_tinfo(addr, array, ti.TINFO_DEFINITE)
                    or ida_bytes.get_item_size(addr) != length
                    or not ida_nalt.get_tinfo(actual, addr)
                    or not actual.equals_to(array)
                ):
                    raise IDAError(f"PE array conflict at {addr:#x}")
            if "record" in plan:
                name = plan["record"]
                typ = ti.tinfo_t()
                check = compat.parse_type("struct { " + body + " } m;", type_only=True)
                if check is None or check.get_size() != width:
                    raise IDAError("Invalid PE layout")
                if not typ.get_named_type(name):
                    if check.set_named_type(None, name) != ti.TERR_OK or not typ.get_named_type(name):
                        raise IDAError("Cannot declare PE record")
                if (
                    not typ.equals_to(check)
                    or not ti.apply_tinfo(addr, typ, ti.TINFO_DEFINITE)
                    or ida_bytes.get_item_size(addr) != width
                ):
                    raise IDAError(f"PE record conflict at {addr:#x}")
            if "label" in plan:
                label = plan["label"]
                if not ida_name.set_name(addr, label, ida_name.SN_NOWARN | ida_name.SN_NOCHECK):
                    raise IDAError(f"PE label conflict at {addr:#x}")
                plan["stored_name"] = ida_name.get_ea_name(addr)
                if export_fields and plan["stored_name"] != label:
                    raise IDAError(f"PE field name verification failed at {addr:#x}")

    return _undoable(result, apply)


def _integers(spec, key, default_width=2):
    item = spec[key]
    width, length = item.get("width", default_width), item["count"]
    if width not in (1, 2, 4, 8) or not 1 <= length <= 262144:
        raise IDAError(f"Bad width or count for {key}")
    fmt = "bhiq"[(1, 2, 4, 8).index(width)]
    data = _bytes(parse_address(item["addr"]), width * length)
    return struct.unpack("<" + str(length) + (fmt if item.get("signed") else fmt.upper()), data)


def _at(values, index):
    if not 0 <= index < len(values):
        raise IDAError(f"Table index {index} outside 0..{len(values) - 1}")
    return values[index]


@tool
@idasync
def parser_tables(
    tables: Annotated[
        dict, "Each table has addr, count, optional width (1/2/4/8) and signed. Little endian."
    ],
    kind: str = "flex",
    start_state: int = 1,
    start_states: list[int] | None = None,
    enum_prefix: str = "",
    jam: int = 0,
    meta_threshold: int = -1,
    columns: Annotated[
        int,
        "Flex full table row width. Zero selects compressed tables. With columns, ec is optional and negative transitions stop.",
    ] = 0,
    tokens: dict | None = None,
    action_addr: str = "",
    switch_ea: str = "",
    max_states: int = 2048,
    offset: int = 0,
    count: int = 100,
) -> dict:
    """Read reviewed Flex compressed tables (ec, base, nxt, chk, def, accept, optional meta) and show one shortest example per accepting rule. For Flex, supply action_addr of the lexer function and optionally switch_ea to infer constant tokens. Explicit tokens maps rule numbers to IDs. Conflicts are reported. Pass start_states to include additional start conditions. Optional action_tokens is a dense table indexed by rule. enum_prefix returns reviewed declaration text for rule and token enums. Use columns for a dense Flex table. Missing or conflicting actions remain unresolved. Bison mode reads translate and optional r1/r2, prhs/rhs and rline production tables. Does not execute semantic actions."""
    from collections import deque

    if not 1 <= count <= 500 or offset < 0 or not 1 <= max_states <= 8192:
        raise IDAError("Expected count 1..500, nonnegative offset and max_states 1..8192")
    rows = []
    truncated = False
    if (switch_ea and not action_addr) or (action_addr and kind != "flex"):
        raise IDAError("Expected a Flex action_addr with optional switch_ea")
    if kind == "bison":
        translate = _integers(tables, "translate", 1)
        rows = [dict(token=i, symbol=x) for i, x in enumerate(translate)]
        if "r1" in tables or "r2" in tables:
            left, right = _integers(tables, "r1"), _integers(tables, "r2", 1)
            if len(left) != len(right):
                raise IDAError("Mismatched production tables")
            starts = _integers(tables, "prhs") if "prhs" in tables else ()
            symbols = _integers(tables, "rhs") if "rhs" in tables else ()
            lines = _integers(tables, "rline") if "rline" in tables else ()
            if bool(starts) != bool(symbols) or any(t and len(t) != len(left) for t in (starts, lines)):
                raise IDAError("Expected paired prhs/rhs and one rline or prhs per production")
            for i, lhs in enumerate(left):
                row = dict(rule=i, lhs=lhs, length=right[i])
                if lines:
                    row["line"] = lines[i]
                if starts:
                    pos = starts[i]
                    end = pos + right[i]
                    if (
                        0 <= pos <= end < len(symbols)
                        and symbols[end] == -1
                        and all(v >= 0 for v in symbols[pos:end])
                    ):
                        row["rhs"] = symbols[pos:end]
                    else:
                        row.update(
                            unresolved=True, reason="Invalid production length or missing -1 terminator"
                        )
                rows.append(row)
    elif kind == "flex":
        ec = _integers(tables, "ec", 1) if "ec" in tables else tuple(range(256))
        nxt, accept = (_integers(tables, k) for k in ("nxt", "accept"))
        if columns:
            if (
                not 1 <= columns <= 4096
                or len(nxt) % columns
                or min(ec) < 0
                or max(ec) >= columns
                or "meta" in tables
            ):
                raise IDAError("Invalid dense row width or equivalence classes")
        else:
            base, chk, fallback = (_integers(tables, k) for k in ("base", "chk", "def"))
        meta = _integers(tables, "meta", 1) if "meta" in tables else ()
        if len(ec) < 256 or (not columns and len(nxt) != len(chk)) or (meta and meta_threshold < 0):
            raise IDAError("Expected 256 classes, paired nxt/chk and a meta threshold when using meta")
        representatives = {}
        for byte in sorted(range(1, 256), key=lambda x: not 32 <= x <= 126):
            representatives.setdefault(ec[byte], byte)
        roots = list(dict.fromkeys(start_states if start_states is not None else [start_state]))
        if not roots or len(roots) > max_states or jam in roots:
            raise IDAError("Expected valid start states")
        seen = set(roots)
        queue = deque((root, b"", root) for root in roots)
        rules = {}
        steps = 0
        while queue:
            state, sample, root = queue.popleft()
            rule = _at(accept, state)
            if rule and rule not in rules:
                rules[rule] = dict(
                    rule=rule,
                    state=state,
                    start_state=root,
                    example=sample.decode("latin1"),
                    hex=sample.hex(),
                    token=(tokens or {}).get(str(rule)),
                )
            if len(sample) >= 128:
                truncated = True
                continue
            for cls, byte in representatives.items():
                current = state
                visited = set()
                while current != jam:
                    steps += 1
                    if steps > 3000000 or current in visited:
                        raise IDAError("Cyclic default chain or traversal limit")
                    visited.add(current)
                    index = (columns * current if columns else _at(base, current)) + cls
                    if columns or _at(chk, index) == current:
                        target = _at(nxt, index)
                        if columns and target <= 0:
                            break
                        if target != jam and target not in seen:
                            if len(seen) == max_states:
                                truncated = True
                            else:
                                seen.add(target)
                                queue.append((target, sample + bytes([byte]), root))
                        break
                    current = _at(fallback, current)
                    if meta and current >= meta_threshold:
                        cls = _at(meta, cls)
        if "action_tokens" in tables:
            ids = _integers(tables, "action_tokens")
            for key, record in rules.items():
                value = _at(ids, key)
                if record["token"] not in (None, value):
                    record["conflict"] = True
                else:
                    record["token"] = value
        if action_addr:
            from .api_coverage import flex_tokens

            inferred = flex_tokens(action_addr, switch_ea)
            for key, record in rules.items():
                action = inferred.get(key)
                if not action:
                    record["unresolved"] = True
                    continue
                record["action"] = action
                if record["token"] is None:
                    record["token"] = action["token"]
                elif record["token"] != action["token"]:
                    record["conflict"] = True
        for record in rules.values():
            if record["token"] is None or record.get("conflict"):
                record.update(
                    unresolved=True,
                    reason="Conflicting token sources"
                    if record.get("conflict")
                    else "No unique constant action",
                )
        rows = [rules[k] for k in sorted(rules)]
    else:
        raise IDAError("Expected flex or bison")
    declarations = []
    if enum_prefix:
        import re

        if kind != "flex" or not re.fullmatch(r"[a-zA-Z_]\w{0,47}", enum_prefix):
            raise IDAError("Choose a C identifier prefix and flex mode")
        for key in ("rule", "token"):
            fields = []
            for row in rows[offset : offset + count]:
                value = row[key]
                if not isinstance(value, int) or key == "token" and row.get("conflict"):
                    continue
                suffix = re.sub("[^a-zA-Z0-9_]", "_", row["example"])[:32]
                fields.append(f"{enum_prefix}_{key}_{row['rule']}_{suffix} = {value}")
            if fields:
                declarations.append("enum " + enum_prefix + "_" + key + " { " + ", ".join(fields) + " };")
    return dict(
        declarations=declarations,
        unresolved=[row["rule"] for row in rows[offset : offset + count] if row.get("unresolved")],
        rows=rows[offset : offset + count],
        total=len(rows),
        truncated=truncated,
        next_offset=offset + count if offset + count < len(rows) else None,
    )


def _mach(data, start):
    magic = data[start : start + 4]
    endian = "<" if magic[0] in (0xCE, 0xCF) else ">"
    wide = 0xCF in magic
    head = start + (32 if wide else 28)
    ncmds, size = struct.unpack_from(endian + "II", data, start + 16)
    if not 1 <= ncmds <= 4096 or head + size > len(data):
        raise ValueError("Invalid load commands")
    cursor, segments, symbols = head, [], None
    for _ in range(ncmds):
        tag, length = struct.unpack_from(endian + "II", data, cursor)
        if length < 8 or cursor + length > head + size:
            raise ValueError("Truncated load command")
        if tag in (1, 25) and length >= (72 if tag == 25 else 56):
            vm, _, fileoff, filesize = struct.unpack_from(
                endian + ("4Q" if tag == 25 else "4I"), data, cursor + 24
            )
            prot = struct.unpack_from(endian + "I", data, cursor + (60 if tag == 25 else 44))[0]
            if start + fileoff + filesize > len(data):
                raise ValueError("Segment outside supplied range")
            if prot & 4 and filesize:
                segments.append((vm, fileoff, filesize))
        elif tag == 2 and length >= 24:
            symbols = struct.unpack_from(endian + "4I", data, cursor + 8)
        cursor += length
    if cursor != head + size or not segments:
        raise ValueError("No complete executable segments")
    if not symbols:
        return [], wide, None
    sym, n, strings, size = symbols
    stride = 16 if wide else 12
    if n > 262144 or start + sym + n * stride > len(data) or start + strings + size > len(data):
        raise ValueError("Invalid symbol table")
    rows = []
    for i in range(n):
        pos, kind, section, _, va = struct.unpack_from(
            endian + ("IBBHQ" if wide else "IBBHI"), data, start + sym + i * stride
        )
        if kind & 0xEE != 0x0E or not section or not 0 < pos < size:
            continue
        namepos = start + strings + pos
        end = data.find(b"\0", namepos, min(start + strings + size, namepos + 512))
        if end <= namepos:
            continue
        for vm, off, length in segments:
            if vm <= va < vm + length:
                pos = start + off + va - vm
                if pos >= head + struct.unpack_from(endian + "I", data, start + 20)[0]:
                    rows.append((pos, data[namepos:end].decode("utf-8", "replace"), start + off + length))
                break
    return rows, wide, struct.unpack_from(endian + "I", data, start + 4)[0]


def _new_entry(ea, limit):
    """Only contiguous, forward, internally bounded paths ending in returns."""
    import ida_ua
    import ida_idp

    limit = min(limit, ea + 4096)
    work, decoded, occupied = [ea], set(), set()
    while work:
        cursor = work.pop()
        if cursor in decoded:
            continue
        if not ea <= cursor < limit or cursor in occupied:
            return None
        ins = ida_ua.insn_t()
        n = ida_ua.decode_insn(ins, cursor)
        if n <= 0 or cursor + n > limit:
            return None
        decoded.add(cursor)
        for pos in range(cursor, cursor + n):
            flags = ida_bytes.get_flags(pos)
            if (
                pos in occupied
                or not ida_bytes.is_unknown(flags)
                or ida_bytes.has_user_name(flags)
                or ida_nalt.has_ti(pos)
                or ida_bytes.has_cmt(flags)
                or (pos != ea and ida_bytes.has_xref(flags))
            ):
                return None
            occupied.add(pos)
        if ida_idp.is_ret_insn(ins):
            continue
        op = ins.get_canon_mnem()
        if op.startswith("j"):
            target = ins.ops[0]
            if target.type != ida_ua.o_near or not cursor + n <= target.addr < limit:
                return None
            work.append(target.addr)
            if op == "jmp":
                continue
        elif (
            ida_idp.is_call_insn(ins)
            or op.startswith(("loop", "int"))
            or ins.get_canon_feature() & (ida_idp.CF_STOP | ida_idp.CF_JUMP)
        ):
            return None
        work.append(cursor + n)
    return ea + len(occupied) if occupied and max(occupied) == ea + len(occupied) - 1 else None


@tool
@idasync
def embedded_images(
    start: str,
    end: str,
    offset: int = 0,
    count: int = 100,
    preview: bool = True,
    prefix: str = "embedded",
    create_functions: bool = False,
) -> dict:
    """Inspect thin 32/64-bit Mach-O images in a mapped file range up to 16 MiB. Map section symbols in executable segments through file offsets. Apply labels only to existing unnamed function entries in the selected page. Opt into create_functions for matching x86/x64 symbols with unclaimed bytes and a contiguous body with only forward local branches and verified returns. Existing data and user labels are protected."""
    import re

    lo = parse_address(start)
    data = _bytes(lo, parse_address(end) - lo)
    if offset < 0 or not 1 <= count <= 500 or not re.fullmatch(r"[a-zA-Z_]\w{0,62}", prefix):
        raise IDAError("Invalid prefix or page")
    images, rows = [], []
    for i, m in enumerate(re.finditer(rb"[\xce\xcf]\xfa\xed\xfe|\xfe\xed\xfa[\xce\xcf]", data)):
        if i >= 128:
            raise IDAError("Narrow the range to at most 128 candidate images")
        try:
            symbols, wide, cpu = _mach(data, m.start())
        except (ValueError, struct.error):
            continue
        images.append(dict(addr=hex(lo + m.start()), bits=64 if wide else 32, symbols=len(symbols)))
        import ida_ida

        compatible = (
            ida_ida.inf_get_procname() == "metapc"
            and ida_ida.inf_is_64bit() == wide
            and cpu == (0x1000007 if wide else 7)
        )
        positions = sorted(set(x[0] for x in symbols))
        limits = dict(zip(positions, positions[1:] + [len(data)]))
        for pos, name, bound in symbols:
            ea = lo + pos
            f = ida_funcs.get_func(ea)
            eligible = bool(
                compatible and f and f.start_ea == ea and not ida_bytes.has_user_name(ida_bytes.get_flags(ea))
            )
            end_ea = None
            if create_functions and compatible and not f:
                end_ea = _new_entry(ea, lo + min(bound, limits[pos]))
            rows.append(
                dict(
                    addr=hex(ea),
                    symbol=name,
                    eligible=eligible or bool(end_ea),
                    create_end=hex(end_ea) if end_ea else None,
                    proposed=f"{prefix}_{m.start():x}_{name}",
                )
            )
    result = dict(
        images=images,
        total=len(rows),
        rows=rows[offset : offset + count],
        preview=preview,
        next_offset=offset + count if offset + count < len(rows) else None,
    )
    if preview or not any(row["eligible"] for row in result["rows"]):
        return result

    def apply():
        for row in result["rows"]:
            if row["eligible"]:
                ea = int(row["addr"], 0)
                if row["create_end"]:
                    import ida_ua

                    stop = int(row["create_end"], 0)
                    if _new_entry(ea, stop) != stop:
                        raise IDAError("Embedded extent changed")
                    cursor = ea
                    while cursor < stop:
                        size = ida_ua.create_insn(cursor)
                        if size <= 0:
                            raise IDAError("Cannot create embedded instruction")
                        cursor += size
                    if cursor != stop or not ida_funcs.add_func(ea, stop):
                        raise IDAError(f"Cannot create function at {ea:#x}")
                    fn = ida_funcs.get_func(ea)
                    if not fn or fn.start_ea != ea or fn.end_ea != stop:
                        raise IDAError("Unexpected function extent")
                if not ida_name.set_name(ea, row["proposed"], ida_name.SN_NOWARN | ida_name.SN_NOCHECK):
                    raise IDAError("Symbol name conflict")
                row["stored_name"] = ida_name.get_ea_name(ea)

    return _undoable(result, apply)


@tool
@idasync
def cpp_metadata(
    items: Annotated[
        list[dict],
        "Up to 64 roots with kind and addr. Use x86 for 32-bit FuncInfo, pdata for an AMD64 runtime entry, fh3 or fh4 for x64 FuncInfo (fh4 also needs function start in start), locator for a Complete Object Locator or vtable for its first slot.",
    ],
    preview: bool = True,
    materialize: bool = False,
) -> dict:
    """Preview or label validated MSVC EH maps and RTTI in one undoable edit. Enable materialize for fixed records, arrays and exact byte spans of compressed FH4 maps. Review protected ranges and skipped fields. Malformed or overlapping roots block the batch."""
    from .cpp_metadata import plan

    return plan(items, preview, materialize)
