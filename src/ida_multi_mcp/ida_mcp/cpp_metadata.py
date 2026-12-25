"""Build a bounded edit plan from the same ABI readers used by cpp_evidence."""

import re
import ida_bytes
import ida_funcs
import ida_ida
import ida_name
import ida_nalt
import ida_typeinf as ti
import idautils

from . import cpp_win_eh as eh, cpp_x86_eh as x86
from .api_formats import _undoable
from .cpp_rtti import TableParser, InvalidLayout, read_bytes, read_record
from .sync import IDAError, operation_progress
from .utils import parse_address


def _frame(parser, kind, ea, start, add):
    base = ida_nalt.get_imagebase() if parser.width == 8 else 0
    if kind == "pdata":
        _, link = eh._row(ea, base)
        if not link:
            raise InvalidLayout("No supported C++ handler at this runtime entry")
        fh, ea, start = link
        kind = f"fh{fh}"
    if kind == "fh4":
        if start is None:
            raise InvalidLayout("FH4 needs the start of the function")
        regions = []
        eh._fh4(parser, base, ea, eh._mapped(start, True), regions=regions)
        if len(regions) == 1:
            raise InvalidLayout("No FH4 maps to confirm this FuncInfo")
        for pos, role, size in regions:
            add(pos, role, "unsigned char", size)
        return
    header = "unsigned magic; int maxState; unsigned unwindMap, tryCount, tryBlockMap, ipCount, ipMap;"
    handler = "unsigned adjectives, typeDescriptor; int objectOffset; unsigned target;"
    if kind == "x86":
        meta, fields = x86._header(ea)
        eh.frame_maps(parser, 0, *fields)
        if meta["format_version"] >= 2:
            header += " unsigned exceptionSpec;"
        if meta["format_version"] == 3:
            header += " unsigned ehFlags;"
    else:
        eh._fh3(parser, base, ea)
        fields = eh._fh3_header(base, ea)[1:7]
        header += " int unwindHelp; unsigned exceptionSpec, ehFlags;"
        handler += " int frameOffset;"
    states, uw, tries, tb, ips, ip = fields
    add(ea, "FuncInfo", header)
    add(base + uw, "UnwindMap", "int toState; unsigned action;", states)
    add(base + tb, "TryBlockMap", "int tryLow, tryHigh, catchHigh; unsigned count, handlers;", tries)
    add(base + ip, "IPtoState", "unsigned ip; int state;", ips)
    for i in range(tries):
        n, array = read_record(base + tb + i * 20 + 12, "II", 8)
        add(base + array, "HandlerMap", handler, n)


def _rtti(parser, kind, ea, add):
    reader = parser.msvc
    meta, bases = reader.table(ea) if kind == "vtable" else reader.locator(ea)
    name = meta["class_name"]
    body = "unsigned signature, offset, constructorOffset, typeDescriptor, hierarchy;"
    if meta["locator_revision"]:
        body += " unsigned selfRva;"
    add(int(meta["locator"], 0), "CompleteObjectLocator", body, owner=name)
    add(
        int(meta["hierarchy"], 0),
        "ClassHierarchy",
        "unsigned signature, attributes, count, baseArray;",
        owner=name,
    )
    add(int(meta["base_array"], 0), "BaseArray", "unsigned", len(bases), name)
    for row in bases:
        body = "unsigned typeDescriptor, contained; int mdisp, pdisp, vdisp; unsigned attributes;"
        if "base_hierarchy" in row:
            body += " unsigned hierarchy;"
        add(int(row["descriptor"], 0), "BaseDescriptor", body, owner=row["name"])
        td = int(row["type_descriptor"], 0)
        add(td, "TypeDescriptor", "void *vftable; void *spare;", owner=row["name"])
        add(td + parser.width * 2, "TypeName", "char", len(row["raw_name"].encode("utf-8")) + 1, row["name"])


def _record(body, count):
    if ";" in body:
        body = "struct { " + body + " }"

    typ = ti.tinfo_t()
    # IDA 9.2 returns an empty type name for valid scalars and arrays.
    ti.parse_decl(typ, None, f"{body} item;", ti.PT_SIL | ti.PT_TYP)
    if typ.empty():
        raise InvalidLayout("Cannot parse metadata record")
    if count > 1:
        array = ti.tinfo_t()
        if not array.create_array(typ, count) or array.get_size() != count * typ.get_size():
            raise InvalidLayout("Invalid metadata array extent")
        return array
    return typ


def _blocked(ea, end):
    if ida_bytes.get_item_head(ea) != ea or ida_bytes.get_item_end(end - 1) > end:
        return "partial item"
    for h in range(ea, end):
        if not (h - ea) % 1024:
            operation_progress(h)
        flags = ida_bytes.get_flags(h)
        if ida_bytes.is_code(flags) or ida_funcs.get_func(h):
            return "code"
        if ida_nalt.is_userti(h) or (
            h != ea and (ida_bytes.has_name(flags) or ida_bytes.has_cmt(flags) or ida_bytes.has_xref(flags))
        ):
            return "protected metadata"
        if next(idautils.DataRefsFrom(h), None) is not None:
            return "outbound reference"
    return ""


def plan(items, preview, materialize):
    if not isinstance(items, list) or not 1 <= len(items) <= 64:
        raise IDAError("Select 1..64 C++ metadata roots")
    if (
        ida_ida.inf_is_be()
        or ida_ida.inf_get_procname() != "metapc"
        or not ida_ida.inf_is_32bit_exactly()
        and not ida_ida.inf_is_64bit()
    ):
        raise IDAError("Expected an x86 or x64 MSVC database")
    parser = TableParser(8 if ida_ida.inf_is_64bit() else 4)
    image = ida_nalt.get_imagebase()
    regions = {}
    result = dict(preview=preview, applied=False, rows=[])
    total = 0

    def add(ea, role, body, count=1, owner=""):
        if not count:
            return
        spec = role, body, count, owner
        if ea in regions:
            if regions[ea] != spec:
                raise InvalidLayout(f"Conflicting layouts at {ea:#x}")
            return
        if len(regions) >= 2048:
            raise InvalidLayout("Select fewer roots (2048 regions per call)")
        regions[ea] = spec

    edits = []
    try:
        for item in items:
            if not isinstance(item, dict) or not item.get("addr"):
                raise InvalidLayout("Expected kind and addr")
            kind = item.get("kind")
            root = parse_address(item["addr"])
            operation_progress(root)
            if kind in ("locator", "vtable"):
                _rtti(parser, kind, root, add)
            elif (parser.width == 8 and kind in ("fh3", "fh4", "pdata")) or (
                parser.width == 4 and kind == "x86"
            ):
                _frame(parser, kind, root, parse_address(item["start"]) if item.get("start") else None, add)
            else:
                raise InvalidLayout("Unsupported metadata kind for this architecture")
        last = 0
        for ea, (role, body, count, owner) in sorted(regions.items()):
            operation_progress(ea)
            typ = _record(body, count)
            size = typ.get_size()
            total += size
            if ea < last or not size or total > 1048576 or read_bytes(ea, size) is None:
                raise InvalidLayout(f"Overlapping, oversized or unavailable range at {ea:#x}")
            last = ea + size
            row = dict(addr=hex(ea), kind=role, count=count, size=size)
            result["rows"].append(row)
            if owner:
                row["class_name"] = owner
            reason = _blocked(ea, last)
            if reason:
                row["protected"] = reason
            if reason in ("partial item", "code"):
                continue
            if materialize and not reason:
                row["record"] = str(typ)
            if ida_bytes.has_user_name(ida_bytes.get_flags(ea)):
                row["existing_name"] = ida_name.get_ea_name(ea)
            else:
                suffix = re.sub("[^A-Za-z0-9_]", "_", owner)[:64] + "_" if owner else ""
                row["label"] = (
                    f"Mcp_{role}_{suffix}{ea - image:X}" if ea >= image else f"Mcp_{role}_{suffix}EA_{ea:X}"
                )
            if "label" in row or "record" in row:
                edits.append((ea, row, typ))
    except InvalidLayout as exc:
        return dict(result, reason=str(exc))
    if preview or not edits:
        return result

    def apply():
        for ea, row, typ in edits:
            operation_progress(ea)
            if "record" in row:
                actual = ti.tinfo_t()
                if (
                    not ti.apply_tinfo(ea, typ, ti.TINFO_DEFINITE)
                    or ida_bytes.get_item_size(ea) != row["size"]
                    or not ida_nalt.get_tinfo(actual, ea)
                    or not actual.equals_to(typ)
                ):
                    raise IDAError(f"Metadata type verification failed at {ea:#x}")
            if "label" in row:
                label = row["label"]
                if (
                    not ida_name.set_name(ea, label, ida_name.SN_NOWARN | ida_name.SN_CHECK)
                    or ida_name.get_ea_name(ea) != label
                ):
                    raise IDAError(f"Metadata label conflict at {ea:#x}")

    return _undoable(result, apply)
