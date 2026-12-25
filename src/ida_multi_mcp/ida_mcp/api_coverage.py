"""Layout inference and evidence from boundaries, references and typed uses."""

from collections import defaultdict
import re
from typing import Annotated

import ida_bytes
import ida_funcs
import ida_hexrays as hx
import ida_ida
import ida_idaapi
import ida_idp
import ida_segment
import ida_ua
import idautils

from . import api_workflow as workflow
from .api_decomp_scan import _address, _text
from .rpc import tool
from .sync import IDAError, idasync, operation_progress
from .utils import local_id, parse_address

BAD = ida_idaapi.BADADDR


def interior_evidence(entry):
    """Report inbound data pointers and interior trap runs. Do not treat either as proof."""
    x86 = ida_ida.inf_get_procname() == "metapc"
    for lo, hi in idautils.Chunks(entry):
        for head in idautils.Heads(lo, hi):
            if head == entry or not ida_bytes.has_xref(ida_bytes.get_flags(head)):
                continue
            for src in idautils.DataRefsTo(head):
                if ida_bytes.is_data(ida_bytes.get_flags(src)):
                    yield head, f"Data reference from {src:#x} targets the interior of {entry:#x}"
                    break
        if not x86:
            continue
        cursor = lo
        tail = b""
        while cursor < hi:
            end = min(hi, cursor + 65536)
            body = ida_bytes.get_bytes(cursor, end - cursor)
            if body:
                data = tail + body
                for m in re.finditer(rb"\xcc{2,}(?=[^\xcc])", data):
                    ea = cursor - len(tail) + m.start()
                    if ea > lo and ida_bytes.get_byte(ea - 1) != 0xCC:
                        yield (
                            ea,
                            f"Run of {len(m[0])} INT3 bytes before {ea + len(m[0]):#x} inside a function chunk",
                        )
                tail = data[-len(data) + len(data.rstrip(b"\xcc")) :] if data.endswith(b"\xcc") else b""
            else:
                tail = b""
            cursor = end


def alignment_evidence(ea):
    length = ida_bytes.get_item_size(ea)
    end = ea + length
    pos = ea
    x86 = ida_ida.inf_get_procname() == "metapc"
    while pos < end:
        data = ida_bytes.get_bytes(pos, min(65536, end - pos))
        if not data:
            return None
        check = data.strip(b"\0\xff\x90\xcc" if x86 else b"\0\xff")
        if not check:
            pos += len(data)
            continue
        index = 0
        while index < len(data):
            if data[index] in (0, 255) or (x86 and data[index] in (0x90, 0xCC)):
                index += 1
                continue
            ins = ida_ua.insn_t()
            if (
                x86
                and ida_ua.decode_insn(ins, pos + index)
                and ins.get_canon_mnem() == "nop"
                and pos + index + ins.size <= end
            ):
                index += ins.size
                continue
            return f"Alignment of {length} bytes contains non-padding bytes at {pos + index:#x}: {data[index : index + 16].hex()}"
        pos += index
    return None


def leaf_entries(start, end):
    if ida_ida.inf_get_procname() != "metapc":
        return
    seg = ida_segment.getseg(start)
    if not seg:
        return
    lo = max(seg.start_ea, start - 2)
    raw = ida_bytes.get_bytes(lo, min(seg.end_ea, end + 1) - lo)
    if not raw:
        return
    for m in re.finditer(rb"(?<=[\x90\xcc][\x90\xcc])[^\x00\xff\xcc\x90]", raw):
        ea = lo + m.start()
        if not start <= ea < end:
            continue
        pos = ea
        for i in range(32):
            ins = ida_ua.insn_t()
            if (
                pos >= seg.end_ea
                or ida_funcs.get_fchunk(pos)
                or ida_bytes.is_code(ida_bytes.get_flags(pos))
                or not ida_ua.decode_insn(ins, pos)
                or pos + ins.size > seg.end_ea
            ):
                break
            pos += ins.size
            if ins.get_canon_mnem() in ("ret", "retn"):
                if i:
                    yield ea, pos
                break
            if ins.get_canon_mnem() in ("int", "int3", "hlt", "ud2") or ins.get_canon_feature() & (
                ida_idp.CF_STOP | ida_idp.CF_JUMP
            ):
                break


def _access(cf, expr):
    if expr.op in (hx.cot_ptr, hx.cot_idx):
        p = _address(expr.x if expr.op == hx.cot_ptr else expr)
        if p:
            return p[:2]
    if expr.op in (hx.cot_memref, hx.cot_memptr):
        member = workflow._member(expr)
        p = _address(expr.x)
        if p and member:
            return p[0], p[1] + member[2]


@tool
@idasync
def infer_record(
    name: str,
    sources: Annotated[
        list[dict],
        "Each row selects addr plus one of argument (zero based), local (name or local_id), global_addr",
    ],
    size: int = 0,
    names: Annotated[dict | None, "Optional byte offset to member name mapping"] = None,
    preview: bool = True,
) -> dict:
    """Infer a new record from fixed ctree accesses across one or more functions. Count reads and writes per field. Expose ambiguous widths, overlaps and negative offsets instead of guessing. Preview a packed declaration before applying. No source binding is changed."""
    if not 1 <= len(sources) <= 100:
        raise IDAError("Expected 1..100 explicit roots")
    labels = {int(k, 0): v for k, v in (names or {}).items()}
    buckets = defaultdict(list)
    for source in sources:
        ea = parse_address(source["addr"])
        operation_progress(ea)
        cf = workflow._tree(ea)
        if len(set(source) & {"argument", "local", "global_addr"}) != 1:
            raise IDAError("Select exactly one root")
        if "argument" in source:
            index = source["argument"]
            if type(index) is not int or not 0 <= index < len(cf.argidx):
                raise IDAError("Unknown argument")
            root = "local", cf.argidx[index]
        elif "local" in source:
            matches = [
                i
                for i, v in enumerate(cf.get_lvars())
                if source["local"] in (v.name, local_id(cf.entry_ea, v))
            ]
            if len(matches) != 1:
                raise IDAError("Expected one current local")
            root = "local", matches[0]
        else:
            root = "global", parse_address(source["global_addr"])
        parents = workflow._parents(cf)
        for item in cf.treeitems:
            if not item.is_expr():
                continue
            e = item.cexpr
            access = _access(cf, e)
            if not access or access[0] != root:
                continue
            offset = access[1]
            parent = parents.get(e.index)
            write = bool(parent is not None and hx.is_assignment(parent.op) and parent.x.index == e.index)
            buckets[offset].append(
                dict(
                    function=hex(cf.entry_ea),
                    ea=workflow._anchor(e, parents),
                    width=e.type.get_size(),
                    ty=str(e.type),
                    expression=_text(e, cf),
                    write=write,
                )
            )
    fields, conflicts, metrics = [], [], []
    last = 0
    for offset, uses in sorted(buckets.items()):
        choices = {(u["width"], u["ty"]) for u in uses}
        metrics.append(
            dict(offset=offset, count=len(uses), writes=sum(r["write"] for r in uses), examples=uses[:6])
        )
        if len(choices) != 1 or offset < last or not 0 < uses[0]["width"] <= 1048576:
            conflicts.append(dict(offset=offset, choices=sorted(choices), previous_end=last))
            continue
        width, typ = next(iter(choices))
        fields.append(dict(offset=offset, name=labels.get(offset, f"field_{offset:X}"), ty=typ))
        last = offset + width
    result = dict(fields=fields, accesses=metrics, conflicts=conflicts, applied=False)
    if fields and not conflicts:
        result.update(workflow.build_struct.__wrapped__(name, fields, size, preview))
    return result


def export_path(filename, suffix):
    import os
    from pathlib import Path

    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,100}" + re.escape(suffix), filename):
        raise IDAError(f"Expected a simple filename ending in {suffix}")
    root = Path(os.environ.get("IDA_AUTO_MCP_EXPORT_DIR") or Path.home() / ".ida-auto-mcp" / "exports")
    if not root.is_absolute() or root.drive.startswith("\\\\"):
        raise IDAError("Select an absolute local export directory")
    root.mkdir(exist_ok=True, parents=True)
    file = root / filename
    if file.is_symlink() or file.resolve().parent != root.resolve():
        raise IDAError("Unexpected export path")
    return file


def dump_items(first, last, count, refs, include_code, filename):
    import json
    from contextlib import contextmanager

    @contextmanager
    def output():
        if target.exists():
            raise IDAError("Export exists. Choose another filename")
        handle = target.open("x", encoding="utf-8")
        try:
            with handle:
                yield handle
        except BaseException:
            target.unlink(missing_ok=True)
            raise

    target = export_path(filename, ".jsonl")
    total = 0
    with output() as stream:
        while first < last:
            operation_progress(first)
            page = workflow.data_items.__wrapped__(hex(first), hex(last), count, refs, include_code)
            for item in page["items"]:
                stream.write(json.dumps(item, ensure_ascii=False) + "\n")
            total += len(page["items"])
            if not page["next_start"]:
                break
            first = int(page["next_start"], 0)
    return dict(path=str(target), exported=total, next_start=None)


def matcher(fields):
    """Compile explicit byte constraints once per scan."""
    if not fields or len(fields) > 64:
        raise IDAError("Expected 1..64 constraints")
    endian = "big" if ida_ida.inf_is_be() else "little"
    size = 0
    for f in fields:
        if (
            set(f)
            - {
                "offset",
                "width",
                "kind",
                "min",
                "max",
                "equals",
                "length_at",
                "length_width",
                "signed",
                "terminated",
            }
            or type(f.get("offset")) is not int
            or f["offset"] < 0
            or f.get("width") not in (1, 2, 4, 8)
            or f.get("kind", "number") not in ("number", "pointer", "function", "string", "rva")
        ):
            raise IDAError("Expected byte offset, width and number, pointer, function, rva or string kind")
        if f.get("kind", "number") == "number" and not set(f) & {"equals", "min", "max"}:
            raise IDAError("Numeric fields need a min, max or equals constraint")
        if f.get("kind") == "string":
            if (
                type(f.get("length_at")) is not int
                or f["length_at"] < 0
                or f.get("length_width", 4) not in (1, 2, 4, 8)
            ):
                raise IDAError("String requires length_at and optional length_width")
            size = max(size, f["length_at"] + f.get("length_width", 4))
        size = max(size, f["offset"] + f["width"])

    def row(ea):
        import ida_nalt

        raw = ida_bytes.get_bytes(ea, size)
        if not raw or len(raw) != size:
            return
        values = []
        for f in fields:
            start = f["offset"]
            v = int.from_bytes(raw[start : start + f["width"]], endian, signed=f.get("signed", False))
            if not f.get("min", v) <= v <= f.get("max", v) or f.get("equals", v) != v:
                return
            kind = f.get("kind", "number")
            if kind == "rva":
                v += ida_nalt.get_imagebase()
            if kind != "number" and not ida_bytes.is_mapped(v):
                return
            if kind == "function":
                fn = ida_funcs.get_func(v)
                if not fn or fn.start_ea != v:
                    return
            if kind == "string":
                off = f["length_at"]
                n = int.from_bytes(raw[off : off + f.get("length_width", 4)], endian)
                if not 0 < n <= 65536:
                    return
                buf = ida_bytes.get_bytes(v, n)
                if (
                    not buf
                    or len(buf) != n
                    or b"\0" in buf
                    or (
                        f.get("terminated", True)
                        and (not ida_bytes.is_loaded(v + n) or ida_bytes.get_byte(v + n) != 0)
                    )
                ):
                    return
                try:
                    if not buf.decode("utf-8").isprintable():
                        return
                except UnicodeDecodeError:
                    return
            values.append(v if kind == "number" else hex(v))
        return dict(values=values)

    return size, row


@tool
@idasync
def remove_unused_arguments(
    items: Annotated[list[dict], "List of addr and explicit zero-based indices for each reviewed signature"],
    preview: bool = True,
) -> dict:
    """Remove confirmed unused x86/x64 register arguments only after checking paths for reads, calls and partial writes. Preserve remaining physical argument locations. Reject variadic, hidden, shifting and conflicting arguments. A single undo point protects the batch."""
    import ida_nalt
    import ida_typeinf as ti
    from .recovery_evidence import located, machine
    from .api_formats import _undoable

    if not 1 <= len(items) <= 100:
        raise IDAError("Expected 1..100 functions")
    plan = {}
    rows = []
    for item in items:
        ea = parse_address(item["addr"])
        func = ida_funcs.get_func(ea)
        typ = ti.tinfo_t()
        if (
            not func
            or func.start_ea != ea
            or ea in plan
            or not ida_nalt.get_tinfo(typ, ea)
            or not typ.is_func()
            or typ.is_vararg_cc()
        ):
            raise IDAError("Select distinct entries with explicit non-variadic signatures")
        args, old = located(typ), located(typ)
        if args is None:
            raise IDAError("Cannot resolve argument locations")
        remove = set(item["indices"])
        if not remove or any(type(i) is not int or not 0 <= i < len(args) for i in remove):
            raise IDAError("Expected valid argument indices")
        evidence = machine(func, args)["liveness"]
        row = dict(addr=hex(ea), before=typ._print("f", ti.PRTYPE_SEMI), liveness=evidence)
        rows.append(row)
        plan[ea] = None
        if not remove <= {r["index"] for r in evidence if r["removable"]}:
            row["reason"] = "No complete overwrite proof or protected argument"
            continue
        args.clear()
        kept = [a for i, a in enumerate(old) if i not in remove]
        for arg in kept:
            args.push_back(arg)
        wanted = ti.tinfo_t()
        if not wanted.create_func(args):
            row["reason"] = "Unsupported function signature"
            continue
        check = located(wanted)
        if (
            check is None
            or len(check) != len(kept)
            or any(
                x.argloc.compare(y.argloc) != 0 or not x.type.equals_to(y.type) for x, y in zip(kept, check)
            )
        ):
            row["reason"] = "Remaining argument locations would change"
            continue
        plan[ea] = wanted
        row["proposed"] = wanted._print("f", ti.PRTYPE_SEMI)
    result = dict(rows=rows, preview=preview, applied=False)
    if preview or any(t is None for t in plan.values()):
        return result

    def apply():
        for ea, typ in plan.items():
            operation_progress(ea)
            if workflow._install_prototype(ea, typ, False, True)["status"] != "applied":
                raise IDAError(f"Prototype verification failed at {ea:#x}")
            hx.mark_cfunc_dirty(ea)
            fresh = workflow._tree(ea)
            if len(fresh.argidx) != len(located(typ)):
                raise IDAError(
                    f"Effective argument count mismatch at {ea:#x}: {fresh.type}, {len(fresh.argidx)} vs {typ}"
                )

    return _undoable(result, apply)
