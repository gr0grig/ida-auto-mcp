"""Layout inference and evidence from boundaries, references and typed uses."""

from collections import defaultdict
import re
from typing import Annotated, NotRequired, TypedDict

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
        run = None
        while cursor < hi:
            end = min(hi, cursor + 65536)
            body = ida_bytes.get_bytes(cursor, end - cursor)
            if not body:
                run = None
            else:
                for m in re.finditer(rb"\xcc+|[^\xcc]+", body):
                    if body[m.start()] == 0xCC:
                        if run is None:
                            run = cursor + m.start()
                    elif run is not None:
                        # An immediate such as mov eax, 0xCCCCCCCC is not a trap run.
                        stop = cursor + m.start()
                        head = ida_bytes.get_item_head(run)
                        if head < run and ida_bytes.is_code(ida_bytes.get_flags(head)):
                            run = ida_bytes.get_item_end(head)
                        if run > lo and stop - run >= 2:
                            yield (
                                run,
                                f"Run of {stop - run} INT3 bytes before {stop:#x} inside a function chunk",
                            )
                        run = None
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
            # IDA may render the two-byte x86 NOP as xchg ax, ax.
            if x86 and data[index] == 0x66 and pos + index + 2 <= end:
                pair = data[index:index + 2]
                if len(pair) < 2:
                    pair = ida_bytes.get_bytes(pos + index, 2)
                if pair == b"\x66\x90":
                    index += 2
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
    import ida_nalt
    if ida_ida.inf_get_procname() != "metapc":
        return
    seg = ida_segment.getseg(start)
    if not seg:
        return
    lo = max(seg.start_ea, start - 2)
    raw = ida_bytes.get_bytes(lo, min(seg.end_ea, end + 1) - lo)
    if not raw:
        return
    padded = {lo+m.start() for m in re.finditer(rb"(?:(?<=[\x90\xcc][\x90\xcc])|(?<=\xc3)|(?<=\0\0))[^\x00\xff\xcc\x90]", raw)}
    for ea in sorted(padded | set(range((start+15)&~15,end,16))):
        aligned_only = ea not in padded
        if aligned_only:
            # Require a stack argument load, a plausible complete body and
            # anonymous byte storage. Never start within a typed data item.
            head = ida_bytes.get_item_head(ea)
            flags = ida_bytes.get_flags(head)
            if (not ida_bytes.is_byte(flags) or ida_bytes.has_user_name(flags) or ida_nalt.has_ti(head)
                    or ida_bytes.is_strlit(flags)
                    or not re.match(rb"(?:[\x40-\x4f])?\x8b[\x44\x4c\x54\x5c\x64\x6c\x74\x7c]\x24[\x04-\x7f]", raw[ea-lo:])):
                continue
        if not start <= ea < end:
            continue
        if raw[ea-lo-1] == 0 and ea % 4:
            continue
        pos = ea
        for i in range(32):
            ins = ida_ua.insn_t()
            if (
                pos >= seg.end_ea
                or ida_funcs.get_fchunk(pos)
                or ida_bytes.is_code(ida_bytes.get_flags(ida_bytes.get_item_head(pos)))
                or not ida_ua.decode_insn(ins, pos)
                or pos + ins.size > seg.end_ea
            ):
                break
            pos += ins.size
            if ins.get_canon_mnem() in ("ret", "retn"):
                if i and (not aligned_only or (i>=2 and pos<=ida_bytes.get_item_end(head))):
                    yield ea, pos
                break
            if ins.get_canon_mnem() in ("int", "int3", "hlt", "ud2") or ins.get_canon_feature() & (
                ida_idp.CF_STOP | ida_idp.CF_JUMP
            ):
                break


def _access(expr):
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
            access = _access(e)
            if not access or access[0] != root:
                continue
            offset = access[1]
            parent = parents.get(e.index)
            role = workflow._access_role(e, parent)
            buckets[offset].append(
                dict(
                    function=hex(cf.entry_ea),
                    ea=workflow._anchor(e, parents),
                    width=e.type.get_size(),
                    ty=str(e.type),
                    expression=_text(e, cf),
                    access=role,
                    write=role in ("write", "read_write"),
                )
            )
    fields, conflicts, metrics = [], [], []
    last = 0
    for offset, uses in sorted(buckets.items()):
        choices = {(u["width"], u["ty"]) for u in uses}
        metrics.append(
            dict(
                offset=offset,
                count=len(uses),
                reads=sum(r["access"] in ("read", "read_write", "call") for r in uses),
                writes=sum(r["write"] for r in uses),
                address_taken=sum(r["access"] == "address" for r in uses),
                examples=uses[:6],
            )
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


class ArgumentRemoval(TypedDict):
    addr: Annotated[str, "Function entry with a reviewed signature"]
    indices: Annotated[list[int], "Nonempty list of zero-based argument indices"]


@tool
@idasync
def remove_unused_arguments(
    items: Annotated[list[ArgumentRemoval], "List of addr and explicit zero-based indices for each reviewed signature"],
    preview: bool = True,
    trust_callee_types: Annotated[bool, "On x64 follow explicit fixed callee and call operand prototypes. Unresolved calls remain uncertain."] = False,
    interprocedural: Annotated[bool, "Trace x64 RCX/RDX/R8/R9 through direct calls and tail jumps. An explicit fixed prototype at a verified import slot can exclude an input. Other indirect calls stop the proof."] = False,
) -> dict:
    """Remove confirmed unused x86/x64 register arguments only after checking paths for reads, calls and partial writes. Preserve remaining physical argument locations. Reject variadic, hidden, shifting and conflicting arguments. A single undo point protects the batch."""
    import ida_nalt
    import ida_typeinf as ti
    from .recovery_evidence import located, machine
    from .api_formats import _undoable

    if not 1 <= len(items) <= 100:
        raise IDAError("Expected 1..100 functions")
    for index, item in enumerate(items):
        if not isinstance(item, dict) or type(item.get("addr")) not in (str, int) or not str(item["addr"]).strip():
            raise IDAError(f"items[{index}].addr must identify a function entry")
        indices = item.get("indices")
        if not isinstance(indices, list) or not indices or any(type(i) is not int or i < 0 for i in indices):
            raise IDAError(f"items[{index}].indices must be a nonempty array of zero-based integers")
    plan = {}
    rows = []
    tracer = None
    if interprocedural:
        from .callee_inputs import InputTrace
        tracer = InputTrace()

    def propose(item, retry=False):
        ea = parse_address(item["addr"])
        func = ida_funcs.get_func(ea)
        typ = ti.tinfo_t()
        if (
            not func
            or func.start_ea != ea
            or (not retry and ea in plan)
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
        evidence = machine(func, args, trust_callee_types=trust_callee_types, planned=plan)["liveness"]
        if tracer is not None:
            for index, result in enumerate(evidence):
                if result["index"] in remove:
                    evidence[index] = tracer.check(func, args, result)
        row = dict(addr=hex(ea), before=typ._print("f", ti.PRTYPE_SEMI), liveness=evidence)

        plan[ea] = None
        if not remove <= {r["index"] for r in evidence if r["removable"]}:
            row["reason"] = "No complete overwrite proof or protected argument"
            return row
        args.clear()
        kept = [a for i, a in enumerate(old) if i not in remove]
        for arg in kept:
            args.push_back(arg)
        wanted = ti.tinfo_t()
        if not wanted.create_func(args):
            row["reason"] = "Unsupported function signature"
            return row
        check = located(wanted)
        if (
            check is None
            or len(check) != len(kept)
            or any(
                x.argloc.compare(y.argloc) != 0 or not x.type.equals_to(y.type) for x, y in zip(kept, check)
            )
        ):
            row["reason"] = "Remaining argument locations would change"
            return row
        plan[ea] = wanted
        row["proposed"] = wanted._print("f", ti.PRTYPE_SEMI)
        return row

    for item in items:
        rows.append(propose(item))
    # Solve acyclic chains to a fixed point. Only a verified target in
    # this atomic batch can change the input set of a direct call.
    if trust_callee_types:
        while any(t is not None for t in plan.values()):
            progress = False
            for i, item in enumerate(items):
                ea = parse_address(item["addr"])
                if plan[ea] is None:
                    rows[i] = propose(item, retry=True)
                    progress |= plan[ea] is not None
            if not progress:
                break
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


def _layout(typ):
    return [(v.name, v.offset, v.size, v.type._print("member", 0), v.cmt or "") for v in typ.iter_udt()]


def preserve_class(text, language, check):
    """Retain detached copies of companion tables across a class redeclaration."""
    import ida_typeinf as ti
    from . import api_types
    from .api_formats import _undoable

    tables = {}
    for name in re.findall(r"\b(?:struct|class)\s+__cppobj\s+([\w$]+)(?=\s*[:{])", text):
        for suffix in ("_vtbl", "_vftable", "_vtable", "_vtbl_t"):
            key = name + suffix
            current = ti.tinfo_t()
            if key in tables or not current.get_named_type(key):
                continue
            saved = ti.tinfo_t()
            members = ti.udt_type_data_t()
            if (
                not current.is_udt()
                or not current.get_udt_details(members)
                or not saved.create_udt(members, current.get_realtype())
                or current.get_size() != saved.get_size()
                or _layout(current) != _layout(saved)
            ):
                raise IDAError(f"Cannot preserve {key} unambiguously")
            tables[key] = (saved, _layout(current), current.get_size())
    if not tables:
        raise IDAError("Expected an existing companion vtable and an explicit __cppobj definition")
    result = dict(decl=text, preserved=list(tables), restored=[])

    def apply():
        parsed = api_types._parse_declarations([text], language, check, True, False)[0]
        if not parsed.get("ok"):
            raise IDAError(parsed.get("error", "Class definition rejected"))
        for key, (saved, layout, size) in tables.items():
            current = ti.tinfo_t()
            if not (
                current.get_named_type(key)
                and current.is_udt()
                and current.get_size() == size
                and _layout(current) == layout
            ):
                if saved.set_named_type(None, key, ti.NTF_REPLACE) != ti.TERR_OK:
                    raise IDAError(f"Cannot restore {key}")
                result["restored"].append(key)
        for key, (_, layout, size) in tables.items():
            current = ti.tinfo_t()
            if not (
                current.get_named_type(key)
                and current.is_udt()
                and current.get_size() == size
                and _layout(current) == layout
            ):
                raise IDAError(f"Verification failed for {key}")
        if check:
            result["layout"] = api_types._verify_layout(check)
            if result["layout"]["mismatches"]:
                raise IDAError("Layout changed when restoring a companion table")

    out = _undoable(result, apply)
    out["ok"] = out["applied"]
    if not out["ok"]:
        out["error"] = out.get("reason", "Restoration failed")
    return out


def _method_name(name):
    import ida_name

    pretty = ida_name.demangle_name(name, ida_name.MNG_SHORT_FORM) or name
    return pretty.partition("(")[0].split("::")[-1].strip().split(" ")[-1]


def _receiver_method_matches(target, implementation, field):
    """Only treat ReceiverMethod as method when the prototype confirms Receiver."""
    import ida_nalt
    import ida_typeinf

    if not field or not implementation.endswith(field[0].upper() + field[1:]):
        return False
    function = ida_typeinf.tinfo_t()
    args = ida_typeinf.func_type_data_t()
    if not ida_nalt.get_tinfo(function, target) or not function.get_func_details(args) or not len(args):
        return False
    receiver = args[0].type
    if not receiver.is_ptr():
        return False
    obj = receiver.get_pointed_object()
    return obj.is_udt() and obj.get_type_name() == implementation[:-len(field)]


class VtableAudit(TypedDict):
    name: Annotated[str, "Existing table structure type name"]
    base: NotRequired[str]
    addr: NotRequired[str]
    expected: NotRequired[dict[str, str]]


@tool
@idasync
def audit_vtables(
    tables: Annotated[
        list[VtableAudit],
        "Rows with name (table type), optional base (reference table type), addr (first slot) and expected (byte offset to method name)",
    ],
    timeout_sec: Annotated[int, "IDA execution budget in seconds (1..900)"] = 120,
) -> dict:
    """Identify stale or generated virtual slot names by comparing table members with a base, an explicit map and named implementations. Each finding includes table_index and the supplied table address if available. Receiver-qualified implementation names can match existing slots. Conflicting evidence stays a review candidate. Read-only."""
    import ida_name
    from .utils import get_type_by_name
    from .api_decomp_scan import AUTO_FN

    if not 1 <= len(tables) <= 100:
        raise IDAError("Select 1..100 table types")
    rows = []
    for index, spec in enumerate(tables):
        operation_progress(table_index=index, total_tables=len(tables))
        prefix = f"tables[{index}]"
        if not isinstance(spec, dict) or not isinstance(spec.get("name"), str) or not spec["name"].strip():
            raise IDAError(f"{prefix}.name must be a table structure type name")
        if "base" in spec and not isinstance(spec["base"], str):
            raise IDAError(f"{prefix}.base must be a structure type name")
        if "addr" in spec and type(spec["addr"]) not in (str, int):
            raise IDAError(f"{prefix}.addr must be a first slot address")
        hints_by_offset = spec.get("expected", {})
        if not isinstance(hints_by_offset, dict):
            raise IDAError(f"{prefix}.expected must map byte offsets to method names")
        expected = {}
        for key, value in hints_by_offset.items():
            try:
                offset = int(key, 0)
            except (TypeError, ValueError):
                raise IDAError(f"{prefix}.expected contains an invalid byte offset") from None
            if offset < 0 or offset in expected or not isinstance(value, str) or not value.strip():
                raise IDAError(f"{prefix}.expected requires distinct nonnegative offsets and method names")
            expected[offset] = value
        try:
            typ = get_type_by_name(spec["name"])
            base = get_type_by_name(spec["base"]) if spec.get("base") else None
            address = parse_address(spec["addr"]) if "addr" in spec else None
        except ValueError as exc:
            raise IDAError(f"{prefix}: {exc}") from exc
        if not typ.is_udt() or typ.is_union():
            raise IDAError("Expected a table structure")
        for member in typ.iter_udt():
            if not member.type.is_funcptr() or member.offset % 8:
                continue
            pos = member.offset // 8
            hints = {}
            if pos in expected:
                hints["expected"] = expected[pos]
            if base is not None:
                _, peer = base.get_udm_by_offset(member.offset)
                if peer and peer.offset == member.offset and peer.type.is_funcptr():
                    hints["base"] = peer.name
            if address is not None:
                raw = ida_bytes.get_bytes(address + pos, member.type.get_size())
                if raw:
                    target = int.from_bytes(raw, "big" if ida_ida.inf_is_be() else "little")
                    fn = ida_funcs.get_func(target)
                    if fn and fn.start_ea == target:
                        name = ida_name.get_ea_name(target)
                        if (
                            name
                            and not AUTO_FN.fullmatch(name)
                            and not ida_bytes.has_dummy_name(ida_bytes.get_flags(target))
                        ):
                            method = _method_name(name)
                            hints["implementation"] = (member.name if _receiver_method_matches(
                                target, method, member.name) else method)
            generated = bool(
                re.fullmatch(r"(?:field|slot|func|sub|method|nullsub)_?[0-9a-f]+", member.name, re.I)
            )
            candidates = set(hints.values())
            if generated or candidates - {member.name}:
                rows.append(
                    dict(
                        table=spec["name"],
                        table_index=index,
                        **({"addr": hex(address)} if address is not None else {}),
                        offset=pos,
                        current=member.name,
                        sources=hints,
                        generated=generated,
                        conflict=len(candidates) > 1,
                        suggested=next(iter(candidates)) if len(candidates) == 1 else None,
                    )
                )
    return dict(findings=rows, total=len(rows))


def flex_tokens(addr, switch_ea):
    from .api_decomp_scan import _bare, _number

    cf = workflow._tree(parse_address(addr))
    site = parse_address(switch_ea) if switch_ea else None
    switches = [i.cinsn for i in cf.treeitems if i.op == hx.cit_switch and (site is None or i.ea == site)]
    if len(switches) != 1:
        raise IDAError("Select exactly one rule dispatch with switch_ea")
    dispatch = switches[0]
    # Some decompilations share a return at the end of the enclosing block.
    returned = None
    for item in cf.treeitems:
        if item.op != hx.cit_block:
            continue
        block = item.cinsn.cblock
        for idx, statement in enumerate(block):
            if (
                statement.index == dispatch.index
                and idx + 1 < len(block)
                and block[idx + 1].op == hx.cit_return
            ):
                value = _bare(block[idx + 1].creturn.expr)
                if value.op == hx.cot_var:
                    returned = value.v.idx
    tokens = {}
    for arm in dispatch.cswitch.cases:
        stmts = list(arm.cblock) if arm.op == hx.cit_block else [arm]
        if not stmts:
            continue
        expr = None
        if stmts[-1].op == hx.cit_return:
            expr = stmts[-1].creturn.expr
        elif len(stmts) > 1 and stmts[-1].op == hx.cit_break and stmts[-2].op == hx.cit_expr:
            assignment = stmts[-2].cexpr
            if (
                assignment.op == hx.cot_asg
                and assignment.x.op == hx.cot_var
                and assignment.x.v.idx == returned
            ):
                expr = assignment.y
        if expr is None:
            continue
        token = _number(expr)
        if token is None:
            from .recovery_extended import emitted_value
            token = emitted_value(cf, expr, {})
        if token is None:
            continue
        # A conditional earlier return or goto can change the token.
        if any(s.op not in (hx.cit_expr, hx.cit_empty) for s in stmts[:-1]):
            continue
        for value in arm.values:
            tokens[int(value)] = dict(token=token, target=hex(arm.ea), expression=_text(expr, cf))
    return tokens


@tool
@idasync
def review_drafts(
    items: Annotated[list[dict], "1..100 current decomp_scan findings"],
    templates: Annotated[
        dict | None, "Optional replacement text per rule or category (stl, crt, funclet, library, other)"
    ] = None,
) -> dict:
    """Generate evidence-based review drafts after checking each live finding. Does not accept or hide findings. Check provenance and edit each note before sending reviewed items to review_batch."""
    from .api_reviews import _record_many

    if not 1 <= len(items) <= 100:
        raise IDAError("Expected 1..100 findings")
    verified = _record_many([dict(row, note="draft") for row in items], {}, persist=False)
    suggestions = []
    hints = {
        "stl": "Check template instantiation and element lifetime against the standard library source",
        "crt": "Verify the runtime helper signature and calling convention against the CRT source",
        "funclet": "Verify the parent function and matching unwind state and cleanup edge",
        "library": "Check the signature and source version of this library routine",
        "other": "Confirm the reported behavior against the instructions and callers",
    }
    for record in verified:
        finding = record["finding"]
        func = ida_funcs.get_func(int(finding["function"], 0)) if finding.get("function") else None
        name = ida_funcs.get_func_name(func.start_ea) if func else ""
        if re.search(r"std::|@std@@|^__gnu_cxx", name):
            category = "stl"
        elif re.search(r"funclet|unwindfunclet|\$unwind|\$catch|^__eh", name, re.I):
            category = "funclet"
        elif re.search(
            r"^_*(?:acrt|vcrt|crt|CxxFrameHandler|security_check_cookie|memcpy|memset|malloc|free|strlen)(?:\b|\d|_)",
            name,
            re.I,
        ):
            category = "crt"
        else:
            category = "library" if func and func.flags & ida_funcs.FUNC_LIB else "other"
        hint = (templates or {}).get(finding["rule"], (templates or {}).get(category, hints[category]))
        note = (
            f"{name or finding['ea']} ({finding['rule']} at {finding['ea']}). {finding['evidence']}. {hint}."
        )
        suggestions.append(
            dict(
                category=category,
                review_id=record["review_id"],
                item=dict(finding, related_addrs=record["related_addrs"], note=note),
            )
        )
    return dict(drafts=suggestions, saved=False)
