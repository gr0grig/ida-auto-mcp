"""Read and verify annotated offsets on an individual disassembly operand."""
from typing import Annotated

import ida_auto
import ida_bytes
import re
import ida_nalt
import ida_offset
import ida_segment
import ida_typeinf
import ida_ua
import idautils
import idc

from . import compat
from .rpc import tool
from .sync import IDAError, idasync
from .utils import parse_address


def _describe(ea, op):
    result = {"operand": op, "expression": idc.print_operand(ea, op),
              "references": [hex(x) for x in idautils.DataRefsFrom(ea)]}
    ri = ida_nalt.refinfo_t()
    flags = ida_bytes.get_flags(ea)
    if ida_bytes.is_off(flags, op) and ida_nalt.get_refinfo(ri, ea, op):
        result.update(target=hex(ri.target), base=hex(ri.base), delta=ri.tdelta)
    if ida_bytes.is_stroff(flags, op):
        ids, delta = compat.SDK.stroff_path(ida_bytes, ea, op)
        result.update(path_ids=[hex(t) for t in ids], delta=delta)
    return result


def _restore_format(ins, operand):
    ea = ins.ea
    flags = ida_bytes.get_flags(ea)
    if ida_bytes.is_off(flags, operand):
        old = ida_nalt.refinfo_t()
        if ida_nalt.get_refinfo(old, ea, operand):
            return lambda: ida_offset.op_offset_ex(ea, operand, old)
    elif ida_bytes.is_stroff(flags, operand):
        path, delta = compat.SDK.stroff_path(ida_bytes, ea, operand)
        return lambda: ida_bytes.op_stroff(ins, operand, list(path), delta)
    elif not ida_bytes.is_defarg(flags, operand):
        return lambda: ida_bytes.clr_op_type(ea, operand)
    else:
        for kind in ("hex", "dec", "bin", "oct", "char", "num"):
            flag = getattr(ida_bytes, kind + "_flag")()
            if ida_bytes.is_flag_for_operand(flags, (flag >> ida_bytes.get_operand_type_shift(0)) & 15, operand):
                return lambda: ida_bytes.set_op_type(ea, flag, operand)
    raise IDAError("This operand format cannot be restored by this operation")


def _member_path(type_name, members):
    tif = ida_typeinf.tinfo_t()
    if not tif.get_named_type(type_name) or not tif.is_udt():
        raise IDAError("Expected a named structure or union")
    path = [tif.get_tid()]
    total = 0
    for selector in members:
        match = re.fullmatch(r"([^\[\]]+)((?:\[-?\d+\])*)", selector)
        if not match:
            raise IDAError(f"Invalid member path component {selector!r}")
        name, indexes = match.groups()
        index, member = compat.tinfo_get_udm(tif, name)
        if index < 0 or member is None or member.offset % 8:
            raise IDAError(f"Unknown or non-byte-aligned member {name}")
        if tif.is_union():
            path.append(tif.get_udm_tid(index))
        total += member.offset // 8
        tif = ida_typeinf.tinfo_t(member.type)
        for subscript in re.findall(r"\[(-?\d+)\]", indexes):
            array = ida_typeinf.array_type_data_t()
            if not tif.get_array_details(array):
                raise IDAError(f"Cannot subscript a non-array in {selector}")
            element = int(subscript) - array.base
            if not 0 <= element < array.nelems:
                raise IDAError(f"Array index out of bounds in {selector}")
            tif = ida_typeinf.tinfo_t(array.elem_type)
            total += element * tif.get_size()
    return path, total, name


def _enum_operands(enum_name, rows, action):
    from .api_formats import _undoable

    if action not in ("preview", "apply") or not isinstance(rows, list) or not 1 <= len(rows) <= 100:
        raise IDAError("Use preview or apply with 1..100 enum_items")
    tif = ida_typeinf.tinfo_t()
    if not enum_name or not tif.get_named_type(enum_name) or not tif.is_enum() or tif.is_bitmask_enum():
        raise IDAError("Expected a named non-bitmask enum")
    tid = tif.get_tid()
    plan, seen, members, expected_refs = [], set(), {}, {}
    for i, row in enumerate(rows):
        if not isinstance(row, dict) or set(row) != {"addr", "operand", "member"}:
            raise IDAError(f"Item {i} requires exactly addr, operand and member")
        label, op = row["member"], row["operand"]
        if not isinstance(label, str) or not label.strip() or type(row["addr"]) not in (str, int):
            raise IDAError(f"Invalid member or address in item {i}")
        ea = parse_address(row["addr"])
        ins = ida_ua.insn_t()
        flags = ida_bytes.get_flags(ea)
        if (type(op) is not int or not 0 <= op < len(ins.ops) or not ida_bytes.is_code(flags)
                or not ida_ua.decode_insn(ins, ea) or ins.ops[op].type != ida_ua.o_imm):
            raise IDAError(f"Expected an immediate at an instruction head in item {i}")
        if (ea, op) in seen:
            raise IDAError(f"Duplicate operand in item {i}")
        seen.add((ea, op))
        if label not in members:
            idx, edm = compat.SDK.enum_member(tif, label)
            if idx < 0 or not edm or edm.name != label:
                raise IDAError(f"Unknown enum member in item {i}")
            serial = next((s for s in range(256)
                           if tif.get_edm_by_value(edm.value, ida_typeinf.DEFMASK64, s)[0] == idx), None)
            if serial is None:
                raise IDAError(f"Missing member serial in item {i}")
            members[label] = edm.value, serial, idx
        value, serial, _ = members[label]
        actual = idc.get_operand_value(ea, op)
        if actual != value:
            raise IDAError(f"Item {i} immediate {actual:#x} differs from {label} ({value:#x})")
        before = _describe(ea, op)
        if ida_bytes.is_off(flags, op) or ida_bytes.is_stroff(flags, op) or idc.get_forced_operand(ea, op):
            raise IDAError(f"Item {i} has a reference or forced operand")
        if ida_bytes.is_enum(flags, op) and before["expression"] != label:
            raise IDAError(f"Item {i} already has another enum annotation")
        expected_refs.setdefault(ea, set(before["references"])).add(hex(tif.get_edm_tid(members[label][2])))
        plan.append((ea, op, label, serial, before))

    result = dict(enum_name=enum_name, count=len(plan))
    if action == "preview":
        return dict(result, applied=False, rows=[dict(addr=hex(ea), operand=op,
                    before=old["expression"], member=label) for ea, op, label, _, old in plan])

    def apply():
        for ea, op, label, serial, _ in plan:
            if not ida_bytes.op_enum(ea, op, tid, serial):
                raise IDAError(f"IDA rejected {label} at {ea:#x}")
        if not ida_auto.auto_wait():
            raise IDAError("Autoanalysis interrupted")
        for ea, op, label, _, old in plan:
            after = _describe(ea, op)
            if (not ida_bytes.is_enum(ida_bytes.get_flags(ea), op)
                    or not re.search(r"\b" + re.escape(label) + r"\b", after["expression"])
                    or set(after["references"]) != expected_refs[ea]):
                raise IDAError(f"Failed to verify {label} or references at {ea:#x}")

    outcome = _undoable(result, apply)
    if not outcome["applied"] and any(_describe(ea, op) != old for ea, op, _, _, old in plan):
        raise IDAError("Rollback verification failed. Inspect the affected operands.")
    return outcome


def _rva_targets(raw, base, valid):
    if not raw or len(raw) % 4 or len(raw) > 1024:
        raise IDAError("Expected 1..256 complete image-relative DWORDs")
    targets = []
    for pos in range(0, len(raw), 4):
        rva = int.from_bytes(raw[pos:pos + 4], "little")
        if not rva or not valid(base + rva):
            raise IDAError(f"Invalid image-relative destination at index {pos // 4}")
        targets.append(base + rva)
    return targets


def _rva_format_diff(ea, base, fmt):
    """Report only fields that prevent an exact, idempotent RVA conversion."""
    if not ida_bytes.is_off(ida_bytes.get_flags(ea), 0):
        return {"offset": False}
    ri = ida_nalt.refinfo_t()
    if not ida_nalt.get_refinfo(ri, ea, 0):
        return {"refinfo": False}
    diff = {}
    if ri.flags != fmt:
        diff["flags"] = [hex(ri.flags), hex(fmt)]
    if ri.base != base:
        diff["base"] = [hex(ri.base), hex(base)]
    if ri.target != idc.BADADDR:
        diff["target"] = [hex(ri.target), None]
    if ri.tdelta:
        diff["delta"] = [ri.tdelta, 0]
    return diff


def _rva_array(ea, entry, apply):
    import ida_funcs
    import ida_ida
    from .api_formats import _undoable

    flags = ida_bytes.get_flags(ea)
    size = ida_bytes.get_item_size(ea)
    if (ida_ida.inf_is_be() or not ida_bytes.is_head(flags) or not ida_bytes.is_dword(flags)
            or not 4 <= size <= 1024 or size % 4):
        raise IDAError("Expected a complete little-endian DWORD data item of 1..256 elements")
    func = ida_funcs.get_func(entry)
    if not func or func.start_ea != entry:
        raise IDAError("Expected the destination function entry as target")

    def valid(addr):
        return (0 <= addr < idc.BADADDR and ida_bytes.is_code(ida_bytes.get_flags(addr))
                and compat.function_contains(func, addr))

    def metadata():
        return (ida_bytes.get_item_size(ea), ida_bytes.get_bytes(ea, size), idc.get_type(ea),
                idc.get_name(ea), idc.get_cmt(ea, 0), idc.get_cmt(ea, 1))

    before = metadata()
    base = ida_nalt.get_imagebase()
    if not before[1] or len(before[1]) != size:
        raise IDAError("Incomplete RVA item")
    targets = _rva_targets(before[1], base, valid)
    expected = set(targets)
    fmt = ida_nalt.REF_OFF32 | ida_nalt.REFINFO_RVAOFF | ida_nalt.REFINFO_NOBASE

    actual = set(idautils.DataRefsFrom(ea))
    diff = _rva_format_diff(ea, base, fmt)
    same = not diff and actual == expected
    result = dict(addr=hex(ea), function=hex(entry), base=hex(base), count=len(targets),
                  already_formatted=same, applied=False)
    if not same and (ida_bytes.is_defarg(flags, 0) or ida_bytes.is_off(flags, 0) or actual):
        if apply:
            raise IDAError("Existing format or data references would be replaced")
        if diff:
            result["format_diff"] = diff
        missing, extra = expected - actual, actual - expected
        return dict(result, blocked=True, format_matches=not diff,
                    missing_count=len(missing), extra_count=len(extra),
                    missing=[hex(x) for x in sorted(missing)[:8]],
                    extra=[hex(x) for x in sorted(extra)[:8]])
    result["targets"] = [hex(t) for t in targets]
    if same or not apply:
        return result

    def execute():
        if not ida_offset.op_offset(ea, 0, fmt, idc.BADADDR, base, 0) or not ida_auto.auto_wait():
            raise IDAError("RVA conversion failed")
        if metadata() != before or _rva_format_diff(ea, base, fmt) or set(idautils.DataRefsFrom(ea)) != expected:
            raise IDAError("RVA metadata or references did not match")

    return _undoable(result, execute)


@tool
@idasync
def operand_offset(
    addr: Annotated[str, "Instruction address, or exact DWORD item head for RVA arrays. Omit for enum_items."] = "",
    operand: Annotated[int, "Zero-based instruction operand unless using enum_items"] = -1,
    action: Annotated[str, "inspect, preview or apply for instructions. preview_rva or apply_rva for a little-endian DWORD array using only addr and target function entry."] = "inspect",
    target: Annotated[str, "Offset reference target address or destination function entry for RVA arrays"] = "",
    delta: Annotated[int, "Signed bias in bytes; for a structure, displacement plus bias selects the member"] = 0,
    base: Annotated[str, "Offset reference base address"] = "0",
    struct: Annotated[str, "Root type for a structure displacement"] = "",
    members: Annotated[list[str] | None, "Member names in order, with optional array indices such as _Sh[1]"] = None,
    enum_name: Annotated[str, "Named non-bitmask enum for enum_items"] = "",
    enum_items: Annotated[list[dict] | None, "1..100 {addr, operand, member} rows. Use alone with enum_name and action preview or apply."] = None,
) -> dict:
    """Inspect an operand or verify a signed address reference or a named structure-member path.
    Offset preview restores the old format. Enum preview validates exact immediate values without writing.
    Enum apply verifies labels and references under one undo point.
    Conflicting RVA previews return blocked with missing and extra target counts and up to eight examples each.
    format_diff gives [actual, expected] pairs or false for missing offset/refinfo."""
    if action in ("preview_rva", "apply_rva"):
        if (not addr or not target or operand != -1 or delta or base != "0" or struct
                or members is not None or enum_name or enum_items is not None):
            raise IDAError("Use RVA actions with only addr and target")
        return _rva_array(parse_address(addr), parse_address(target), action == "apply_rva")
    if enum_items is not None or enum_name:
        if addr or operand != -1 or target or struct or members is not None or delta or base != "0":
            raise IDAError("Use enum_items alone with enum_name and action")
        return _enum_operands(enum_name, enum_items, action)
    if not addr:
        raise IDAError("Expected an instruction address")
    ea = parse_address(addr)
    ins = ida_ua.insn_t()
    if (not 0 <= operand < len(ins.ops) or not ida_bytes.is_code(ida_bytes.get_flags(ea))
            or not ida_ua.decode_insn(ins, ea) or ins.ops[operand].type == ida_ua.o_void):
        raise IDAError("Expected an instruction head and an existing operand")
    before = _describe(ea, operand)
    if action == "inspect":
        return before
    if action not in ("apply", "preview") or bool(target) == bool(struct):
        raise IDAError("Select exactly one target address or structure")
    if ins.ops[operand].type not in (ida_ua.o_displ, ida_ua.o_imm, ida_ua.o_mem):
        raise IDAError("Expected a displacement, address or immediate")
    mask = (1 << (16 << ida_segment.getseg(ea).bitness)) - 1
    value = idc.get_operand_value(ea, operand) & mask
    path = None
    if struct:
        if not members:
            raise IDAError("Supply the named member path")
        path, expected, leaf = _member_path(struct, members)
        if (value + delta) & mask != expected:
            raise IDAError("Operand displacement and bias do not select this member")
    else:
        if members:
            raise IDAError("Member names require a root structure")
        dst = parse_address(target)
        origin = parse_address(base)
        if (dst + delta - origin) & mask != value:
            raise IDAError("Target, base and signed bias do not reproduce the encoded operand")
        ri = ida_nalt.refinfo_t()
        ri.init(ida_offset.get_default_reftype(ea), origin, dst, delta)
    restore = _restore_format(ins, operand)
    keep = False
    try:
        ok = (ida_bytes.op_stroff(ins, operand, path, delta) if path else
              ida_offset.op_offset_ex(ea, operand, ri))
        if not ok:
            raise IDAError("IDA rejected the operand format")
        ida_auto.plan_and_wait(ea, ea + ins.size, False)
        after = _describe(ea, operand)
        if path:
            if (after.get("path_ids") != [hex(t) for t in path] or after.get("delta") != delta
                    or not re.search(r"\b" + re.escape(leaf) + r"\b", after["expression"])):
                raise IDAError("IDA did not render the requested member")
        elif after.get("target") != hex(dst) or after.get("delta") != delta or hex(dst) not in after["references"]:
            raise IDAError("IDA did not produce the requested offset reference")
        keep = action == "apply"
        return {"applied": keep, "before": before, "after": after}
    finally:
        if not keep:
            restore()
            ida_auto.plan_and_wait(ea, ea + ins.size, False)
            if _describe(ea, operand) != before:
                raise IDAError("The previous operand format or references could not be restored")
