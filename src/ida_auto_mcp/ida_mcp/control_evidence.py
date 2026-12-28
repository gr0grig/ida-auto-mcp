"""Bounded x86 control-flow evidence. Unresolved paths never authorize an edit."""

import ida_bytes
import ida_funcs
import ida_ida
import ida_idp
import ida_segment
import ida_ua
import idautils


def _comparison(ins):
    a, b = ins.ops[0], ins.ops[1]
    if (
        ins.get_canon_mnem() not in ("cmp", "test")
        or a.type != ida_ua.o_reg
        or b.type not in (ida_ua.o_imm, ida_ua.o_reg)
    ):
        return None
    return (ins.get_canon_mnem(), a.reg, a.dtype, b.type, b.reg if b.type == ida_ua.o_reg else b.value)


def _mask_guards(func, ins, result, depth):
    """Report only direct unsigned bounds. Never infer through a missing edge."""
    from .recovery_evidence import _line

    dst, imm = ins.ops[0], ins.ops[1]
    if dst.type != ida_ua.o_reg or imm.type != ida_ua.o_imm:
        return result
    width = ida_ua.get_dtype_size(dst.dtype)
    mask = imm.value
    if width not in (4, 8) or not 0 < mask < 0x7FFFFFFF or mask & (mask + 1):
        return result
    site = ins.ea
    result.update(test=_line(site), mask=mask)
    incoming = sorted(set(idautils.CodeRefsTo(site, True)))
    if site == func.start_ea or not incoming or len(incoming) > depth:
        result["unresolved"].append(hex(site))
        if len(incoming) > depth:
            result["truncated"] = True
        return result
    for edge in incoming:
        branch = ida_ua.insn_t()
        cmp = ida_ua.insn_t()
        if (not ida_funcs.func_contains(func, edge) or edge == func.start_ea
                or not ida_ua.decode_insn(branch, edge) or branch.ops[0].type != ida_ua.o_near):
            result["unresolved"].append(hex(edge))
            continue
        taken, fall = branch.ops[0].addr, edge + branch.size
        op = branch.get_canon_mnem()
        below = ((op in ("jb", "jc", "jnae") and taken == site)
                 or (op in ("jnb", "jae", "jnc") and fall == site))
        refs = list(idautils.CodeRefsTo(edge, True))
        if (not below or taken == fall or len(refs) != 1
                or not ida_funcs.func_contains(func, refs[0])
                or not ida_ua.decode_insn(cmp, refs[0]) or cmp.ea + cmp.size != edge
                or cmp.get_canon_mnem() != "cmp" or cmp.ops[0].type != ida_ua.o_reg
                or cmp.ops[0].reg != dst.reg or ida_ua.get_dtype_size(cmp.ops[0].dtype) < width
                or cmp.ops[1].type != ida_ua.o_imm or not 0 < cmp.ops[1].value <= mask + 1):
            result["unresolved"].append(hex(edge))
            continue
        result["comparisons"].append(_line(cmp.ea) + " -> " + _line(edge))
    if not result["unresolved"]:
        result["status"] = "bounded_mask"
    return result


def condition(ea, depth=64):
    """Does an identical earlier comparison reach this test without input writes?"""
    from .recovery_evidence import _accesses, _line

    func = ida_funcs.get_func(ea)
    ins = ida_ua.insn_t()
    result = dict(site=hex(ea), status="unknown", comparisons=[], writes=[], unresolved=[])
    if not func or not ida_ua.decode_insn(ins, ea):
        return result
    if ins.get_canon_mnem() == "and" and ida_ida.inf_get_procname() == "metapc":
        return _mask_guards(func, ins, result, depth)
    if ins.get_canon_mnem().startswith("j") and ins.get_canon_mnem() != "jmp":
        refs = list(idautils.CodeRefsTo(ea, True))
        if (
            len(refs) != 1
            or not ida_funcs.func_contains(func, refs[0])
            or not ida_ua.decode_insn(ins, refs[0])
        ):
            return result
        ea = refs[0]
    key = _comparison(ins)
    if not key:
        return result
    registers = {ins.ops[0].reg}
    if ins.ops[1].type == ida_ua.o_reg:
        registers.add(ins.ops[1].reg)
    result["test"] = _line(ea)
    active = set()
    proven = set()

    def visit(site):
        if site in proven:
            return True
        if site in active or len(proven) + len(active) >= depth or site == func.start_ea:
            result["unresolved"].append(hex(site))
            return False
        active.add(site)
        incoming = list(idautils.CodeRefsTo(site, True))
        ok = bool(incoming)
        if not incoming:
            result["unresolved"].append(hex(site))
        for prev in incoming:
            if len(result["unresolved"]) + len(result["writes"]) + len(result["comparisons"]) >= depth:
                result["truncated"] = True
                ok = False
                break
            if (
                not ida_funcs.func_contains(func, prev)
                or not ida_ua.decode_insn(ins, prev)
                or ida_idp.is_call_insn(ins)
                or prev == ea
            ):
                result["unresolved"].append(hex(prev))
                ok = False
                continue
            if _comparison(ins) == key:
                result["comparisons"].append(_line(prev))
                continue
            op = ins.get_canon_mnem()
            access = _accesses(ins)
            if access and registers.intersection(access[1]):
                result["writes"].append(_line(prev))
                ok = False
            elif not access and op != "nop" and not op.startswith("j"):
                result["unresolved"].append(hex(prev))
                ok = False
            elif not visit(prev):
                ok = False
        active.remove(site)
        if ok:
            proven.add(site)
        return ok

    if visit(ea):
        result["status"] = "all_paths_unchanged"
    elif result["writes"]:
        result["status"] = "input_written"
    return result


def pointer_load(ins, reg, width):
    a, b = ins.ops[0], ins.ops[1]
    return (
        ins.get_canon_mnem() == "mov"
        and a.type == ida_ua.o_reg
        and a.reg == reg
        and ida_ua.get_dtype_size(a.dtype) == width
        and b.type == ida_ua.o_mem
        and ida_ua.get_dtype_size(b.dtype) == width
    )


def slot_for_call(call):
    """Resolve a single absolute slot, including a unique reaching MOV."""
    from .return_registers import _access

    op = call.ops[0]
    if op.type == ida_ua.o_mem:
        return op.addr
    if op.type != ida_ua.o_reg:
        return None
    width = 8 if ida_ida.inf_is_64bit() else 4
    reg = op.reg
    site = call.ea
    func = ida_funcs.get_func(site)
    ins = ida_ua.insn_t()
    for _ in range(32):
        refs = list(idautils.CodeRefsTo(site, True))
        if len(refs) != 1 or not func or site == func.start_ea or not ida_funcs.func_contains(func, refs[0]):
            break
        site = refs[0]
        if not ida_ua.decode_insn(ins, site) or ida_idp.is_call_insn(ins):
            break
        if pointer_load(ins, reg, width):
            return ins.ops[1].addr
        if ins.get_canon_mnem() == "nop":
            continue
        rw = _access(ins, reg)
        if rw is None or rw[1]:
            break
    return None


def static_callee(call):
    if call.ops[0].type in (ida_ua.o_near, ida_ua.o_far):
        return call.ops[0].addr
    slot = slot_for_call(call)
    seg = ida_segment.getseg(slot) if slot is not None else None
    width = 8 if ida_ida.inf_is_64bit() else 4
    if not seg or seg.perm & ida_segment.SEGPERM_WRITE or not seg.perm & ida_segment.SEGPERM_READ:
        return None
    raw = ida_bytes.get_bytes(slot, width)
    if raw and len(raw) == width:
        ea = int.from_bytes(raw, "little")
        if ea in idautils.DataRefsFrom(slot):
            return ea
    return None
