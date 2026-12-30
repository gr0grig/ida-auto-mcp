"""Bounded x86 control-flow evidence. Unresolved paths never authorize an edit."""

import ida_bytes
import ida_funcs
from . import compat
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
        if (not compat.function_contains(func, edge) or edge == func.start_ea
                or not ida_ua.decode_insn(branch, edge) or branch.ops[0].type != ida_ua.o_near):
            result["unresolved"].append(hex(edge))
            continue
        taken, fall = branch.ops[0].addr, edge + branch.size
        op = branch.get_canon_mnem()
        below = ((op in ("jb", "jc", "jnae") and taken == site)
                 or (op in ("jnb", "jae", "jnc") and fall == site))
        refs = list(idautils.CodeRefsTo(edge, True))
        if (not below or taken == fall or len(refs) != 1
                or not compat.function_contains(func, refs[0])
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


def _bounded_cmov(func, move, result, depth):
    """Recognize min_unsigned(length - n, UINT64_MAX) on a guarded x64 edge."""
    from .recovery_evidence import _line

    def preceding(ins, *, branch=False):
        if ins.ea == func.start_ea:
            return None
        edges = list(idautils.CodeRefsTo(ins.ea, True))
        prev = ida_ua.insn_t()
        if (len(edges) != 1 or not compat.function_contains(func, edges[0])
                or not ida_ua.decode_insn(prev, edges[0])):
            return None
        if branch:
            if (prev.get_canon_mnem() != "jnb" or prev.ops[0].type != ida_ua.o_near
                    or prev.ops[0].addr != ins.ea or prev.ea + prev.size == ins.ea):
                return None
        elif prev.ea + prev.size != ins.ea:
            return None
        return prev

    def reg64(op):
        return op.type == ida_ua.o_reg and ida_ua.get_dtype_size(op.dtype) == 8

    if not ida_ida.inf_is_64bit() or not all(reg64(move.ops[i]) for i in (0, 1)):
        return result
    dst, src = move.ops[0].reg, move.ops[1].reg
    if dst == src:
        return result
    current = move
    for _ in range(min(9, depth - 4)):
        current = preceding(current)
        if current is None:
            return result
        if current.get_canon_mnem() == "cmp":
            break
        # Only independent GPR moves can intervene without changing flags or operands.
        out = current.ops[0]
        if (current.get_canon_mnem() not in ("mov", "lea") or out.type != ida_ua.o_reg
                or ida_ua.get_dtype_size(out.dtype) not in (4, 8) or out.reg in (dst, src)):
            return result
    else:
        return result
    if not all(reg64(current.ops[i]) and current.ops[i].reg == r for i, r in enumerate((src, dst))):
        return result
    limit = preceding(current)
    maximum = (1 << 64) - 1
    if (not limit or limit.get_canon_mnem() != "mov" or not reg64(limit.ops[0])
            or limit.ops[0].reg != dst or limit.ops[1].type != ida_ua.o_imm
            or limit.ops[1].value != maximum):
        return result
    calc = preceding(limit)
    if (not calc or calc.get_canon_mnem() != "lea" or not reg64(calc.ops[0])
            or calc.ops[0].reg != src or calc.ops[1].type != ida_ua.o_displ
            or calc.ops[1].specflag1 or not 0x48 <= ida_bytes.get_byte(calc.ea) <= 0x4F):
        return result
    amount = (-calc.ops[1].addr) & maximum
    edge = preceding(calc, branch=True)
    guard = preceding(edge) if edge else None
    if (not guard or guard.get_canon_mnem() != "cmp" or not reg64(guard.ops[0])
            or guard.ops[0].reg != calc.ops[1].reg or guard.ops[1].type != ida_ua.o_imm
            or not 0 < amount <= guard.ops[1].value <= 0x7FFFFFFF):
        return result
    result.update(status="bounded_subtraction", test=_line(current.ea),
                  comparisons=[_line(guard.ea) + " -> " + _line(edge.ea), _line(current.ea)],
                  writes=[_line(calc.ea), _line(limit.ea)], subtract=amount, condition_true=True)
    return result


def _byte_inputs(registers):
    # IDA reports AL/AH operands as separate IDs but register accesses as
    # bit ranges of their common parent. Preserve the high-byte offset.
    import ida_bitrange

    inputs = []
    for reg in registers:
        interval = ida_bitrange.bitrange_t()
        name = ida_idp.get_reg_name(reg, 1)
        parent = ida_idp.get_reg_info(name, interval) if name else None
        if not parent or interval.bitsize() != 8:
            return None
        number = ida_idp.str2reg(parent)
        if number < 0:
            return None
        inputs.append((number, interval.bitoff()))
    return inputs


def _writes_byte(ins, inputs):
    accesses = ida_idp.reg_accesses_t()
    if ida_idp.ph_get_reg_accesses(accesses, ins, 0) <= 0:
        return None
    for access in accesses:
        if not access.access_type & ida_idp.WRITE_ACCESS:
            continue
        for parent, offset in inputs:
            if parent != access.regnum:
                continue
            start, width = access.range.bitoff(), access.range.bitsize()
            if not width or (start < offset + 8 and offset < start + width):
                return True
    return False


def condition(ea, depth=64):
    """Does an identical earlier comparison reach this test without input writes?"""
    from .recovery_evidence import _accesses, _line

    func = ida_funcs.get_func(ea)
    ins = ida_ua.insn_t()
    result = dict(site=hex(ea), status="unknown", comparisons=[], writes=[], unresolved=[])
    if not func or not ida_ua.decode_insn(ins, ea):
        return result
    if ins.get_canon_mnem() == "cmovb" and ida_ida.inf_get_procname() == "metapc":
        return _bounded_cmov(func, ins, result, depth)
    if ins.get_canon_mnem() == "and" and ida_ida.inf_get_procname() == "metapc":
        return _mask_guards(func, ins, result, depth)
    if ins.get_canon_mnem() in ("jcxz", "jecxz", "jrcxz"):
        return result
    if ins.get_canon_mnem().startswith("j") and ins.get_canon_mnem() != "jmp":
        refs = list(idautils.CodeRefsTo(ea, True))
        if (
            ea == func.start_ea or len(refs) != 1
            or not compat.function_contains(func, refs[0])
            or not ida_ua.decode_insn(ins, refs[0])
            or ins.ea + ins.size != ea
        ):
            return result
        ea = refs[0]
    key = _comparison(ins)
    if not key:
        return result
    registers = {ins.ops[0].reg}
    if ins.ops[1].type == ida_ua.o_reg:
        registers.add(ins.ops[1].reg)
    byte_inputs = None
    if ida_ua.get_dtype_size(ins.ops[0].dtype) == 1 and ida_ida.inf_get_procname() == "metapc":
        byte_inputs = _byte_inputs(registers)
        if not byte_inputs:
            return result
    result["test"] = _line(ea)
    active = set()
    proven = set()
    # Cache only instruction facts within this one comparison. Traversal state,
    # cycle detection and path budgets must remain specific to each path.
    incoming_by_site = {}
    facts = {}

    def classify(prev):
        if (not compat.function_contains(func, prev)
                or not ida_ua.decode_insn(ins, prev)
                or ida_idp.is_call_insn(ins) or prev == ea):
            return "unresolved", hex(prev)
        if _comparison(ins) == key:
            return "comparisons", _line(prev)
        op = ins.get_canon_mnem()
        if byte_inputs:
            written = _writes_byte(ins, byte_inputs)
        else:
            access = _accesses(ins)
            written = bool(registers.intersection(access[1])) if access else None
        if written:
            return "writes", _line(prev)
        if written is None and op != "nop" and not op.startswith("j"):
            return "unresolved", hex(prev)
        return None, None

    def visit(site):
        if site in proven:
            return True
        if site in active or len(proven) + len(active) >= depth or site == func.start_ea:
            result["unresolved"].append(hex(site))
            return False
        active.add(site)
        if site not in incoming_by_site:
            incoming_by_site[site] = list(idautils.CodeRefsTo(site, True))
        incoming = incoming_by_site[site]
        ok = bool(incoming)
        if not incoming:
            result["unresolved"].append(hex(site))
        for prev in incoming:
            if len(result["unresolved"]) + len(result["writes"]) + len(result["comparisons"]) >= depth:
                result["truncated"] = True
                ok = False
                break
            if prev not in facts:
                facts[prev] = classify(prev)
            kind, detail = facts[prev]
            if kind:
                result[kind].append(detail)
                if kind != "comparisons":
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
        if len(refs) != 1 or not func or site == func.start_ea or not compat.function_contains(func, refs[0]):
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


def zero_paths(ea, depth=320):
    """Supplementary x64 TEST evidence. Never used to suppress a finding."""
    from .recovery_evidence import _accesses

    if ida_ida.inf_get_procname() != "metapc" or not ida_ida.inf_is_64bit():
        return None
    func = ida_funcs.get_func(ea)
    if not func:
        return None
    saved = set()
    if ida_ida.inf_get_filetype() == ida_ida.f_PE:
        saved = {ida_idp.str2reg(r) for r in ("rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15")}
    decoded, edges, visited = {}, {}, set()
    clears, tests, copies, calls = set(), set(), set(), set()

    def decode(site):
        if site not in decoded:
            ins = ida_ua.insn_t()
            if (len(decoded) >= depth or not compat.function_contains(func, site)
                    or not ida_ua.decode_insn(ins, site)):
                return None
            decoded[site] = ins
        return decoded[site]

    def incoming(site):
        if site not in edges:
            edges[site] = [] if site == func.start_ea else list(idautils.CodeRefsTo(site, True))
        return edges[site]

    def tested(ins):
        if ins and ins.get_canon_mnem() == "test":
            a, b = ins.ops[0], ins.ops[1]
            if (a.type == b.type == ida_ua.o_reg and a.reg == b.reg
                    and ida_ua.get_dtype_size(a.dtype) == 8):
                return a.reg
        return None

    def trace(site, reg, active):
        key = site, reg
        if key in visited:
            return True
        if key in active or len(active) + len(visited) >= depth or not incoming(site):
            return False
        for prev in incoming(site):
            ins = decode(prev)
            if not ins:
                return False
            op = ins.get_canon_mnem()
            source = reg
            if op in ("jz", "jnz") and ins.ops[0].type == ida_ua.o_near:
                target = ins.ops[0].addr
                if target == prev + ins.size:
                    return False
                if (target == site) == (op == "jz") and len(incoming(prev)) == 1:
                    guard = incoming(prev)[0]
                    if tested(decode(guard)) == reg and guard + decoded[guard].size == prev:
                        tests.add(guard)
                        continue
            if op.startswith("j") and ins.ops[0].type != ida_ua.o_near:
                return False
            if ida_idp.is_call_insn(ins):
                if reg not in saved or prev + ins.size != site:
                    return False
                calls.add(prev)
            elif not op.startswith("j") and op != "nop":
                # Unknown implicit effects must not look like preservation.
                if op not in ("mov", "movsx", "movzx", "movsxd", "lea", "test", "cmp", "add",
                              "sub", "xor", "inc", "dec", "movups", "movsd"):
                    return False
                if op == "movsd" and not any(ins.ops[i].type == ida_ua.o_reg for i in (0, 1)):
                    return False
                access = _accesses(ins)
                if access is None:
                    return False
                if reg in access[1]:
                    a, b = ins.ops[0], ins.ops[1]
                    if (a.type != ida_ua.o_reg or a.reg != reg or b.type != ida_ua.o_reg
                            or ida_ua.get_dtype_size(a.dtype) not in (4, 8)):
                        return False
                    if op in ("xor", "sub") and a.reg == b.reg:
                        clears.add(prev)
                        continue
                    if op != "mov" or a.dtype != b.dtype:
                        return False
                    copies.add(prev)
                    source = b.reg
            if not trace(prev, source, active | {key}):
                return False
        visited.add(key)
        return True

    ins = decode(ea)
    if not ins or ins.get_canon_mnem() not in ("jz", "jnz", "cmovz", "cmovnz"):
        return None
    for _ in range(5):
        if len(incoming(ins.ea)) != 1:
            return None
        before = decode(incoming(ins.ea)[0])
        if not before or before.ea + before.size != ins.ea:
            return None
        reg = tested(before)
        if reg is not None:
            if not trace(before.ea, reg, set()):
                return None
            result = dict(test=hex(before.ea), register=ida_idp.get_reg_name(reg, 8),
                          clears=list(map(hex, sorted(clears))), zero_edges=list(map(hex, sorted(tests))),
                          copies=list(map(hex, sorted(copies))))
            if calls:
                result.update(assumption="Win64 nonvolatile registers preserved", calls=list(map(hex, sorted(calls))))
            return result
        if before.get_canon_mnem() not in ("mov", "movzx", "nop"):
            return None
        ins = before
    return None
