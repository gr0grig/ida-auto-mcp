"""Conservative x86 instruction evidence for optional recovery checks."""

from collections import defaultdict
import re

import ida_bytes
import ida_frame
import ida_funcs
import ida_gdl
import ida_hexrays as hx
import ida_ida
import ida_idp
import ida_nalt
import ida_typeinf
import ida_ua
import idautils
import idc

from .return_registers import _consumers
from .sync import IDAError


def _accesses(ins):
    accesses = ida_idp.reg_accesses_t()
    if ida_idp.ph_get_reg_accesses(accesses, ins, 0) <= 0:
        return None
    zero = (
        ins.get_canon_mnem() in ("xor", "sub")
        and ins.ops[0].type == ida_ua.o_reg
        and ins.ops[1].type == ida_ua.o_reg
        and ins.ops[0].reg == ins.ops[1].reg
    )
    reads, writes = set(), {}
    for a in accesses:
        if a.access_type & ida_idp.READ_ACCESS and not (zero and a.opnum in (0, 1)):
            reads.add(a.regnum)
        if a.access_type & ida_idp.WRITE_ACCESS:
            writes[a.regnum] = max(writes.get(a.regnum, 0), a.range.bitsize() if not a.range.bitoff() else 0)
    return reads, writes


def _image_load(ins, base, size):
    dst, src = ins.ops[0], ins.ops[1]
    if dst.type != ida_ua.o_reg or ida_ua.get_dtype_size(dst.dtype) != size:
        return None
    op = ins.get_canon_mnem()
    if (op == "lea" and src.type == ida_ua.o_mem and src.addr == base) or (
        op == "mov" and src.type == ida_ua.o_imm and src.value == base
    ):
        return dst.reg


def _registers(text):
    return {
        ida_idp.str2reg(s)
        for s in re.findall(r"\b(?:[er](?:[abcd]x|[sd]i|[bs]p)|r(?:[89]|1[0-5]))\b", text.lower())
    }


def _line(ea):
    return f"{ea:#x} {idc.generate_disasm_line(ea, 0) or ''}"[:220]


def context(ea, depth=20):
    """Previous comparison and register writes in a contiguous instruction window."""
    f = ida_funcs.get_func(ea)
    if not f:
        return []
    rows = []
    for _ in range(depth):
        ea = ida_bytes.prev_head(ea, f.start_ea)
        if ea == idc.BADADDR or not ida_funcs.func_contains(f, ea):
            break
        ins = ida_ua.insn_t()
        if (
            not ida_ua.decode_insn(ins, ea)
            or ida_idp.is_call_insn(ins)
            or ins.get_canon_mnem().startswith("ret")
        ):
            break
        access = _accesses(ins)
        if ins.get_canon_mnem() in ("test", "cmp") or (access and access[1]):
            rows.append(_line(ea))
        if len(rows) == 6:
            break
    return rows[::-1]


def located(typ):
    details = ida_typeinf.func_type_data_t()
    return details if typ.is_func() and typ.get_func_details(details) else None


def machine(func, details=None):
    if ida_ida.inf_get_procname() != "metapc":
        raise IDAError("Machine register evidence requires x86 or x86-64")
    entry = func.start_ea
    size = 8 if ida_ida.inf_is_64bit() else 4
    base = ida_nalt.get_imagebase()
    eax = ida_idp.str2reg("eax")
    sp, bp = ida_idp.str2reg("esp"), ida_idp.str2reg("ebp")
    written, incomplete, calls = set(), [], []
    offsets, stack, stores, overwritten = [], [], [], []
    undefined = []
    graph = ida_gdl.FlowChart(func, flags=ida_gdl.FC_PREDS)
    initial = None
    path, links = {}, {}
    pending = {
        arg.argloc.reg1(): (arg.name or f"arg{i}", 8 * arg.type.get_size())
        for i, arg in enumerate(details or [])
        if arg.argloc.is_reg1()
    }
    for block in graph:
        live = {}
        original = block.start_ea == entry
        defined = False
        for ea in idautils.Heads(block.start_ea, block.end_ea):
            ins = ida_ua.insn_t()
            if not ida_bytes.is_code(ida_bytes.get_flags(ea)) or not ida_ua.decode_insn(ins, ea):
                incomplete.append(hex(ea))
                live.clear()
                defined = True
                original = False
                continue
            mnemonic = ins.get_canon_mnem()
            if ida_idp.is_call_insn(ins):
                calls.append(hex(ea))
                live.clear()
                defined = True
                original = False
                continue
            if mnemonic in ("ret", "retn", "retf"):
                if not defined:
                    undefined.append((ea, block.id))
                break
            for op in ins.ops:
                if op.type == ida_ua.o_void:
                    break
                if op.type != ida_ua.o_displ:
                    continue
                text = idc.print_operand(ea, op.n)
                regs = _registers(text)
                flags = ida_bytes.get_flags(ea)
                if regs.intersection({sp, bp}):
                    if ida_bytes.is_off(flags, op.n):
                        stack.append(dict(addr=hex(ea), operand=op.n, expression=text))
                    if (
                        op.n == 0
                        and mnemonic.startswith("mov")
                        and ida_bytes.is_stkvar(flags, 0)
                        and ida_ua.get_dtype_size(op.dtype) in (2, 4, 8, 16)
                    ):
                        pos = ida_frame.calc_stkvar_struc_offset(func, ins, 0)
                        stores.append((ea, pos, ida_ua.get_dtype_size(op.dtype)))
                    continue
                sources = regs & live.keys()
                if (
                    len(sources) != 1
                    or not base
                    or not 0 < op.addr < (1 << 32)
                    or not ida_bytes.is_mapped(base + op.addr)
                ):
                    continue
                reg = next(iter(sources))
                if re.search(rf"\b{ida_idp.get_reg_name(reg, size)}\s*\*", text, re.I):
                    continue
                offsets.append(
                    dict(
                        addr=hex(ea),
                        operand=op.n,
                        base=hex(base),
                        target=hex(base + op.addr),
                        load=hex(live[reg]),
                        expression=text,
                        formatted=ida_bytes.is_off(flags, op.n),
                    )
                )
            if mnemonic.startswith("j") or mnemonic == "nop":
                continue
            access = _accesses(ins)
            if access is None:
                live.clear()
                original = False
                defined = True
                incomplete.append(hex(ea))
                continue
            reads, writes = access
            written.update(writes)
            if eax in writes:
                defined = True
            for reg, bits in writes.items():
                live.pop(reg, None)
                if original and reg in pending and reg not in reads:
                    name, needed = pending[reg]
                    if bits >= needed or (bits == 32 and size == 8):
                        overwritten.append(
                            dict(addr=hex(ea), name=name, register=ida_idp.get_reg_name(reg, size))
                        )
            if original:
                for r in reads | writes.keys():
                    pending.pop(r, None)
            reg = _image_load(ins, base, size)
            if reg is not None:
                live[reg] = ea
        path[block.id] = defined
        links[block.id] = [p.id for p in block.preds()]
        if block.start_ea == entry:
            initial = block.id
    missing = []
    for ea, block in undefined:
        work = [block]
        seen = set()
        while work and len(seen) < 256:
            node = work.pop()
            if node in seen or path.get(node, True):
                continue
            seen.add(node)
            if node == initial:
                missing.append(hex(ea))
                break
            work.extend(links[node])
    observed = _consumers(entry, {eax}).get(eax) if missing else None
    consumer = dict(call=hex(observed[0]), read=hex(observed[1])) if observed else None
    gp = ["rax", "rcx", "rdx", "r8", "r9", "r10", "r11"] if size == 8 else ["eax", "ecx", "edx"]
    return dict(
        addr=hex(entry),
        image_offsets=offsets,
        stack_offsets=stack,
        stores=stores,
        overwritten=overwritten,
        unassigned_returns=missing,
        consumer=consumer,
        calls=calls[:50],
        undecoded=incomplete[:50],
        written=[s for s in gp if ida_idp.str2reg(s) in written],
        leaf_complete=not calls and not incomplete,
    )


def inspect(scan, exprs):
    from .api_decomp_scan import _bare

    if ida_ida.inf_get_procname() != "metapc":
        return
    details = located(scan.cf.type)
    report = machine(scan.func, details)
    for row in report["image_offsets"]:
        if not row["formatted"]:
            scan.add(
                "image_base_offset",
                int(row["addr"], 0),
                f"Operand {row['operand']} {row['expression']} uses image base loaded at {row['load']}, target {row['target']}",
            )
    for row in report["stack_offsets"]:
        scan.add(
            "stack_offset_conflict",
            int(row["addr"], 0),
            f"Stack-based operand {row['operand']} {row['expression']} is marked as an address offset",
        )
    for row in report["overwritten"]:
        scan.add(
            "unused_argument",
            int(row["addr"], 0),
            f"Incoming {row['register']} overwritten before any read",
            subject=row["name"],
        )
    if (
        details is not None
        and (details.rettype.is_integral() or details.rettype.is_ptr())
        and details.retloc.is_reg1()
        and details.retloc.reg1() == ida_idp.str2reg("eax")
    ):
        for ea in report["unassigned_returns"]:
            consumer = report["consumer"]
            why = (
                f"Direct caller at {consumer['call']} reads it at {consumer['read']}"
                if consumer
                else "No read confirmed within 64 direct sites and 64 steps per caller"
            )
            scan.add("unused_return", int(ea, 0), f"Path from entry without a result register write. {why}")
    casts = defaultdict(dict)
    for e in exprs:
        if e.op == hx.cot_cast and e.type.is_ptr() and e.type.get_pointed_object().is_udt():
            source = _bare(e.x)
            if source.op == hx.cot_var and scan.locals[source.v.idx].is_reg_var():
                casts[source.v.idx][str(e.type)] = scan.anchor(e)
    for idx, types in casts.items():
        var = scan.locals[idx]
        if var.type().is_ptr() and var.type().get_pointed_object().is_udt():
            types.setdefault(str(var.type()), var.defea)
        if len(types) > 1:
            scan.add(
                "local_lifetime_conflict",
                min(types.values()),
                "Register local has different record views: "
                + ", ".join(f"{ty} at {ea:#x}" for ty, ea in types.items()),
                subject=var.name or str(idx),
            )
    if "stack_offset_conflict" in scan.selected:
        assignments = {scan.anchor(e) for e in exprs if hx.is_assignment(e.op)}
        for ea, offset, width in report["stores"]:
            if ea in assignments or offset % width == 0:
                continue
            for var in scan.locals:
                if not var.is_stk_var() or not var.type().is_udt():
                    continue
                start = var.get_stkoff() - scan.cf.get_stkoff_delta()
                if start <= offset and offset + width <= start + var.width:
                    scan.add(
                        "stack_offset_conflict",
                        ea,
                        f"Unaligned {width}-byte store into {var.name}+{offset - start:#x} has no assignment at this ctree address. Check merged stores.",
                        subject=var.name,
                    )
