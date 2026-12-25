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


def machine(func, details=None, caller_limit=64):
    if ida_ida.inf_get_procname() != "metapc":
        raise IDAError("Machine register evidence requires x86 or x86-64")
    entry = func.start_ea
    size = 8 if ida_ida.inf_is_64bit() else 4
    base = ida_nalt.get_imagebase()
    result_reg = (
        details.retloc.reg1() if details is not None and details.retloc.is_reg1() else ida_idp.str2reg("eax")
    )
    sp, bp = ida_idp.str2reg("esp"), ida_idp.str2reg("ebp")
    written, incomplete, calls = set(), [], []
    from .register_flow import RegisterFlow

    flow = RegisterFlow(entry, details, size)
    stack, stores = [], []
    undefined = []
    graph = ida_gdl.FlowChart(func, flags=ida_gdl.FC_PREDS)
    initial = None
    path, links = {}, {}
    for block in graph:
        flow.block(block)
        defined = False
        for ea in idautils.Heads(block.start_ea, block.end_ea):
            ins = ida_ua.insn_t()
            if not ida_bytes.is_code(ida_bytes.get_flags(ea)) or not ida_ua.decode_insn(ins, ea):
                incomplete.append(hex(ea))
                flow.boundary(ea, "unknown")
                defined = True
                continue
            mnemonic = ins.get_canon_mnem()
            if ida_idp.is_call_insn(ins):
                calls.append(hex(ea))
                flow.boundary(ea, "unknown")
                defined = True
                continue
            if mnemonic in ("ret", "retn", "retf"):
                flow.boundary(ea, "return")
                if not defined:
                    undefined.append((ea, block.id))
                break
            for op in ins.ops:
                if op.type == ida_ua.o_void:
                    break
                if op.type != ida_ua.o_displ and not (mnemonic == "lea" and op.type == ida_ua.o_mem):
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
                        and ida_ua.get_dtype_size(op.dtype) in (1, 2, 4, 8, 16)
                    ):
                        pos = ida_frame.calc_stkvar_struc_offset(func, ins, 0)
                        stores.append((ea, pos, ida_ua.get_dtype_size(op.dtype)))
                    continue
                flow.displacement(ea, op, regs, text, flags, base)
            if mnemonic == "nop" or (mnemonic.startswith("j") and mnemonic not in ("jecxz", "jcxz", "jrcxz")):
                if mnemonic == "jmp" and ins.ops[0].type not in (ida_ua.o_near, ida_ua.o_far):
                    flow.boundary(ea, "unknown")
                continue
            access = _accesses(ins)
            if access is None:
                flow.boundary(ea, "unknown")
                defined = True
                incomplete.append(hex(ea))
                continue
            reads, writes = access
            written.update(writes)
            if result_reg in writes:
                defined = True
            flow.instruction(ins, reads, writes, _image_load(ins, base, size))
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
    coverage = {}
    observed = _consumers(entry, {result_reg}, caller_limit, coverage).get(result_reg) if missing else None
    consumer = dict(call=hex(observed[0]), read=hex(observed[1])) if observed else None
    gp = ["rax", "rcx", "rdx", "r8", "r9", "r10", "r11"] if size == 8 else ["eax", "ecx", "edx"]
    offsets, unproven = flow.offsets()
    liveness = flow.liveness()
    overwritten = [
        dict(addr=r["writes"][0], register=r["register"], name=r["name"]) for r in liveness if r["removable"]
    ]
    return dict(
        addr=hex(entry),
        liveness=liveness,
        offsets_without_load=unproven,
        image_offsets=offsets,
        stack_offsets=stack,
        stores=stores,
        overwritten=overwritten,
        unassigned_returns=missing,
        consumer=consumer,
        return_register=ida_idp.get_reg_name(result_reg, size),
        caller_search=coverage,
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
    for row in report["offsets_without_load"]:
        scan.add(
            "offset_without_load",
            int(row["addr"], 0),
            f"Image-relative operand {row['operand']} {row['expression']} lacks a proven base on all paths. Target {row['target']}",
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
    ):
        for ea in report["unassigned_returns"]:
            consumer = report["consumer"]
            why = (
                ("Pointer-slot caller" if consumer["call"] in report["caller_search"].get("indirect_slots",{}) else "Direct caller")
                + f" at {consumer['call']} reads it at {consumer['read']}"
                if consumer
                else "No read confirmed within 64 direct or pointer-slot sites and 64 steps per caller"
            )
            scan.add(
                "unused_return",
                int(ea, 0),
                f"Path from entry without a result register write ({report['return_register']}). {why}",
            )

    casts = defaultdict(dict)

    def remember(var, ty, ea, scalar=False):
        if var.op != hx.cot_var:
            return
        local = scan.locals[var.v.idx]
        if not (local.is_reg_var() or local.is_stk_var()):
            return
        if ty.is_ptr():
            pointee = ty.get_pointed_object()
            if pointee.is_udt() or pointee.is_func():
                casts[var.v.idx].setdefault(str(ty).replace("const ", "").replace("volatile ", ""), ea)
        elif scalar and ty.is_integral():
            casts[var.v.idx].setdefault("integer", ea)

    if "local_lifetime_conflict" in scan.selected:
        for e in exprs:
            if e.op == hx.cot_cast:
                remember(_bare(e.x), e.type, scan.anchor(e))
            elif e.op == hx.cot_asg and e.x.op == hx.cot_var:
                rhs = _bare(e.y)
                remember(
                    e.x,
                    rhs.type,
                    scan.anchor(e),
                    rhs.op in (hx.cot_call, hx.cot_var) and not e.y.type.is_ptr(),
                )
            elif e.op == hx.cot_call:
                details = located(e.a.functype)
                if details:
                    for arg, param in zip(e.a, details):
                        remember(_bare(arg), param.type, scan.anchor(e))
        for idx, types in casts.items():
            var = scan.locals[idx]
            if var.type().is_ptr() and var.type().get_pointed_object().is_udt():
                types.setdefault(str(var.type()).replace("const ", "").replace("volatile ", ""), var.defea)
            if len(types) > 1:
                storage = "Register" if var.is_reg_var() else "Stack"
                scan.add(
                    "local_lifetime_conflict",
                    min(types.values()),
                    storage
                    + " local has different record views: "
                    + ", ".join(f"{ty} at {ea:#x}" for ty, ea in types.items()),
                    subject=var.name or str(idx),
                )
    if "stack_offset_conflict" in scan.selected:
        assignments = {scan.anchor(e) for e in exprs if hx.is_assignment(e.op)}
        for ea, var, pos, width in missing_stores(scan.cf, report, assignments):
            alignment = "Unaligned " if pos % width else ""
            scan.add(
                "stack_offset_conflict",
                ea,
                f"{alignment}{width}-byte store into {var.name}+{pos:#x} has no assignment at this ctree address. Check merged stores.",
                subject=var.name,
            )


def missing_stores(cf, report, assignments):
    for ea, offset, width in report["stores"]:
        if ea in assignments:
            continue
        for var in cf.get_lvars():
            if not var.is_stk_var() or not (var.type().is_udt() or var.type().is_array()):
                continue
            start = var.get_stkoff() - cf.get_stkoff_delta()
            if start <= offset and offset + width <= start + var.width:
                yield ea, var, offset - start, width


def _leaf(typ, name, pos):
    for _ in range(16):
        if typ.is_array():
            typ = typ.get_array_element()
            if not 0 < typ.get_size() <= 0x7FFFFFFF:
                return
            index, pos = divmod(pos, typ.get_size())
            name += f"[{index}]"
        elif typ.is_udt() and not typ.is_union():
            _, field = typ.get_udm_by_offset(pos * 8)
            if (
                not field
                or not field.name
                or field.offset % 8
                or field.offset > pos * 8
                or field.size != 8 * field.type.get_size()
            ):
                return
            name += "." + field.name
            pos -= field.offset // 8
            typ = field.type
        elif pos == 0 and typ.is_integral() and 0 < typ.get_size() <= 8:
            return name, typ.get_size()
        else:
            return


def store_plan(cf, func, sites):
    from .api_workflow import _parents, _anchor

    parents = _parents(cf)
    assigned = {
        int(x, 0)
        for i in cf.treeitems
        if i.is_expr() and hx.is_assignment(i.op) and (x := _anchor(i.cexpr, parents))
    }
    rows = []
    blocks = [(b.start_ea, b.end_ea) for b in ida_gdl.FlowChart(func)]
    for ea, var, pos, width in missing_stores(cf, machine(func), assigned):
        if sites is not None and ea not in sites:
            continue
        row = dict(site=hex(ea), local=var.name, offset=pos, width=width, instruction=_line(ea))
        rows.append(row)
        ins = ida_ua.insn_t()
        if (
            not ida_ua.decode_insn(ins, ea)
            or ins.get_canon_mnem() != "mov"
            or ins.ops[1].type != ida_ua.o_imm
            or width > 8
            or not var.name
        ):
            row["reason"] = "Expected a named aggregate and an immediate MOV"
            continue
        value = ins.ops[1].value & ((1 << (8 * width)) - 1)
        fields = []
        n = 0
        while n < width:
            leaf = _leaf(var.type(), var.name, pos + n)
            if not leaf or n + leaf[1] > width:
                break
            key, size = leaf
            fields.append(f"{key} = {(value >> (8 * n)) & ((1 << (8 * size)) - 1):#x};")
            n += size
        end = next((end for start, end in blocks if start <= ea < end), ea)
        anchor = min((x for x in assigned if ea < x < end), default=None)
        if n != width or len(fields) > 8 or not anchor:
            row["reason"] = "Need exact integer fields and a following assignment in this basic block"
            continue
        text = f"Machine store +{ea - func.start_ea:#x}: " + " ".join(fields)
        existing = ida_bytes.get_cmt(ea, False) or ""
        if existing and text != existing:
            row["reason"] = "Existing instruction comment"
            continue
        row.update(
            anchor=hex(anchor),
            comment=text,
            assignments=fields,
            already_visible=bool(existing) and text in str(cf),
        )
    return rows
