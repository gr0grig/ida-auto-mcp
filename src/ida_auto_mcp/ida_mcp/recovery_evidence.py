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
    # IMUL r, r/m, imm writes operand zero. A matching source or
    # address register in operand one still counts as a read.
    mul3 = (ins.get_canon_mnem() == "imul" and ins.ops[0].type == ida_ua.o_reg
            and ins.ops[2].type == ida_ua.o_imm)
    reads, writes = set(), {}
    for a in accesses:
        if mul3 and a.opnum == 0:
            writes[ins.ops[0].reg] = ida_ua.get_dtype_size(ins.ops[0].dtype) * 8
            continue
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


def context(ea, depth=64):
    from .control_evidence import condition
    row=condition(ea,depth)
    return [row["status"],*row["comparisons"],*row["writes"],
            *("unresolved "+addr for addr in row["unresolved"])][:10]


def located(typ):
    details = ida_typeinf.func_type_data_t()
    return details if typ.is_func() and typ.get_func_details(details) else None


def _call_inputs(ins, planned=None):
    """Only trust fixed, explicit declarations with fully located arguments."""
    op = ins.ops[0]
    direct = op.type in (ida_ua.o_near, ida_ua.o_far)
    typ = ida_typeinf.tinfo_t()
    target = hex(op.addr) if direct else idc.print_operand(ins.ea, 0)
    forwarded = set()
    if not ida_nalt.get_op_tinfo(typ, ins.ea, 0):
        if not (direct and ida_nalt.is_userti(op.addr) and ida_nalt.get_tinfo(typ, op.addr)):
            return None, target, "missing explicit callee or operand prototype"
        if planned and planned.get(op.addr) is not None:
            forwarded = {a.argloc.reg1() for a in located(typ) or () if a.argloc.is_reg1()}
            typ = planned[op.addr]
    if typ.is_funcptr():
        typ = typ.get_pointed_object()
    args = located(typ)
    if args is None or typ.is_vararg_cc():
        return None, target, "unknown or variadic prototype"
    inputs = set()
    for arg in args:
        if arg.argloc.is_reg1():
            inputs.add(arg.argloc.reg1())
        elif not arg.argloc.is_stkoff():
            return None, target, "composite or unknown argument location"
    if not direct:
        access = _accesses(ins)
        if access is None:
            return None, target, "unknown indirect target registers"
        inputs.update(access[0])
    return inputs, target, forwarded - inputs


def machine(func, details=None, caller_limit=64, *, trust_callee_types=False, planned=None):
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
                if size == 8 and trust_callee_types:
                    flow.call(ea, *_call_inputs(ins, planned))
                else:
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
    if coverage:
        coverage["status"] = ("observed" if observed else "incomplete" if coverage.get("truncated")
                              or coverage.get("unresolved") else "no_read_at_known_sites")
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
                else "Caller search incomplete" if report["caller_search"].get("status")=="incomplete"
                else "No read at known direct or pointer-slot sites"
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


def bounded_default(ea, text):
    """Match the warning register, unsigned bound and default edge to the same switch."""
    match = re.search(r"default case was optimized away because (\w+)\.\d+<(\d+)u", text, re.I)
    if not match or ida_ida.inf_get_procname() != "metapc":
        return False
    info = ida_nalt.get_switch_info(ea)
    if (not info or info.lowcase != 0 or info.ncases != int(match[2])
            or not 0 < ea - info.startea <= 96):
        return False
    cmp = info.startea
    branch = ida_bytes.next_head(cmp, ea)
    return (idc.print_insn_mnem(cmp) == "cmp"
            and idc.get_operand_type(cmp, 0) == ida_ua.o_reg
            and ida_idp.str2reg(idc.print_operand(cmp, 0)) == ida_idp.str2reg(match[1])
            and ida_idp.str2reg(match[1]) >= 0
            and idc.get_operand_type(cmp, 1) == ida_ua.o_imm
            and idc.get_operand_value(cmp, 1) + 1 == info.ncases
            and branch < ea and idc.print_insn_mnem(branch) in ("ja", "jnbe")
            and idc.get_operand_value(branch, 0) == info.defjump)


def unwritten_extra_registers(ea, declared, args):
    """A missing Win64 argument setup is a clue only. Live-ins can be legitimate."""
    if not (declared < min(4, len(args)) and ida_ida.inf_is_64bit()
            and ida_ida.inf_get_procname() == "metapc" and ida_ida.inf_get_filetype() == ida_ida.f_PE):
        return []
    func = ida_funcs.get_func(ea)
    if not func:
        return []
    for block in ida_gdl.FlowChart(func):
        if not block.start_ea <= ea < block.end_ea:
            continue
        written = set()
        for addr in idautils.Heads(block.start_ea, ea):
            ins = ida_ua.insn_t()
            if not ida_ua.decode_insn(ins, addr) or ida_idp.is_call_insn(ins):
                return []
            access = _accesses(ins)
            if access is None:
                return []
            written.update(access[1])
        result = []
        for i in range(declared, min(len(args), 4)):
            typ = args[i].type
            if typ.is_ptr() or typ.is_integral() or typ.is_enum():
                reg = ("rcx", "rdx", "r8", "r9")[i]
                if ida_idp.str2reg(reg) not in written:
                    result.append(reg)
        return result
    return []


def _constant_before(site, reg, depth=0, backedge=None):
    """Bounded x86 constant propagation for MOV and simple base+disp LEA."""
    if depth >= 3:
        return None
    ea = site
    floor = max(0, site - 320)
    traversed = set()
    for _ in range(72):
        prev = ida_bytes.prev_head(ea, floor)
        if prev >= ea or any(ref not in traversed and ref != prev and (ref, ea) != backedge
                             for ref in idautils.CodeRefsTo(ea, True)):
            return None
        ea = prev
        traversed.add(ea)
        ins = ida_ua.insn_t()
        if not ida_ua.decode_insn(ins, ea) or ida_idp.is_call_insn(ins):
            return None
        mnemonic = ins.get_canon_mnem()
        if mnemonic in ("jmp", "ret", "retn", "retf"):
            return None
        if mnemonic.startswith("j"):
            continue
        access = _accesses(ins)
        if not access:
            return None
        if reg not in access[1]:
            continue
        dst, src = ins.ops[0], ins.ops[1]
        if dst.type != ida_ua.o_reg or dst.reg != reg or ida_ua.get_dtype_size(dst.dtype) < 4:
            return None
        if mnemonic == "mov" and src.type == ida_ua.o_imm:
            return src.value
        if mnemonic == "lea" and src.type == ida_ua.o_displ:
            match = re.fullmatch(r"\[(\w+)\+[0-9A-Fa-f]+h?\]", idc.print_operand(ea, 1))
            if match:
                value = _constant_before(ea, ida_idp.str2reg(match[1]), depth + 1)
                if value is not None:
                    return value + src.addr
        return None


def _vector_store_loop(site, reg):
    """A full unrolled store group can straddle the cursor update."""
    if idc.print_operand(site, 0) != reg:
        return None
    op = idc.print_insn_mnem(site)
    step = None
    if op == "lea":
        if idc.print_operand(site, 1) != f"[{reg}+80h]":
            return None
    elif op == "add":
        if idc.get_operand_type(site, 1) == ida_ua.o_imm:
            if idc.get_operand_value(site, 1) != 128:
                return None
        elif idc.get_operand_type(site, 1) != ida_ua.o_reg or idc.print_operand(site, 1) == reg:
            return None
        else:
            step = idc.get_operand_value(site, 1)
    else:
        return None
    # Infer the stride from the backedge and all eight displacements. In
    # particular, do not report the ctree index multiplied by a guessed stride.
    for branch in idautils.Heads(site, site + 128):
        mnem = idc.print_insn_mnem(branch)
        if not mnem.startswith("j"):
            continue
        top = idc.get_operand_value(branch, 0)
        if mnem == "jmp" or not site - 160 <= top <= site:
            return None
        if step is not None and _constant_before(site, step, backedge=(branch, top)) != 128:
            return None
        offsets = []
        for ea in idautils.Heads(top, branch):
            if step is not None:
                ins = ida_ua.insn_t()
                if not ida_ua.decode_insn(ins, ea):
                    return None
                access = _accesses(ins)
                if not access or step in access[1]:
                    return None
            if ea == site:
                continue
            mnemonic = idc.print_insn_mnem(ea)
            if mnemonic.startswith(("j", "call", "ret")) or idc.print_operand(ea, 0) == reg:
                return None
            if mnemonic not in {"movups", "movdqu", "movaps", "movdqa", "movupd", "movapd"}:
                continue
            operand = idc.print_operand(ea, 0)
            match = re.search(r"\[" + re.escape(reg) + r"(?:([+-])([1-8]0)h)?\]$", operand)
            if match:
                offset = int(match[2] or "0", 16) * (-1 if match[1] == "-" else 1)
                offsets.append((ea, offset))
        if (len(offsets) == 8 and any(ea > site for ea, _ in offsets)
                and [n + (128 if ea > site else 0) for ea, n in offsets] == list(range(0, 128, 16))):
            return sorted(n for ea, n in offsets if ea > site)
        return None


def block_copy_offsets(site, reg):
    """Prove a 128-byte cursor advance with vector transfers."""
    if ida_ida.inf_get_procname() != "metapc":
        return None
    stores_after = _vector_store_loop(site, reg)
    if stores_after:
        return stores_after
    if idc.print_insn_mnem(site) != "lea":
        return None
    if idc.print_operand(site, 0) != reg or idc.print_operand(site, 1) != f"[{reg}+80h]":
        return None
    offsets, loads, stores = set(), 0, 0
    ea = site
    for _ in range(20):
        ea = ida_bytes.next_head(ea, site + 192)
        if ea >= site + 192:
            break
        op = idc.print_insn_mnem(ea)
        if op == "lea" and idc.print_operand(ea, 0) != reg:
            continue
        if op not in ("movups", "movdqu", "movaps", "movdqa"):
            break
        mem = 1 if idc.get_operand_type(ea, 0) == ida_ua.o_reg else 0
        operand = idc.print_operand(ea, mem)
        if "[" not in operand:
            break
        loads += mem
        stores += 1 - mem
        match = re.search(r"\[" + re.escape(reg) + r"-([1-8]0)h\]$", operand)
        if match:
            offsets.add(-int(match[1], 16))
    if loads >= 7 and stores >= 7 and offsets.issuperset(range(-112, 0, 16)):
        return sorted(offsets)
    return None
