"""Supplementary read-only evidence and verified recovery operations."""

import ida_bytes
import ida_funcs
from . import compat
import ida_hexrays as hx
import ida_ida
import ida_idaapi
import ida_nalt
import ida_segment
import ida_typeinf as ti
import ida_ua
import idautils

from .api_decomp_scan import Finding, _bare, _text

BAD = ida_idaapi.BADADDR


def pointer_windows(start):
    seg = ida_segment.getseg(start) or ida_segment.get_next_seg(start)
    while seg:
        if seg.type not in (ida_segment.SEG_BSS, ida_segment.SEG_XTRN):
            for ea in range(max(start, seg.start_ea), seg.end_ea, 4096):
                yield ea, min(ea + 4096, seg.end_ea)
        seg = ida_segment.get_next_seg(seg.start_ea)


def interior_pointers(start, end):
    width = 8 if ida_ida.inf_is_64bit() else 4 if ida_ida.inf_is_32bit_exactly() else 2
    byteorder = "big" if ida_ida.inf_is_be() else "little"
    lo, hi = ida_ida.inf_get_min_ea(), ida_ida.inf_get_max_ea()
    seg = ida_segment.getseg(start)
    if not seg:
        return
    stop = min(seg.end_ea, end + width - 1)
    data = ida_bytes.get_bytes(start, stop - start, ida_bytes.GMB_READALL)
    if not data:
        return
    for pos in range((-start) % width, min(end - start, len(data) - width + 1), width):
        target = int.from_bytes(data[pos : pos + width], byteorder)
        if not lo <= target < hi:
            continue
        ea = start + pos
        func = ida_funcs.get_func(target)
        if not func or func.start_ea == target or not ida_bytes.is_code(ida_bytes.get_flags(target)):
            continue
        if ida_bytes.is_code(
            ida_bytes.get_flags(ida_bytes.get_item_head(ea))
        ) or target in idautils.DataRefsFrom(ea):
            continue
        if all(ida_bytes.is_loaded(ea + j) for j in range(width)):
            yield Finding(
                rule="raw_code_pointer",
                status="review",
                function=None,
                ea=hex(ea),
                end_ea=hex(ea + width),
                global_ea=hex(ea),
                evidence=f"Unreferenced {width}-byte pointer to {target:#x} inside {func.start_ea:#x}",
            )


def table_overlap(ea):
    # Reject ordinary routines with callers or public entry points.
    if next(iter(idautils.CodeRefsTo(ea, False)), None) is not None:
        return
    seg = ida_segment.getseg(ea)
    func = ida_funcs.get_func(ea)
    if not seg or not func or func.end_ea - ea > 128 or ida_bytes.has_user_name(ida_bytes.get_flags(ea)):
        return
    left = ida_bytes.prev_head(ea, seg.start_ea)
    right = ida_bytes.next_head(func.end_ea - 1, seg.end_ea)
    if left == BAD or right != func.end_ea or ida_bytes.get_item_end(left) != ea:
        return
    if not all(ida_bytes.is_data(ida_bytes.get_flags(p)) for p in (left, right)):
        return
    stride = ida_bytes.get_item_size(left)
    if (
        stride in (2, 4, 8, 16, 32, 64)
        and (func.end_ea - ea) % stride == 0
        and all(
            ida_bytes.is_data(ida_bytes.get_flags(p))
            and ida_bytes.get_item_head(p) == p
            and ida_bytes.get_item_size(p) == stride
            for p in (left - stride, right, right + stride)
        )
    ):
        return f"Uncalled entry interrupts a sequence of {stride}-byte data items at {left:#x} and {right:#x}"


def table_arguments(scan, call):
    args = list(call.a)
    for i, arg in enumerate(args):
        base = _bare(arg)
        if base.op == hx.cot_ref:
            base = _bare(base.x)
        if base.op != hx.cot_obj or not ida_bytes.is_strlit(ida_bytes.get_flags(base.obj_ea)):
            continue
        ea = base.obj_ea
        size = ida_bytes.get_item_size(ea)
        if size > 32:
            continue
        # Prefer an explicit record pointer, otherwise require count + stride
        # in adjacent parameters and a fully mapped span larger than the string.
        details = ti.func_type_data_t()
        typed = (
            call.a.functype.get_func_details(details)
            and i < len(details)
            and details[i].type.is_ptr()
            and details[i].type.get_pointed_object().is_udt()
        )
        span = 0
        if i + 2 < len(args):
            count, stride = map(_bare, args[i + 1 : i + 3])
            if (
                count.op == stride.op == hx.cot_num
                and 2 <= count.numval() <= 65536
                and 2 <= stride.numval() <= 1024
            ):
                span = count.numval() * stride.numval()
        if typed or (span > size and span <= ida_segment.getseg(ea).end_ea - ea):
            scan.add(
                "table_argument",
                scan.anchor(call),
                f"Short string at {ea:#x} ({size} bytes) used as argument {i} of {_text(call, scan.cf)}. "
                + ("Signature expects a record pointer" if typed else f"Candidate table extent {span} bytes"),
                subject=hex(ea),
            )


def function_type(typ):
    t = typ.get_pointed_object() if typ.is_funcptr() else typ
    return t if t.is_func() else None


def call_source(expr):
    """Retain the typed source behind a cast, array index or typed dereference."""
    from .api_workflow import _member

    node = _bare(expr)
    for _ in range(10):
        member = _member(node)
        if member:
            typ = member[3]
            for _ in range(5):
                if typ.is_funcptr():
                    return typ, member[0] + "." + member[1]
                if not typ.is_ptr_or_array():
                    break
                typ = typ.get_ptrarr_object()
        if node.op not in (hx.cot_idx, hx.cot_ptr, hx.cot_ref):
            break
        node = _bare(node.x)
    return None, None


def call_analysis(cf, call):
    from . import compat

    source, origin = call_source(call.x)
    declared = function_type(source if source is not None else _bare(call.x).type)
    effective = call.a.functype
    original, current = ti.func_type_data_t(), ti.func_type_data_t()
    if declared is None or not declared.get_func_details(original) or not effective.get_func_details(current):
        return {}
    cc = compat.SDK.calling_convention
    choices = {
        getattr(ti, "CM_CC_" + name.upper(), -1): name
        for name in ("cdecl", "stdcall", "fastcall", "thiscall", "pascal")
    }
    reasons = []
    a, b = cc(original), cc(current)
    if a in choices and b in choices and a != b:
        reasons.append(f"declared {choices[a]}, effective {choices[b]}")
    if original.is_vararg_cc():
        if len(call.a) < len(original):
            minimum = compat.variadic_minimum(original)
            if len(call.a) < minimum:
                reasons.append(f"at least {minimum} declared vs {len(call.a)} passed (variadic)")
    elif len(call.a) != len(original):
        hidden = [i for i, p in enumerate(original) if p.flags & ti.FAI_HIDDEN]
        if len(original) - len(hidden) != len(call.a):
            reasons.append(f"{len(original)} declared vs {len(call.a)} passed, hidden={hidden}")
    win64 = (
        ida_ida.inf_is_64bit()
        and ida_ida.inf_get_procname() == "metapc"
        and ida_ida.inf_get_filetype() == ida_ida.f_PE
    )
    if win64 and origin and a == ti.CM_CC_STDCALL and (reasons or call.x.op == hx.cot_cast):
        reasons.append("Check the Win64 field declaration against the x64 ABI")
    slots = []
    for i, arg in enumerate(call.a):
        if not win64 or i < 4:
            continue
        base = _bare(arg)
        if base.op != hx.cot_ptr:
            continue
        address = _bare(base.x)
        if address.op != hx.cot_ref:
            continue
        var = _bare(address.x)
        if var.op != hx.cot_var:
            continue
        local = cf.get_lvars()[var.v.idx]
        if (
            not local.is_stk_var()
            or not local.type().is_integral()
            or not 0 < local.width < base.type.get_size()
        ):
            continue
        slots.append(
            dict(
                index=i,
                name=local.name,
                ty=str(local.type()),
                width=local.width,
                read=base.type.get_size(),
                trusted=bool(local.has_user_type),
            )
        )
    return dict(
        declared=str(declared),
        effective=str(effective),
        origin=origin,
        declared_cc=choices.get(a, str(a)),
        effective_cc=choices.get(b, str(b)),
        reasons=reasons,
        stack_slots=slots,
    )


def convention_findings(scan, call):
    info = call_analysis(scan.cf, call)
    if info and (info["reasons"] or info["stack_slots"]):
        scan.add(
            "calling_convention",
            scan.anchor(call),
            f"{info['origin'] or _text(call.x, scan.cf)} declared {info['declared']}, effective {info['effective']}. "
            f"{', '.join(info['reasons'])} Wide stack reads: {info['stack_slots']}",
        )


def corrected_pointer(cf, call, ptr, cc, stack):
    from . import compat
    typ = function_type(ptr)
    details = ti.func_type_data_t()
    if (
        not typ
        or not typ.get_func_details(details, ti.GTD_NO_ARGLOCS)
        or details.is_vararg_cc()
        or compat.SDK.user_convention(details)
    ):
        raise ValueError("A fixed standard calling convention is required")
    if cc:
        if ida_ida.inf_get_procname() != "metapc" or cc not in ("cdecl", "fastcall", "stdcall", "thiscall"):
            raise ValueError("Select cdecl, fastcall, stdcall or thiscall on x86/x64")
        compat.SDK.set_convention(details, getattr(ti, "CM_CC_" + cc.upper()))
    changes = []
    if stack:
        from .utils import get_type_by_name

        for slot in call_analysis(cf, call).get("stack_slots", []):
            i = slot["index"]
            if not slot["trusted"] or i >= len(details) or not details[i].type.is_integral():
                continue
            if details[i].type.get_size() not in (slot["width"], slot["read"]):
                continue
            details[i].type = get_type_by_name(slot["ty"])
            changes.append(i)
    fn, ptr = ti.tinfo_t(), ti.tinfo_t()
    if not fn.create_func(details) or not ptr.create_ptr(fn):
        raise ValueError("Cannot construct corrected pointer")
    return str(ptr), changes


def _verified_writes(ea, cache, path=()):
    from .sync import IDAError
    from .recovery_evidence import machine
    import ida_idp

    if ea in path or len(path) >= 12 or len(cache) >= 512:
        raise IDAError("Recursive or excessive call graph")
    if ea in cache:
        return cache[ea]
    func = ida_funcs.get_func(ea)
    if not func or func.start_ea != ea:
        raise IDAError("Unknown call target")
    report = machine(func)
    if report["undecoded"]:
        raise IDAError("Undecoded register effects")
    regs = set(report["written"])
    width = 8 if ida_ida.inf_is_64bit() else 4
    returns = False
    for site in idautils.FuncItems(ea):
        ins = ida_ua.insn_t()
        if not ida_ua.decode_insn(ins, site):
            raise IDAError("Incomplete instruction")
        if ida_idp.is_call_insn(ins):
            from .control_evidence import static_callee
            target=static_callee(ins)
            if target is None:
                raise IDAError(f"Unknown indirect call effects at {site:#x}")
            # A direct self-call contributes the same register set as this
            # body. Finish checking every instruction and non-self callee
            # before caching it. Mutual recursion still fails the path guard.
            if target == ea and ins.ops[0].type == ida_ua.o_near:
                continue
            regs.update(_verified_writes(target, cache, path + (ea,)))
            continue
        if ins.get_canon_mnem() in ("ret", "retn", "retf"):
            returns = True
        elif (
            ins.get_canon_feature() & ida_idp.CF_JUMP
            or ins.get_canon_mnem().startswith("j")
            and (ins.ops[0].type != ida_ua.o_near or not compat.function_contains(func, ins.ops[0].addr))
        ):
            raise IDAError("Unresolved branch or tail transfer")
        # Refuse SIMD, x87 and other non-GP writes instead of claiming they are preserved.
        accesses = ida_idp.reg_accesses_t()
        if ida_idp.ph_get_reg_accesses(accesses, ins, 0) > 0:
            for a in accesses:
                if not a.access_type & ida_idp.WRITE_ACCESS:
                    continue
                name = (ida_idp.get_reg_name(a.regnum, width) or "").lower()
                if a.range.bitsize() > 64 or name.startswith(("xmm", "ymm", "zmm", "mm", "st")):
                    raise IDAError("Non-GP writes require manual review")
    if not returns:
        raise IDAError("No verified return")
    cache[ea] = regs
    return regs


def spoils_plan(entries, preview):
    from . import api_workflow as w, compat, api_formats
    from .sync import IDAError
    from .recovery_evidence import located

    cache = {}

    plans = []
    result = dict(preview=preview, rows=[])
    for ea in entries:
        func = ida_funcs.get_func(ea)
        old = ti.tinfo_t()
        if not func or not ida_nalt.get_tinfo(old, ea) or not old.is_func() or old.is_user_cc():
            raise IDAError("Expected an explicit ordinary function signature")
        details = located(old)
        if details is None or details.flags & ti.FTI_SPOILED:
            raise IDAError("Select a function with no existing spoil declaration")
        regs = _verified_writes(ea, cache)
        clause = "__spoils<" + ",".join(sorted(regs)) + ">"
        dummy = compat.function_signature(f"void {clause} __cdecl checked(void);")
        sample = located(dummy)
        if sample is None or not sample.flags & ti.FTI_SPOILED:
            raise IDAError("SDK did not accept the register list")
        details.spoiled = sample.spoiled
        details.flags |= ti.FTI_SPOILED
        updated = ti.tinfo_t()
        if not updated.create_func(details) or "__spoils" not in str(updated):
            raise IDAError("Spoil annotation was not retained")
        plans.append((ea, updated))
        result["rows"].append(dict(addr=hex(ea), before=str(old), after=str(updated), written=sorted(regs)))

    def commit():
        for ea, typ in plans:
            stored = ti.tinfo_t()
            if (
                not ti.apply_tinfo(ea, typ, ti.TINFO_DEFINITE)
                or not ida_nalt.get_tinfo(stored, ea)
                or str(stored) != str(typ)
            ):
                raise IDAError("Spoil annotation failed readback")
            hx.mark_cfunc_dirty(ea)
            w._tree(ea)

    return result if preview else api_formats._undoable(result, commit)


def store_position(cf, left):
    from .api_decomp_scan import _number
    from .utils import local_id

    pos = left.m if left.op == hx.cot_memptr else 0
    base = left.x
    if left.op == hx.cot_idx:
        index = _number(left.y)
        if index is None:
            return {}
        pos += index * left.type.get_size()
    node = _bare(base)
    if node.op == hx.cot_add:
        n = _number(node.y)
        if n is None:
            return {}
        scale = node.x.type.get_ptrarr_objsize() if node.x.type.is_ptr_or_array() else 1
        if not 0 < scale <= 1048576:
            return {}
        pos += n * scale
        node = _bare(node.x)
    if node.op != hx.cot_var:
        return {}
    return dict(base=local_id(cf.entry_ea, cf.get_lvars()[node.v.idx]), offset=pos)


def emitted_value(cf, node, args, depth=0):
    """Fold only side-effect-free integer operations of known width."""
    if depth > 20:
        return None
    size = node.type.get_size()
    if size not in (1, 2, 4, 8):
        return None
    bits = 8 * size
    if node.op == hx.cot_num:
        value = node.numval()
    elif node.op == hx.cot_var and node.v.idx in cf.argidx:
        value = args.get(cf.get_lvars()[node.v.idx].name)
        if type(value) is not int:
            return None
    elif node.op in (hx.cot_cast, hx.cot_bnot, hx.cot_neg):
        value = emitted_value(cf, node.x, args, depth + 1)
        if value is None:
            return None
        if node.op == hx.cot_bnot:
            value = ~value
        if node.op == hx.cot_neg:
            value = -value
    else:
        import operator

        fn = {
            hx.cot_add: operator.add,
            hx.cot_sub: operator.sub,
            hx.cot_mul: operator.mul,
            hx.cot_bor: operator.or_,
            hx.cot_band: operator.and_,
            hx.cot_xor: operator.xor,
            hx.cot_shl: operator.lshift,
            hx.cot_sshr: operator.rshift,
            hx.cot_ushr: operator.rshift,
        }.get(node.op)
        if not fn:
            return None
        x = emitted_value(cf, node.x, args, depth + 1)
        y = emitted_value(cf, node.y, args, depth + 1)
        if x is None or y is None:
            return None
        if node.op in (hx.cot_shl, hx.cot_sshr, hx.cot_ushr) and not 0 <= y < bits:
            return None
        if node.op == hx.cot_ushr:
            x &= (1 << bits) - 1
        value = fn(x, y)
    value &= (1 << bits) - 1
    if node.type.is_signed() and value & (1 << (bits - 1)):
        value -= 1 << bits
    return value


def known_bits(cf, node, args, depth=0):
    """Return value and proven bits without filling unknown bytes with zero."""
    size = node.type.get_size()
    if depth>16 or size not in (1,2,4,8):
        return 0,0
    full=(1<<(size*8))-1
    value=emitted_value(cf,node,args)
    if value is not None:
        return value & full,full
    if node.op not in (hx.cot_cast,hx.cot_bnot,hx.cot_band,hx.cot_bor,hx.cot_xor,hx.cot_shl,hx.cot_ushr):
        return 0,0
    x,m=known_bits(cf,node.x,args,depth+1)
    if node.op==hx.cot_cast:
        src=node.x.type.get_size()
        if 0<src<size and node.x.type.is_unsigned():
            m |= full ^ ((1<<(8*src))-1)
        return x&full,m&full
    if node.x.type.is_unsigned() and 0<node.x.type.get_size()<size:
        m |= full ^ ((1<<(8*node.x.type.get_size()))-1)
    if node.op==hx.cot_bnot:
        return ~x&m&full,m&full
    if node.op in (hx.cot_shl,hx.cot_ushr):
        count=emitted_value(cf,node.y,args)
        if count is None or not 0<=count<size*8:
            return 0,0
        if node.op==hx.cot_shl:
            return (x<<count)&full, ((m<<count)|((1<<count)-1))&full
        return x>>count,(m>>count)|(full^(full>>count))
    y,n=known_bits(cf,node.y,args,depth+1)
    if node.y.type.is_unsigned() and 0<node.y.type.get_size()<size:
        n |= full ^ ((1<<(8*node.y.type.get_size()))-1)
    if node.op==hx.cot_band:
        return x&y&full, ((m&n)|(m&~x)|(n&~y))&full
    if node.op==hx.cot_bor:
        return (x|y)&full, ((m&n)|x|y)&full
    return (x^y)&m&n&full,m&n&full


def _linear_gap(previous, current):
    import ida_idp

    pos = ida_bytes.get_item_end(previous)
    if not pos <= current <= pos + 128:
        return False
    while pos < current:
        ins = ida_ua.insn_t()
        if not ida_ua.decode_insn(ins, pos) or ida_bytes.has_xref(ida_bytes.get_flags(pos)):
            return False
        if (
            ins.get_canon_mnem()
            not in ("mov", "add", "sub", "and", "or", "xor", "lea", "movzx", "movsx", "shl", "shr", "imul")
            or ins.ops[0].type != ida_ua.o_reg
            or ins.get_canon_feature() & (ida_idp.CF_STOP | ida_idp.CF_JUMP)
        ):
            return False
        pos += ins.size
    return pos == current


def store_runs(rows, decoder):
    """Combine adjacent stores only when both addresses and code are contiguous."""
    groups = []
    for row in rows:
        if not row.get("base"):
            groups.append([])
            continue
        prev = groups[-1][-1] if groups and groups[-1] else None
        if not (
            prev
            and prev["function"] == row["function"]
            and prev["base"] == row["base"]
            and prev["offset"] + len(prev["data"]) // 2 == row["offset"]
            and _linear_gap(int(prev["addr"], 0), int(row["addr"], 0))
            and not ida_bytes.has_xref(ida_bytes.get_flags(int(row["addr"], 0)))
        ):
            groups.append([])
        groups[-1].append(row)
    result = []
    for run in groups:
        if len(run) < 2:
            continue
        pattern="".join(r["data"] for r in run)
        if "?" in pattern:
            result.append(dict(base=run[0]["base"],offset=run[0]["offset"],sites=[r["addr"] for r in run],
                               data=pattern,unresolved=True))
            continue
        data = bytes.fromhex(pattern)
        combined = dict(
            base=run[0]["base"], offset=run[0]["offset"], sites=[r["addr"] for r in run], data=data.hex()
        )
        if decoder:
            decoded = list(decoder.disasm_lite(data, 0))
            combined.update(
                instructions=[f"{mn} {operands}".rstrip() for _, _, mn, operands in decoded],
                undecoded=len(data) - sum(n for _, n, _, _ in decoded),
            )
        result.append(combined)
    return result


def alias_origins(cf):
    """Only propagate whole-pointer copies with a unique, unmodified source."""
    from collections import defaultdict

    definitions = defaultdict(list)
    for item in cf.treeitems:
        if not item.is_expr():
            continue
        expr = item.cexpr
        if not hx.is_assignment(expr.op) and expr.op not in (
            hx.cot_preinc,
            hx.cot_predec,
            hx.cot_postinc,
            hx.cot_postdec,
            hx.cot_ref,
        ):
            continue
        left = _bare(expr.x)
        if left.op != hx.cot_var:
            continue
        source = _bare(expr.y) if expr.op == hx.cot_asg else None
        definitions[left.v.idx].append(source)

    def origin(node, seen=frozenset()):
        node = _bare(node)
        if node.op == hx.cot_var:
            idx = node.v.idx
            if idx in seen or len(seen) >= 32:
                return None
            if idx in cf.argidx:
                if definitions[idx]:
                    return None
                return ("arg", list(cf.argidx).index(idx))
            if not definitions[idx] or any(d is None for d in definitions[idx]):
                return None
            roots = {origin(d, seen | {idx}) for d in definitions[idx]}
            return roots.pop() if len(roots) == 1 else None
        if node.op in (hx.cot_ref, hx.cot_memref, hx.cot_memptr):
            return origin(node.x, seen)
        if node.op in (hx.cot_add, hx.cot_sub, hx.cot_idx) and _bare(node.y).op == hx.cot_num:
            return origin(node.x, seen)
        if node.op == hx.cot_obj:
            return ("global", node.obj_ea)

    return origin


def follow_fields(entries, argument, global_ea, depth, struct, field, writes_only):
    from . import api_workflow as w
    from .sync import operation_progress, IDASyncError, CancelledError
    from collections import deque

    if not 1 <= depth <= 8 or (argument >= 0) == (global_ea is not None):
        raise w.IDAError("Follow one argument or global at depth 1..8")
    root = ("global", global_ea) if global_ea is not None else ("arg", argument)
    queue = deque((ea, root, [], {}, set()) for ea in entries)
    clipped = False
    traversed = 0
    seen = set()
    rows, errors = [], []
    while queue and traversed < 200 and len(rows) < 1000:
        ea, wanted, path, values, ancestors = queue.popleft()
        traversed += 1
        if (ea, wanted) in ancestors:
            clipped = True
            continue
        seen.add((ea, wanted))
        operation_progress(ea)
        try:
            cf = w._tree(ea)
            resolve = alias_origins(cf)
            parents = w._parents(cf)

            def constant(node):
                if node.op == hx.cot_num:
                    return _text(node, cf)
                if node.op == hx.cot_var:
                    source = resolve(node)
                    if source and source[0] == "arg":
                        return values.get(source[1])
                return None
            for item in cf.treeitems:
                if not item.is_expr():
                    continue
                expr = item.cexpr
                if expr.op == hx.cot_call:
                    callee = _bare(expr.x)
                    target = ida_funcs.get_func(callee.obj_ea) if callee.op == hx.cot_obj else None
                    for i, arg in enumerate(expr.a):
                        if resolve(arg) == wanted:
                            if not target or target.start_ea != callee.obj_ea or len(path) >= depth or len(queue)>=2048:
                                clipped = True
                                continue
                            queue.append(
                                (
                                    target.start_ea,
                                    ("arg", i),
                                    path
                                    + [
                                        dict(
                                            function=hex(ea),
                                            site=hex(expr.ea),
                                            argument=i,
                                            expression=_text(arg, cf),
                                        )
                                    ],
                                    {j:constant(x) for j,x in enumerate(expr.a)},
                                    ancestors | {(ea,wanted)},
                                )
                            )
                    continue
                member = w._member(expr)
                if member:
                    owner, name, pos, typ = member
                    if (struct and struct != owner) or (field and field != name):
                        continue
                    row = dict(struct=owner, field=name, offset=pos, type=str(typ))
                    base = expr.x
                elif not struct and not field and expr.op in (hx.cot_ptr, hx.cot_idx, hx.cot_obj):
                    row = {}
                    base = expr if expr.op == hx.cot_obj else expr.x
                else:
                    continue
                if resolve(base) != wanted:
                    continue
                parent = parents.get(expr.index)
                role = w._access_role(expr, parent)
                if writes_only and role not in ("write", "read_write"):
                    continue
                if role in ("write", "read_write") and hx.is_assignment(parent.op):
                    literal = constant(parent.y) if parent.op == hx.cot_asg else None
                    row["value"] = literal or _text(parent.y, cf)
                    row["value_known"] = literal is not None
                elif role == "read_write":
                    row["value_known"] = False
                rows.append(
                    dict(
                        row,
                        function=hex(ea),
                        ea=w._anchor(expr, parents),
                        path=path,
                        access=role,
                        expression=_text(parent if parent is not None else expr, cf),
                    )
                )
                if len(rows) >= 1000:
                    break
        except (CancelledError, IDASyncError):
            raise
        except Exception as exc:
            errors.append(dict(addr=hex(ea), error=str(exc)))
    return dict(
        rows=rows, functions_scanned=len(seen), errors=errors, truncated=bool(clipped or errors or queue or len(rows) >= 1000)
    )


def choose_evidence(votes, majority):
    """Count each site once per candidate. Ambiguous names cannot win by insertion order."""
    from collections import defaultdict, Counter

    groups = defaultdict(dict)
    for typ, name, site, operand in votes:
        groups[typ][site, operand] = name
    candidates = []
    for typ, by_site in groups.items():
        names = Counter(x for x in by_site.values() if x)
        top = names.most_common(2)
        chosen = top[0][0] if top and (len(top) == 1 or top[0][1] > top[1][1]) else None
        sites = sorted(set(site for site, _ in by_site))
        candidates.append(dict(ty=typ, name=chosen, site=sites[0], votes=len(sites), sites=sites[:20]))
    candidates.sort(key=lambda c: (-c["votes"], c["ty"]))
    if len(candidates) == 1:
        return candidates[0]
    if majority and candidates[0]["votes"] > sum(c["votes"] for c in candidates[1:]):
        return dict(candidates[0], alternatives=candidates[1:])
    return dict(conflict=candidates)
