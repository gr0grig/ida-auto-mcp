"""Reviewed IDB-local Hex-Rays repairs. Never patch machine instructions."""

import json
import hashlib

import ida_bytes
import ida_funcs
import ida_idaapi
import ida_hexrays as h
import ida_netnode
import ida_ua
import idautils

from .sync import IDAError

_NODE = "$ ida_auto_mcp.ctree.v1"
_hook = None
_pending = {}


def _digest(ea):
    digest = hashlib.sha256()
    for lo, hi in idautils.Chunks(ea):
        raw = ida_bytes.get_bytes(lo, hi - lo)
        if not raw:
            raise IDAError("Unreadable chunk")
        digest.update(f"{lo}:{hi}:".encode())
        digest.update(raw)
    return digest.hexdigest()


_LIMIT = 1024 * 1024
_observed = {}


def _storage(ea, create=False):
    return ida_netnode.netnode(f"{_NODE}.{ea:x}", 0, create)


_RECORD_FIELDS = {
    "array_loads": {"anchor": str, "source": str, "target": str, "field": int, "stride": int, "layout": str},
    "indexes": {"local": str, "width": int, "count": int},
    "stack_addresses": {"local": str, "offset": int, "anchor": str, "count": int},
    "movd_zext": {},
    "register_copy": {},
    "stream64": {},
    "low_byte": {},
    "separate": {"load": str, "second": str, "width": int},
    "virtual": {"table": str},
    "registers": {"name": str, "local": str, "type": str},
    "calls": {"type": str},
    "stores": {"anchor": str, "stack": int, "offset": int, "width": int, "type": str},
}


def _checked_records(info):
    """Validate both inline and banked records before passing them to Hex-Rays."""
    if not isinstance(info, dict) or not isinstance(info.get("digest"), str):
        raise ValueError("Invalid repair directory")
    digest = info["digest"]
    if len(digest) != 64 or len(bytes.fromhex(digest)) != 32:
        raise ValueError("Invalid repair digest")
    for kind, fields in _RECORD_FIELDS.items():
        records = info.get(kind, {})
        if not isinstance(records, dict):
            raise ValueError(f"Invalid {kind} collection")
        for key, record in records.items():
            if (
                not isinstance(record, dict)
                or record.get("site") != key
                or not 0 <= int(key, 0) < ida_idaapi.BADADDR
                or any(type(record.get(field)) is not typ for field, typ in fields.items())
            ):
                raise ValueError(f"Invalid {kind} record")
            if kind == "array_loads" and not (
                0 <= int(record["anchor"], 0) < int(key, 0)
                and 0 <= int(record["source"], 0) < int(record["target"], 0) < ida_idaapi.BADADDR
                and 0 <= record["field"] <= record["stride"] - 8 and record["layout"]
            ):
                raise ValueError("Invalid array load")
            if kind == "stack_addresses" and not (
                0 <= int(record["anchor"], 0) < ida_idaapi.BADADDR
                and record["offset"] >= 0 and record["count"] > 0 and record["local"]
            ):
                raise ValueError("Invalid stack address repair")
            if kind == "separate" and not (
                int(key, 0) < int(record["load"], 0) < int(record["second"], 0) < ida_idaapi.BADADDR
                and record["width"] in (1, 2, 4, 8)
            ):
                raise ValueError("Invalid separated store range")
            if kind == "stores" and (
                not 0 <= int(record["anchor"], 0) < ida_idaapi.BADADDR or record["width"] not in (1, 2, 4, 8)
            ):
                raise ValueError("Invalid store range")
    return info


def _read(ea, strict=False):
    try:
        raw = ida_netnode.netnode(_NODE).supval(ea, "R")
        if not raw:
            return {}
        info = json.loads(raw)
        if not isinstance(info, dict) or "bank" not in info:
            return _checked_records(info)
        bank = info["bank"]
        node = _storage(ea)
        if bank not in ("B", "C") or not 0 < node.blobsize(0, bank) <= _LIMIT:
            raise ValueError("Invalid repair storage")
        blob = node.getblob(0, bank)
        if not blob or hashlib.sha256(blob).hexdigest() != info["sha256"]:
            raise ValueError("Repair checksum mismatch")
        return _checked_records(json.loads(blob))
    except (ValueError, TypeError, KeyError, RuntimeError) as exc:
        if strict:
            raise IDAError(f"Cannot load repairs for {ea:#x}: {exc}") from exc
        return {}


def _persist(ea, raw):
    directory = ida_netnode.netnode(_NODE, 0, True)
    if len(raw) > _LIMIT:
        raise IDAError("Repair set exceeds 1 MiB")
    if len(raw) > 1000:
        # Keep the active bank intact until the replacement reads back byte for byte.
        previous = json.loads(directory.supval(ea, "R") or b"{}")
        bank = "C" if previous.get("bank") == "B" else "B"
        node = _storage(ea, True)
        node.delblob(0, bank)
        if not node.setblob(raw, 0, bank) or node.getblob(0, bank) != raw:
            raise IDAError("Repair staging failed")
        raw = json.dumps(dict(bank=bank, sha256=hashlib.sha256(raw).hexdigest())).encode()
    if not directory.supset(ea, raw, "R") or directory.supval(ea, "R") != raw:
        raise IDAError("Repair directory write failed")


def save(ea, kind, records):
    edits = _read(ea, strict=True)
    if edits and edits["digest"] != _digest(ea):
        raise IDAError("Function changed since the previous repair")
    edits.update(digest=_digest(ea))
    sites = edits.setdefault(kind, {})
    for record in records:
        sites[record["site"]] = record
    raw = json.dumps(edits, separators=(",", ":")).encode()
    _persist(ea, raw)
    install()
    h.mark_cfunc_dirty(ea)


def _tree_items(cf):
    exprs = []
    blocks = []

    class Gather(h.ctree_visitor_t):
        def visit_expr(self, e):
            exprs.append(e)
            return 0

        def visit_insn(self, ins):
            if ins.op == h.cit_block:
                blocks.append(ins.cblock)
            return 0

    Gather(h.CV_FAST).apply_to(cf.body, None)
    return exprs, blocks


def _field(expr, pos):
    for _ in range(16):
        typ = expr.type
        if typ.is_integral() and pos == 0 and 1 <= typ.get_size() <= 8:
            return expr
        if not typ.is_struct():
            return None
        _, m = typ.get_udm_by_offset(pos * 8)
        if not m or m.offset % 8 or m.size != 8 * m.type.get_size() or not m.name:
            return None
        ref = h.cexpr_t()
        ref.op = h.cot_memref
        ref.x = expr
        ref.m = m.offset // 8
        ref.type = m.type
        pos -= ref.m
        expr = ref


def _insert_store(cf, record):
    ea = int(record["site"], 0)
    anchor = int(record["anchor"], 0)
    exprs, blocks = _tree_items(cf)
    if any(h.is_assignment(x.op) and x.ea == ea for x in exprs):
        return
    matches = [(b, i) for b in blocks for i, stmt in enumerate(b) if stmt.ea == anchor]
    if len(matches) != 1:
        return
    block, index = matches[0]
    var = next(
        (
            x
            for x in exprs
            if x.op == h.cot_var
            and cf.get_lvars()[x.v.idx].is_stk_var()
            and cf.get_lvars()[x.v.idx].get_stkoff() == record["stack"]
            and str(x.type) == record["type"]
        ),
        None,
    )
    if var is None:
        return
    ins = ida_ua.insn_t()
    if not ida_ua.decode_insn(ins, ea) or ins.get_canon_mnem() != "mov" or ins.ops[1].type != ida_ua.o_imm:
        return
    from .recovery_evidence import machine, missing_stores

    fn = ida_funcs.get_func(cf.entry_ea)
    if not any(
        site == ea and v.get_stkoff() == record["stack"] and pos == record["offset"] and w == record["width"]
        for site, v, pos, w in missing_stores(cf, machine(fn), set())
    ):
        return
    offset = 0
    statements = []
    while offset < record["width"]:
        lhs = _field(h.cexpr_t(var), record["offset"] + offset)
        if lhs is None:
            return
        size = lhs.type.get_size()
        if size + offset > record["width"]:
            return
        value = (ins.ops[1].value >> (8 * offset)) & ((1 << (8 * size)) - 1)
        rhs = h.make_num(value, cf, ea, 1, 0, size)
        rhs.type = lhs.type
        assignment = h.cexpr_t()
        assignment.op = h.cot_asg
        assignment.ea = ea
        assignment.type = lhs.type
        assignment.x = lhs
        assignment.y = rhs
        stmt = h.cinsn_t()
        stmt.op = h.cit_expr
        stmt.ea = ea
        stmt.cexpr = assignment
        statements.append(stmt)
        offset += size
    it = block.begin()
    for _ in range(index):
        next(it)
    for stmt in statements:
        block.insert(it, stmt)
    return True


def _restore_win64_cc(cf, saved):
    """build_callinfo can emit stdcall on Win64. Require identical non-CC type details."""
    import ida_nalt
    import ida_typeinf as ti
    from . import compat

    for call in _tree_items(cf)[0]:
        if call.op != h.cot_call:
            continue
        row = _pending.get(call.ea) or saved.get(hex(call.ea))
        if not row:
            continue
        op = ti.tinfo_t()
        if not ida_nalt.get_op_tinfo(op, call.ea, 0) or not op.is_funcptr() or str(op) != row["type"]:
            continue
        expected = op.get_pointed_object()
        actual = call.a.functype
        if actual.equals_to(expected) or len(call.a) != expected.get_nargs():
            continue
        d, w = ti.func_type_data_t(), ti.func_type_data_t()
        if not actual.get_func_details(d, ti.GTD_NO_ARGLOCS) or not expected.get_func_details(
            w, ti.GTD_NO_ARGLOCS
        ):
            continue
        if (
            compat.SDK.calling_convention(d) != ti.CM_CC_STDCALL
            or compat.SDK.calling_convention(w) != ti.CM_CC_FASTCALL
        ):
            continue
        compat.SDK.set_convention(d, ti.CM_CC_FASTCALL)
        test = ti.tinfo_t()
        if test.create_func(d) and test.equals_to(expected):
            call.a.functype = expected
            if call.x.op == h.cot_cast:
                call.x.type = op


def _stack_lea(cf, site):
    """Match only LEA r64,[rsp+disp] with no index, segment or address-size override."""
    import ida_frame
    import ida_ida

    ins = ida_ua.insn_t()
    fn = ida_funcs.get_func(site)
    if (not fn or fn.start_ea != cf.entry_ea or ida_ida.inf_get_procname() != "metapc"
            or not ida_ida.inf_is_64bit() or not ida_bytes.is_code(ida_bytes.get_flags(site))
            or not ida_ua.decode_insn(ins, site) or ins.get_canon_mnem() != "lea"):
        return
    raw = ida_bytes.get_bytes(site, ins.size)
    if (not raw or len(raw) not in (5, 8) or raw[0] not in (0x48, 0x4C)
            or raw[1] != 0x8D or raw[2] & 0xC7 not in (0x44, 0x84) or raw[3] != 0x24):
        return
    disp = int.from_bytes(raw[4:], "little", signed=True)
    offset = ida_frame.calc_stkvar_struc_offset(fn, ins, 1)
    if offset == ida_idaapi.BADADDR or disp <= 0:
        return
    return offset + cf.get_stkoff_delta(), disp


def _byte_array_base(ref, variables):
    if (ref.op != h.cot_var or not ref.type.is_ptr() or ref.type.get_size() != 8
            or ref.type.get_pointed_object().get_size() != 1):
        return None
    var = variables[ref.v.idx]
    if (var.is_stk_var() and var.type().is_array()
            and var.type().get_array_element().get_size() == 1):
        return var
    return None


def _stack_plan(cf, site):
    from .utils import local_id
    target = _stack_lea(cf, site)
    if not target:
        return
    stack, disp = target
    exprs, _ = _tree_items(cf)
    variables = cf.get_lvars()
    found = [e for e in exprs if e.ea == site and e.op == h.cot_add]
    if not found:
        return
    for e in found:
        if (e.x.op != h.cot_var or e.y.op != h.cot_num or e.y.numval() != disp
                or not e.type.is_integral() or e.type.get_size() != 4 or e.x.type.get_size() != 4):
            return
        sp = variables[e.x.v.idx]
        if not sp.is_reg1() or sp.get_reg1() != h.reg2mreg(4):
            return
    anchors = {}
    for ref in exprs:
        if (ref.op != h.cot_ref or ref.x.op != h.cot_idx or ref.x.x.op != h.cot_var
                or ref.x.y.op != h.cot_num or ref.ea == site or ref.x.type.get_size() != 1):
            continue
        var = variables[ref.x.x.v.idx]
        pos = ref.x.y.numval()
        if (var.is_stk_var() and var.type().is_array() and pos < var.type().get_size()
                and var.get_stkoff() + pos == stack and _stack_lea(cf, ref.ea) == target):
            anchors[(ref.ea, ref.x.x.v.idx, pos)] = ref
    if not anchors:
        # Hex-Rays prints the zero-offset address as an array decaying
        # to a pointer. Require a second LEA with the same frame slot and
        # displacement. Several uses must identify exactly one local.
        for ref in exprs:
            if ref.ea == site or ref.ea == ida_idaapi.BADADDR:
                continue
            var = _byte_array_base(ref, variables)
            if (var is not None and var.get_stkoff() == stack
                    and _stack_lea(cf, ref.ea) == target):
                anchors[(ref.ea, ref.v.idx, 0)] = ref
        if len({idx for _, idx, _ in anchors}) != 1:
            return
    elif len(anchors) != 1:
        return
    anchor, idx, pos = min(anchors)
    ref = anchors[anchor, idx, pos]
    return dict(site=hex(site), anchor=hex(anchor), local=local_id(cf.entry_ea, variables[idx]),
                offset=pos, count=len(found)), found, ref


def _fix_stack_address(cf, record):
    plan = _stack_plan(cf, int(record["site"], 0))
    if not plan or plan[0] != record:
        return False
    for expr in plan[1]:
        address = h.cexpr_t(plan[2])
        address.ea = expr.ea
        cast = _cast(address, expr.type)
        cast.ea = expr.ea
        expr.assign(cast)
    return True


def _verified_stack_address(cf, record):
    from .utils import local_id
    site = int(record["site"], 0)
    count = 0
    for expr in _tree_items(cf)[0]:
        if expr.ea != site:
            continue
        if expr.op == h.cot_add:
            return False
        if expr.op != h.cot_cast:
            continue
        ref = expr.x
        if not expr.type.is_integral() or expr.type.get_size() != 4:
            return False
        if ref.op == h.cot_var and record["offset"] == 0:
            var = _byte_array_base(ref, cf.get_lvars())
            if var is None or local_id(cf.entry_ea, var) != record["local"]:
                return False
            count += 1
            continue
        if (ref.op != h.cot_ref or ref.x.op != h.cot_idx or ref.x.x.op != h.cot_var
                or ref.x.y.op != h.cot_num or ref.x.y.numval() != record["offset"]
                or local_id(cf.entry_ea, cf.get_lvars()[ref.x.x.v.idx]) != record["local"]):
            return False
        count += 1
    return count == record["count"] > 0


def _index_plan(cf, site):
    from .pointer_evidence import wrapped_index
    from .utils import local_id
    import ida_ida

    ins = ida_ua.insn_t()
    if (not ida_ida.inf_is_64bit() or ida_ida.inf_get_procname() != "metapc"
            or not ida_ua.decode_insn(ins, site) or ins.get_canon_mnem() != "sub"
            or any(ins.ops[i].type != ida_ua.o_reg or ida_ua.get_dtype_size(ins.ops[i].dtype) != 8
                   for i in (0, 1))):
        return
    exprs, _ = _tree_items(cf)
    found = []
    for expr in exprs:
        match = wrapped_index(expr)
        if match and match[0].ea == site:
            found.append(match)
    if not found:
        return
    div, width = found[0]
    if (div.x.op != h.cot_var or not div.x.type.is_signed() or not div.x.type.is_integral()
            or div.x.type.get_size() != 8 or div.type.get_size() != 8):
        return
    idx = div.x.v.idx
    var = cf.get_lvars()[idx]
    if (not var.is_reg1() or var.get_reg1() != h.reg2mreg(ins.ops[1].reg)
            or any(w != width or d.x.op != h.cot_var or d.x.v.idx != idx
                   or not d.x.type.equals_to(div.x.type) or d.type.get_size() != 8 for d, w in found)):
        return
    mutations = (h.cot_ref, h.cot_preinc, h.cot_predec, h.cot_postinc, h.cot_postdec)
    writes = [e for e in exprs if (h.is_assignment(e.op) or e.op in mutations)
              and e.x.op == h.cot_var and e.x.v.idx == idx]
    if len(writes) != 1 or writes[0].op != h.cot_asg or writes[0].y.op != h.cot_mul:
        return
    mul = writes[0].y
    if not any(x.op == h.cot_num and x.numval() in (width, 2 * width) for x in (mul.x, mul.y)):
        return
    return dict(site=hex(site), local=local_id(cf.entry_ea, var), width=width, count=len(found)), found


def _verified_index(cf, record):
    from .utils import local_id

    count = 0
    for expr in _tree_items(cf)[0]:
        if expr.op != h.cot_idx:
            continue
        neg = expr.y
        if neg.op == h.cot_sub and neg.y.op == h.cot_num:
            neg = neg.x
        if neg.ea != int(record["site"], 0) or neg.op != h.cot_neg:
            continue
        div = neg.x
        if (div.op != h.cot_sdiv or div.x.op != h.cot_var or div.y.op != h.cot_num
                or not div.type.is_signed() or div.type.get_size() != 8
                or div.y.numval() != record["width"] or expr.type.get_size() != record["width"]
                or local_id(cf.entry_ea, cf.get_lvars()[div.x.v.idx]) != record["local"]):
            return False
        count += 1
    return count == record["count"] > 0


def _fix_index(cf, record):
    plan = _index_plan(cf, int(record["site"], 0))
    if not plan or plan[0] != record:
        return False
    for div, width in plan[1]:
        quotient = h.cexpr_t()
        quotient.op = h.cot_sdiv
        quotient.ea = div.ea
        quotient.type = div.x.type
        quotient.x = h.cexpr_t(div.x)
        quotient.y = h.cexpr_t(div.y)
        quotient.y.type = div.x.type
        quotient.y.n._value = width
        neg = h.cexpr_t()
        neg.op = h.cot_neg
        neg.ea = div.ea
        neg.type = div.x.type
        neg.x = quotient
        div.assign(neg)
    return True


def _repair(cf, edits):
    observed = _observed.get(cf.entry_ea)
    if edits.get("virtual") or (observed is not None and edits.get("calls")):
        for expr in _tree_items(cf)[0]:
            if expr.op != h.cot_call:
                continue
            key = hex(expr.ea)
            if row := edits.get("virtual", {}).get(key):
                if virtual_slot(expr, row["table"], True) and observed is not None:
                    observed.add(("virtual", key))
            if observed is not None and (row := edits.get("calls", {}).get(key)):
                import ida_nalt
                import ida_typeinf as ti

                operand = ti.tinfo_t()
                if (
                    ida_nalt.get_op_tinfo(operand, expr.ea, 0)
                    and operand.is_funcptr()
                    and str(operand) == row["type"]
                    and expr.a.functype.equals_to(operand.get_pointed_object())
                ):
                    observed.add(("calls", key))
    for kind, apply in (("registers", _split_branch), ("stores", _insert_store), ("indexes", _fix_index),
                        ("stack_addresses", _fix_stack_address)):
        for key, record in edits.get(kind, {}).items():
            if apply(cf, record) and observed is not None:
                observed.add((kind, key))


_store_preview = {}


def is_stream64(site):
    import ida_ida

    ins = ida_ua.insn_t()
    return (ida_ida.inf_get_procname() == "metapc" and ida_ida.inf_is_64bit()
            and ida_bytes.is_code(ida_bytes.get_flags(site))
            and ida_ua.decode_insn(ins, site) and ins.get_canon_mnem() == "movnti"
            and ins.ops[0].type in (ida_ua.o_mem, ida_ua.o_phrase, ida_ua.o_displ)
            and ins.ops[1].type == ida_ua.o_reg
            and all(ida_ua.get_dtype_size(ins.ops[i].dtype) == 8 for i in (0, 1)))


def _stream64(ins):
    import ida_typeinf as ti

    if (ins.opcode != h.m_call or ins.l.t != h.mop_h or ins.l.helper != "_mm_stream_si32"
            or ins.d.t != h.mop_f or not is_stream64(ins.ea)):
        return
    args = ins.d.f.args
    if (len(args) != 2 or args[0].size != 8 or not args[0].type.is_ptr()
            or args[0].type.get_pointed_object().get_size() != 4
            or args[1].t != h.mop_r or args[1].size != 4):
        return
    insn = ida_ua.insn_t()
    if not ida_ua.decode_insn(insn, ins.ea) or h.reg2mreg(insn.ops[1].reg) != args[1].r:
        return
    word = ti.tinfo_t(ti.BTF_INT64)
    pointer = ti.tinfo_t()
    if not pointer.create_ptr(word):
        return
    args[0].type = pointer
    args[1].size = 8
    args[1].type = word
    ins.l.make_helper("_mm_stream_si64")


def stream_assignment(cf, record):
    ea = int(record["site"], 0)
    calls = [x.cexpr for x in cf.treeitems if x.ea == ea and x.op == h.cot_call]
    if len(calls) != 1 or not is_stream64(ea):
        return
    call = calls[0]
    if (call.x.op == h.cot_helper and call.x.helper == "_mm_stream_si64" and len(call.a) == 2
            and call.a[0].type.is_ptr() and call.a[0].type.get_pointed_object().get_size() == 8
            and call.a[1].type.get_size() == 8):
        return [call.dstr()]


def byte_source(site):
    import ida_ida

    ins = ida_ua.insn_t()
    if (ida_ida.inf_get_procname() == "metapc" and ida_ida.inf_is_64bit()
            and ida_bytes.is_code(ida_bytes.get_flags(site))
            and ida_ua.decode_insn(ins, site) and ins.get_canon_mnem() == "mov"
            and ins.ops[0].type in (ida_ua.o_displ, ida_ua.o_phrase, ida_ua.o_mem)
            and ins.ops[1].type == ida_ua.o_reg
            and all(ida_ua.get_dtype_size(ins.ops[i].dtype) == 1 for i in (0, 1))):
        return h.reg2mreg(ins.ops[1].reg)


def _track_byte(mba, site):
    """Mirror the register at entry and after every definition, including loop edges."""
    reg = byte_source(site)
    if reg is None or reg < 0:
        return
    writes, reads = [], []
    head = None
    for i in range(mba.qty):
        block = mba.get_mblock(i)
        ins = block.head
        while ins:
            if head is None and ins.ea == mba.entry_ea:
                head = block, ins
            if ins.opcode == h.m_ijmp:
                end = ida_ua.insn_t()
                if not ida_ua.decode_insn(end, ins.ea) or end.get_canon_mnem() not in ("ret", "retn"):
                    return
            if (ins.opcode in (h.m_icall, h.m_ext)
                    or (ins.opcode == h.m_call and (ins.l.t != h.mop_h or ins.l.helper not in
                        ("_mm_stream_si32", "_mm_stream_si64", "__faststorefence")))):
                return
            if ins.d.t == h.mop_r and ins.d.r <= reg < ins.d.r + ins.d.size:
                writes.append((block, ins))
            if (ins.ea == site and ins.opcode == h.m_mov and ins.l.t == h.mop_r
                    and ins.l.r == reg and ins.l.size == 1):
                reads.append(ins)
            ins = ins.next
    if not head or len(reads) != 1 or not any(ins.d.size == 8 for _, ins in writes):
        return
    temp = mba.alloc_kreg(1)
    if temp < 0:
        return
    for block, after in [(head[0], head[1].prev), *writes]:
        copy = h.minsn_t(after.ea if after else mba.entry_ea)
        copy.opcode = h.m_mov
        copy.l.make_reg(reg, 1)
        copy.d.make_reg(temp, 1)
        block.insert_into_block(copy, after)
    reads[0].l.make_reg(temp, 1)


def byte_assignment(cf, record):
    ea = int(record["site"], 0)
    if byte_source(ea) is None or any("variables would overlap" in (w.text or "") for w in cf.get_warnings()):
        return
    stores = [x.cexpr for x in cf.treeitems if x.ea == ea and x.op == h.cot_asg]
    if (len(stores) == 1 and stores[0].x.op in (h.cot_ptr, h.cot_idx, h.cot_memptr)
            and stores[0].x.type.get_size() == 1 and stores[0].y.op == h.cot_var
            and stores[0].y.type.get_size() == 1):
        return [stores[0].dstr()]


def _mask_helper(site):
    ins = ida_ua.insn_t()
    if ida_ua.decode_insn(ins, site) and ins.get_canon_mnem() in ("movmskps", "vmovmskps"):
        return {16: "_mm_movemask_ps", 32: "_mm256_movemask_ps"}.get(ida_ua.get_dtype_size(ins.ops[1].dtype))


def movd_dest(site):
    import ida_ida
    import ida_idp

    ins = ida_ua.insn_t()
    if (ida_ida.inf_get_procname() == "metapc" and ida_ida.inf_is_64bit()
            and ida_bytes.is_code(ida_bytes.get_flags(site))
            and ida_ua.decode_insn(ins, site) and (ins.get_canon_mnem() in ("movd", "vmovd") or _mask_helper(site))
            and ins.ops[0].type == ida_ua.o_reg and ins.ops[1].type == ida_ua.o_reg
            and ida_ua.get_dtype_size(ins.ops[0].dtype) == 4):
        name = (ida_idp.get_reg_name(ins.ops[0].reg, 4) or "").lower()
        if name not in ("eax", "ebx", "ecx", "edx", "esi", "edi", "esp", "ebp",
                        "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"):
            return
        reg = h.reg2mreg(ins.ops[0].reg)
        if reg >= 0:
            return reg


def partial_movd(e):
    return (e.op == h.cot_asg and e.x.op == h.cot_call and e.x.x.op == h.cot_helper
            and e.x.x.helper == "LODWORD" and len(e.x.a) == 1 and e.x.a[0].op == h.cot_var
            and e.x.a[0].type.get_size() == 8 and movd_dest(e.ea) is not None)


def movd_assignment(cf, record):
    ea = int(record["site"], 0)
    if movd_dest(ea) is None:
        return
    assignments = [x.cexpr for x in cf.treeitems if x.ea == ea and x.op == h.cot_asg]
    if len(assignments) == 1:
        x = assignments[0]
        helper = _mask_helper(ea)
        if helper:
            source = x.y.x if x.y.op == h.cot_cast else x.y
            if (source.op != h.cot_call or source.x.op != h.cot_helper or source.x.helper != helper
                    or source.type.get_size() != 4 or len(source.a) != 1):
                return
        if (x.x.op == h.cot_var and x.x.type.get_size() == 8
                and x.y.type.get_size() == 4 and x.y.type.is_unsigned()):
            return [x.dstr()]


def _extend_movd(ins):
    if (ins.opcode != h.m_mov or ins.d.t != h.mop_r or ins.d.size != 4
            or ins.l.size != 4 or ins.d.r != movd_dest(ins.ea)):
        return
    helper = _mask_helper(ins.ea)
    if helper:
        if (ins.l.t != h.mop_d or ins.l.d.opcode != h.m_call or ins.l.d.l.t != h.mop_h
                or ins.l.d.l.helper != helper):
            return
    elif ins.l.t != h.mop_r:
        return
    ins.opcode = h.m_xdu
    ins.d.size = 8
    ins.iprops |= h.IPROP_DONT_PROP


def register_copy(site):
    """Only plain x64 register copies. Preserve native zero-extension."""
    import ida_ida
    import ida_idp

    ins = ida_ua.insn_t()
    if (ida_ida.inf_get_procname() != "metapc" or not ida_ida.inf_is_64bit()
            or not ida_bytes.is_code(ida_bytes.get_flags(site))
            or not ida_ua.decode_insn(ins, site) or ins.get_canon_mnem() != "mov"):
        return False
    dst, src = ins.ops[0], ins.ops[1]
    allowed = {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp",
               "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"}
    return dst.reg != src.reg and all(
        op.type == ida_ua.o_reg and ida_ua.get_dtype_size(op.dtype) == 4
        and (ida_idp.get_reg_name(op.reg, 4) or "").lower() in allowed for op in (dst, src)
    )


def copy_assignment(cf, record):
    ea = int(record["site"], 0)
    if not register_copy(ea):
        return
    assignments = [x.cexpr for x in cf.treeitems if x.ea == ea and x.op == h.cot_asg]
    if len(assignments) == 1:
        expr = assignments[0]
        if expr.x.op != h.cot_var or expr.x.type.get_size() not in (4, 8):
            return
        var = cf.get_lvars()[expr.x.v.idx]
        ins = ida_ua.insn_t()
        if (ida_ua.decode_insn(ins, ea) and var.is_reg_var()
                and var.location.reg1() == h.reg2mreg(ins.ops[0].reg)
                and any(i.op == h.cot_var and i.cexpr.v.idx == expr.x.v.idx
                        and i.index > expr.x.index and i.ea != ea for i in cf.treeitems)):
            return [expr.dstr()]


def _array_loads(mba, anchor, target, sites):
    """Prove base + displacement == target + field for every selected x64 load."""
    import ida_ida
    import ida_nalt
    import ida_typeinf as ti

    def reject():
        raise IDAError("Cannot verify array type, base register lifetime or indexed load")

    start = mba.entry_ea
    last = max(sites)
    typ = ti.tinfo_t()
    if (ida_ida.inf_get_procname() != "metapc" or not ida_ida.inf_is_64bit()
            or not start <= anchor < min(sites) or last - anchor > 4096
            or not ida_nalt.get_tinfo(typ, target) or not typ.is_array()
            or not typ.get_array_element().is_struct()
            or ida_bytes.get_item_head(target) != target
            or ida_bytes.get_item_size(target) != typ.get_size()):
        reject()
    stride = typ.get_array_element().get_size()
    if not 8 <= stride <= 65536:
        reject()
    seq = {}
    for i in range(mba.qty):
        p = mba.get_mblock(i).head
        while p:
            if anchor <= p.ea <= last:
                seq.setdefault(p.ea, []).append(p)
            p = p.next
    origin = seq.get(anchor, [])
    if len(origin) != 2:
        reject()
    load, assign = origin
    if not (load.opcode == assign.opcode == h.m_mov and load.l.t == h.mop_a
            and load.l.a.t == h.mop_v and load.l.size == 8
            and load.d.t == assign.l.t == assign.d.t == h.mop_r
            and load.d.r == assign.l.r and assign.d.size == assign.l.size == 8):
        reject()
    reg = assign.d.r
    source = load.l.a.g
    raw = ida_bytes.get_bytes(anchor, 7)
    if (not raw or raw[0] not in (0x48, 0x4C) or raw[1] != 0x8D or raw[2] & 0xC7 != 5
            or anchor + 7 + int.from_bytes(raw[3:], "little", signed=True) != source
            or not source < target):
        reject()

    # Generated microcode has no predecessor sets yet. Require a contiguous
    # single-entry region, no call or intervening definition (including aliases).
    pos = anchor + 7
    while pos <= last:
        ins = ida_ua.insn_t()
        refs = list(idautils.CodeRefsTo(pos, True))
        if (not refs or not ida_bytes.is_code(ida_bytes.get_flags(pos)) or not ida_ua.decode_insn(ins, pos)
                or pos == start or ida_funcs.get_func(pos) is None
                or ida_funcs.get_func(pos).start_ea != start
                or any(not anchor <= ref < pos for ref in refs)
                or (pos not in seq and ins.get_canon_mnem() != "nop")):
            reject()
        if pos != last:
            for op in seq.get(pos, ()):
                if (op.opcode in (h.m_call, h.m_icall, h.m_ext)
                        or (op.d.t == h.mop_r and op.d.r < reg + 8 and reg < op.d.r + op.d.size)):
                    reject()
        pos += ins.size

    plans = []
    for site in sites:
        ops = seq.get(site, ())
        ins = ida_ua.insn_t()
        if (not ida_ua.decode_insn(ins, site) or ins.get_canon_mnem() != "mov"
                or len(ops) != 7 or [p.opcode for p in ops] != [
                    h.m_mov, h.m_mul, h.m_add, h.m_mov, h.m_add, h.m_ldx, h.m_mov]):
            reject()
        _, scale, add, _, disp, read, _ = ops
        if not (add.l.t == h.mop_r and add.l.r == reg and add.l.size == 8
                and scale.l.t == h.mop_n and scale.l.nnn.value == 8
                and scale.d.t == add.r.t == add.d.t == disp.l.t == disp.d.t == read.r.t == h.mop_r
                and scale.d.r == add.r.r == add.d.r == disp.l.r == disp.d.r == read.r.r
                and add.d.size == disp.l.size == disp.d.size == read.r.size == read.d.size == 8
                and disp.r.t == h.mop_n and disp.r.size == 8):
            reject()
        field = source + disp.r.nnn.value - target
        if not 0 <= field <= stride - 8 or field % 8:
            reject()
        record = dict(site=hex(site), anchor=hex(anchor), source=hex(source), target=hex(target),
                      field=field, stride=stride, layout=str(typ))
        replacement = h.mop_t(load.l)
        replacement.a.g = target
        offset = h.mop_t()
        offset.make_number(field, 8)
        plans.append((record, add, disp, replacement, offset))
    return plans


def array_preview(ea, anchor, target, sites):
    mba = h.gen_microcode(h.mba_ranges_t(ida_funcs.get_func(ea)), h.hexrays_failure_t(),
                          None, h.DECOMP_NO_CACHE, h.MMAT_GENERATED)
    if mba is None:
        raise IDAError("Cannot generate array load microcode")
    return [plan[0] for plan in _array_loads(mba, anchor, target, sites)]


def _restore_arrays(mba, records):
    groups = {}
    for record in records.values():
        groups.setdefault((int(record["anchor"], 0), int(record["target"], 0)), []).append(int(record["site"], 0))
    plans = []
    try:
        for (anchor, target), sites in groups.items():
            plans.extend(_array_loads(mba, anchor, target, sites))
    except (IDAError, RuntimeError, ValueError):
        return
    if any(records.get(row["site"]) != row for row, *_ in plans):
        return
    observed = _observed.get(mba.entry_ea)
    for row, add, disp, replacement, offset in plans:
        add.l.swap(replacement)
        disp.r.swap(offset)
        if observed is not None:
            observed.add(("array_loads", row["site"]))


def _separate_loads(mba):
    entry = mba.entry_ea
    edits = _read(entry)
    if edits.get("array_loads") and edits["digest"] == _digest(entry):
        _restore_arrays(mba, edits["array_loads"])
    records = edits.get("separate", {})
    streams = edits.get("stream64", {})
    tails = set(edits.get("low_byte", {}))
    extensions = {int(key, 0) for key in edits.get("movd_zext", {})}
    copies = {int(key, 0) for key in edits.get("register_copy", {})}
    if (records or streams or tails or extensions or copies) and edits["digest"] != _digest(entry):
        records, streams, tails, extensions, copies = {}, {}, set(), set(), set()
    preview = _store_preview.get(entry)
    if not records and not streams and not tails and not extensions and not copies and not preview:
        return
    loads = {int(r["load"], 0): r for r in records.values()}
    stream_sites = {int(key, 0) for key in streams}
    if preview:
        loads.update({int(r["load"], 0): r for r in preview if "load" in r})
        stream_sites.update(int(r["site"], 0) for r in preview if "load" not in r and not r.get("low_byte") and not r.get("movd_zext") and not r.get("register_copy"))
        copies.update(int(r["site"], 0) for r in preview if r.get("register_copy"))
        extensions.update(int(r["site"], 0) for r in preview if r.get("movd_zext"))
        tails.update(r["site"] for r in preview if r.get("low_byte"))
    if len(tails) == 1:
        _track_byte(mba, int(next(iter(tails)), 0))
    for i in range(mba.qty):
        ins = mba.get_mblock(i).head
        while ins:
            if (ins.ea in copies and ins.opcode == h.m_xdu
                    and ins.d.size == 8 and ins.l.size == 4 and register_copy(ins.ea)):
                ins.iprops |= h.IPROP_DONT_PROP
            if ins.ea in extensions:
                _extend_movd(ins)
            if ins.ea in stream_sites:
                _stream64(ins)
            if ins.ea in loads and ins.opcode == h.m_ldx and ins.d.size == loads[ins.ea]["width"]:
                ins.iprops |= h.IPROP_DONT_PROP
            ins = ins.next


def separated(cf, record):
    """Check store addresses and widths, not the names chosen for temporaries."""
    sites = {int(record[k], 0) for k in ("site", "second")}
    found = {}
    for item in cf.treeitems:
        if item.ea not in sites or item.op != h.cot_asg:
            continue
        lhs = item.cexpr.x
        if lhs.op not in (h.cot_ptr, h.cot_idx, h.cot_memptr, h.cot_memref):
            continue
        if lhs.type.get_size() != record["width"] or item.ea in found:
            return None
        found[item.ea] = item.cexpr.dstr()
    if found.keys() == sites and len(sites) == 2:
        return [found[site] for site in sorted(sites)]


def status(ea):
    from .api_workflow import _tree

    edits = _read(ea, strict=True)
    records = [
        (kind, key) for kind in _RECORD_FIELDS for key in edits.get(kind, {})
    ]
    result = dict(
        addr=hex(ea),
        records=len(records),
        active=0,
        inactive=[],
        encoded_bytes=len(json.dumps(edits, separators=(",", ":")).encode()) if edits else 0,
    )
    if not records:
        return result
    seen = set()
    reason = "Type, operand or ctree no longer matches"
    if _digest(ea) != edits["digest"]:
        reason = "Function bytes or chunk boundaries changed"
    elif _hook is None:
        reason = "Repair callback not installed"
    else:
        _observed[ea] = seen
        try:
            h.mark_cfunc_dirty(ea)
            cf = _tree(ea)
            if arrays := edits.get("array_loads"):
                targets = {expr.obj_ea for expr in _tree_items(cf)[0] if expr.op == h.cot_obj}
                for key, record in arrays.items():
                    if int(record["target"], 0) not in targets:
                        seen.discard(("array_loads", key))
            for key, record in edits.get("stack_addresses", {}).items():
                if not _verified_stack_address(cf, record):
                    seen.discard(("stack_addresses", key))
            for key, record in edits.get("indexes", {}).items():
                if not _verified_index(cf, record):
                    seen.discard(("indexes", key))
            for key, record in edits.get("low_byte", {}).items():
                if byte_assignment(cf, record):
                    seen.add(("low_byte", key))
            for key, record in edits.get("register_copy", {}).items():
                if copy_assignment(cf, record):
                    seen.add(("register_copy", key))
            for key, record in edits.get("movd_zext", {}).items():
                if movd_assignment(cf, record):
                    seen.add(("movd_zext", key))
            for key, record in edits.get("stream64", {}).items():
                if stream_assignment(cf, record):
                    seen.add(("stream64", key))
            for key, record in edits.get("separate", {}).items():
                if separated(cf, record):
                    seen.add(("separate", key))
            # A late ctree edit may succeed after Hex-Rays has emitted a
            # warning. Keep the two facts independent and preserve each ID.
            sites = {int(key, 0) for _, key in records}
            warnings = [dict(site=hex(w.ea), id=w.id, text=w.text or "")
                        for w in cf.get_warnings() if w.ea in sites]
            if warnings:
                result["site_warnings"] = warnings
        except (IDAError, RuntimeError, ValueError) as exc:
            seen.clear()
            reason = str(exc)
        finally:
            _observed.pop(ea, None)
    result["active"] = len(seen)
    result["inactive"] = [
        dict(kind=k, site=site, reason=reason) for k, site in records if (k, site) not in seen
    ]
    return result


def install():
    global _hook
    if _hook is not None or not h.init_hexrays_plugin():
        return

    class Hooks(h.Hexrays_Hooks):
        def microcode(self, mba):
            _separate_loads(mba)
            return 0

        def build_callinfo(self, block, output):
            # Supply the reviewed ABI before argument recovery consumes outgoing stores.
            import ida_nalt
            import ida_typeinf as ti

            ea = block.mba.entry_ea
            site = block.tail.ea
            edit = _pending.get(site)
            if not edit:
                saved = _read(ea)
                edit = saved.get("calls", {}).get(hex(site))
                if not edit or saved.get("digest") != _digest(ea):
                    return
            operand = ti.tinfo_t()
            if (
                ida_nalt.get_op_tinfo(operand, site, 0)
                and operand.is_funcptr()
                and str(operand) == edit["type"]
            ):
                fn = operand.get_pointed_object()
                if not fn.is_vararg_cc():
                    output.swap(fn)
                    if site in _pending:
                        edit["confirmed"] = True

        def maturity(self, cf, stage):
            if stage == h.CMAT_FINAL:
                edits = _read(cf.entry_ea)
                if edits and edits.get("digest") != _digest(cf.entry_ea):
                    edits = {}
                if _pending or edits.get("calls"):
                    _restore_win64_cc(cf, edits.get("calls", {}))
                if edits:
                    _repair(cf, edits)
            return 0

    _hook = Hooks()
    if not _hook.hook():
        _hook = None
        raise IDAError("Cannot install Hex-Rays repair callbacks")


def restore():
    if ida_netnode.netnode.exist(_NODE):
        install()


def _branch_locations(cf, blocks=None):
    """Index direct assignments once. Keep duplicate sites ambiguous."""
    locations = {}
    if blocks is None:
        blocks = _tree_items(cf)[1]
    for block in blocks:
        for i, stmt in enumerate(block):
            if stmt.op != h.cit_expr or stmt.cexpr.op != h.cot_asg:
                continue
            a = stmt.cexpr
            if a.x.op == h.cot_var and a.y.type.get_size() == a.x.type.get_size():
                locations.setdefault((a.x.v.idx, a.ea), []).append((block, i))
    return locations


def _branch_locations_from_statements(cf, statements):
    return _branch_locations(cf, (item.cinsn.cblock for item in statements if item.op == h.cit_block))


def _branch_uses(cf, idx, site, locations=None):
    """Recognize a whole-pointer overwrite followed by indexed accesses in one block."""
    if locations is None:
        locations = _branch_locations(cf)
    hits = locations.get((idx, site), ())
    if len(hits) != 1:
        return
    block, i = hits[0]
    uses = []
    invalid = []

    class Check(h.ctree_visitor_t):
        def visit_expr(self, e):
            if e.op != h.cot_var or e.v.idx != idx:
                return 0
            owner = self.parent_expr()
            if owner is not None and owner.op == h.cot_idx and owner.y.op == h.cot_num:
                stride = owner.type.get_size()
                width = e.type.get_size()
                if width not in (2, 4, 8) or not 0 < stride < ida_idaapi.BADADDR:
                    invalid.append(True)
                    return 0
                off = owner.y.numval() * stride
                parents = list(self.parents)
                if len(parents) >= 2 and parents[-2] and parents[-2].op == h.cot_memref:
                    owner = parents[-2].cexpr
                    off += owner.m
                # Ctree indices can be unsigned even for backwards accesses.
                sign = 1 << (width * 8 - 1)
                uses.append((owner, (off + sign) % (2 * sign) - sign))
            elif owner is not None and owner.op == h.cot_memptr:
                uses.append((owner, owner.m))
            elif owner is not None and owner.op == h.cot_ptr:
                uses.append((owner, 0))
            else:
                invalid.append(True)
            return 0

    for j in range(i + 1, len(block)):
        if block[j].op != h.cit_expr or block[j].label_num >= 0:
            return
        Check(h.CV_PARENTS).apply_to(block[j], None)
    if uses and not invalid:
        return block, i, uses


def _cast(expr, typ):
    if expr.type.equals_to(typ):
        return expr
    node = h.cexpr_t()
    node.op = h.cot_cast
    node.type = typ
    node.x = expr
    return node


def _split_branch(cf, record):
    from .utils import get_type_by_name, local_id

    variables = cf.get_lvars()
    candidates = [i for i, v in enumerate(variables) if local_id(cf.entry_ea, v) == record["local"]]
    if len(candidates) != 1 or any(v.name == record["name"] for v in variables):
        return
    idx = candidates[0]
    site = int(record["site"], 0)
    found = _branch_uses(cf, idx, site)
    if not found:
        return
    block, index, uses = found
    try:
        typ = get_type_by_name(record["type"])
    except (IDAError, ValueError, RuntimeError):
        # The recorded UDT may have been renamed or removed since the edit.
        return
    if not typ.is_ptr() or not typ.get_pointed_object().is_struct() or typ.get_size() != variables[idx].width:
        return
    fields = []
    for owner, off in uses:
        _, field = typ.get_pointed_object().get_udm_by_offset(off * 8)
        if (
            not field
            or field.offset != 8 * off
            or field.size != 8 * owner.type.get_size()
            or not field.type.is_integral()
        ):
            return
        fields.append((owner, field))
    n = len(variables)
    variables.resize(n + 1)
    var = variables[n]
    var.location = variables[idx].location
    var.defea = site
    var.width = typ.get_size()
    var.name = record["name"]
    var.set_user_type()
    var.set_used()
    var.set_lvar_type(typ)
    assign = block[index].cexpr
    original = h.cexpr_t(assign.x)
    assign.x.v.idx = n
    assign.x.type = typ
    assign.type = typ
    assign.y.assign(_cast(h.cexpr_t(assign.y), typ))
    for owner, member in fields:
        converted = h.cexpr_t()
        converted.op = h.cot_memptr
        converted.ea = owner.ea
        converted.x = h.cexpr_t(assign.x)
        converted.m = member.offset // 8
        converted.ptrsize = member.type.get_size()
        converted.type = member.type
        owner.assign(converted)
    # The original register is live at the common successor. Preserve that value.
    copy = h.cexpr_t()
    copy.ea = site
    copy.op = h.cot_asg
    copy.type = original.type
    copy.x = original
    copy.y = _cast(h.cexpr_t(assign.x), copy.type)
    end = h.cinsn_t()
    end.ea = site
    end.op = h.cit_expr
    end.cexpr = copy
    block.push_back(end)
    return True


def _access_key(expr):
    """Compare pure dereference paths, ignoring only representation casts."""
    from .api_decomp_scan import _bare

    node = _bare(expr)
    if node.op == h.cot_var:
        return ("var", node.v.idx)
    if node.op in (h.cot_memptr, h.cot_memref, h.cot_ptr, h.cot_idx):
        inner = _access_key(node.x)
        if inner is None:
            return
        if node.op == h.cot_idx:
            if node.y.op != h.cot_num:
                return
            return ("index", inner, node.y.numval() * node.type.get_size())
        return (node.op, inner, node.m if node.op != h.cot_ptr else 0, node.type.get_size())


def _member_ptr(expr, field, ea):
    result = h.cexpr_t()
    result.op = h.cot_memptr
    result.ea = ea
    result.x = expr
    result.m = field.offset // 8
    result.ptrsize = field.type.get_size()
    result.type = field.type
    return result


def virtual_slot(call, table, apply=False):
    from .api_decomp_scan import _bare
    from .utils import get_type_by_name
    import ida_typeinf as ti

    target = _bare(call.x)
    if target.op != h.cot_ptr or not len(call.a):
        return
    address = _bare(target.x)
    if address.op != h.cot_add or address.y.op != h.cot_num:
        return
    off = address.y.numval()
    if address.x.type.is_ptr():
        off *= address.x.type.get_ptrarr_objsize()
    load = _bare(address.x)
    if load.op != h.cot_ptr:
        return
    receiver = _bare(call.a[0])
    path = _access_key(receiver)
    if not path or path != _access_key(load.x) or not receiver.type.is_ptr():
        return
    owner = receiver.type.get_pointed_object()
    try:
        derived = get_type_by_name(table)
    except (IDAError, ValueError, RuntimeError):
        if apply:
            return
        raise
    if not owner.is_struct() or not derived.is_struct():
        return
    _, vptr = owner.get_udm_by_offset(0)
    _, member = derived.get_udm_by_offset(off * 8)
    if (
        not vptr
        or vptr.offset
        or not vptr.type.is_ptr()
        or not member
        or member.offset != off * 8
        or not member.type.is_funcptr()
    ):
        return
    base = vptr.type.get_pointed_object()
    _, prefix = derived.get_udm_by_offset(0)
    if not base.equals_to(derived) and not (prefix and prefix.offset == 0 and base.equals_to(prefix.type)):
        return
    fn = member.type.get_pointed_object()
    if fn.get_nargs() != len(call.a) or not fn.get_nth_arg(0).equals_to(receiver.type):
        return
    if apply:
        if not fn.equals_to(call.a.functype):
            return
        pointer = ti.tinfo_t()
        if not pointer.create_ptr(derived):
            return
        source = _member_ptr(h.cexpr_t(receiver), vptr, load.ea)
        call.x.assign(_member_ptr(_cast(source, pointer), member, target.ea))
    return dict(site=hex(call.ea), table=table, slot=member.name, offset=off, ty=str(member.type))


def pin_calls(edits, evidence, preview):
    from . import api_formats, api_types
    from .utils import get_type_by_name

    result = dict(preview=preview, evidence=evidence, results=[])

    def execute():
        install()
        targets = {}
        try:
            for edit in edits:
                site = int(edit["addr"], 0)
                pointer = get_type_by_name(edit["ty"])
                if not pointer.is_funcptr() or pointer.get_pointed_object().is_vararg_cc():
                    raise IDAError("Expected a fixed-arity function pointer")
                record = dict(type=str(pointer), site=hex(site))
                _pending[site] = record
                targets.setdefault(ida_funcs.get_func(site).start_ea, []).append(record)
                edit["verify_arity"] = True
            rows = api_types.set_type.__wrapped__(edits, atomic_calls=True)
            result["results"] = rows
            if not all(row.get("ok") for row in rows):
                if preview:
                    return
                raise IDAError("Call type readback failed")
            for site, record in _pending.items():
                if not record.pop("confirmed", False):
                    raise IDAError(f"ABI callback not reached at {site:#x}")
            result["confirmed"] = True
            if not preview:
                for ea, records in targets.items():
                    save(ea, "calls", records)
        finally:
            _pending.clear()
            for ea in targets:
                h.mark_cfunc_dirty(ea)

    if preview:
        execute()
        return result
    return api_formats._undoable(result, execute)
