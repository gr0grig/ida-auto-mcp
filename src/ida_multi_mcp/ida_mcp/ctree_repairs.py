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


def _digest(ea):
    digest = hashlib.sha256()
    for lo, hi in idautils.Chunks(ea):
        raw = ida_bytes.get_bytes(lo, hi - lo)
        if not raw:
            raise IDAError("Unreadable chunk")
        digest.update(f"{lo}:{hi}:".encode())
        digest.update(raw)
    return digest.hexdigest()


def _read(ea):
    blob = ida_netnode.netnode(_NODE).supval(ea, "R")
    return json.loads(blob) if blob else {}


def save(ea, kind, records):
    edits = _read(ea)
    if edits and edits["digest"] != _digest(ea):
        raise IDAError("Function changed since the previous repair")
    edits.update(digest=_digest(ea))
    sites = edits.setdefault(kind, {})
    for record in records:
        sites[record["site"]] = record
    raw = json.dumps(edits, separators=(",", ":")).encode()
    if len(raw) > 1000 or not ida_netnode.netnode(_NODE, 0, True).supset(ea, raw, "R"):
        raise IDAError("Cannot persist this many repairs on one function")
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


def _repair(cf, edits):
    for record in edits.get("registers", {}).values():
        _split_branch(cf, record)
    for record in edits.get("stores", {}).values():
        _insert_store(cf, record)


def install():
    global _hook
    if _hook is not None or not h.init_hexrays_plugin():
        return

    class Hooks(h.Hexrays_Hooks):
        def maturity(self, cf, stage):
            if stage == h.CMAT_FINAL:
                edits = _read(cf.entry_ea)
                if edits and edits.get("digest") == _digest(cf.entry_ea):
                    _repair(cf, edits)
            return 0

    _hook = Hooks()
    if not _hook.hook():
        _hook = None
        raise IDAError("Cannot install Hex-Rays repair callbacks")


def restore():
    if ida_netnode.netnode.exist(_NODE):
        install()


def _branch_uses(cf, idx, site):
    """Recognize a whole-pointer overwrite followed by indexed accesses in one block."""
    _, blocks = _tree_items(cf)
    hits = []
    for block in blocks:
        for i, stmt in enumerate(block):
            if stmt.op != h.cit_expr or stmt.cexpr.op != h.cot_asg:
                continue
            a = stmt.cexpr
            if (
                a.ea == site
                and a.x.op == h.cot_var
                and a.x.v.idx == idx
                and a.y.type.get_size() == a.x.type.get_size()
            ):
                hits.append((block, i))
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
                off = owner.y.numval() * owner.type.get_size()
                parents = list(self.parents)
                if len(parents) >= 2 and parents[-2] and parents[-2].op == h.cot_memref:
                    owner = parents[-2].cexpr
                    off += owner.m
                uses.append((owner, off))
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


def repeated_pointers(cf):
    from .utils import local_id

    by_var = {}
    for item in cf.treeitems:
        if item.op != h.cot_asg:
            continue
        a = item.cexpr
        if a.x.op == h.cot_var and a.x.type.is_ptr() and a.ea != ida_idaapi.BADADDR:
            by_var.setdefault(a.x.v.idx, []).append(a.ea)
    for idx, sites in by_var.items():
        var = cf.get_lvars()[idx]
        if len(sites) < 2 or not var.is_reg1() or var.is_arg_var:
            continue
        for site in sorted(set(sites))[1:]:
            found = _branch_uses(cf, idx, site)
            if found:
                yield dict(
                    local=local_id(cf.entry_ea, var),
                    site=hex(site),
                    register=h.get_mreg_name(var.get_reg1(), var.width),
                    offsets=sorted({n for _, n in found[2]}),
                )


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
    typ = get_type_by_name(record["type"])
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
