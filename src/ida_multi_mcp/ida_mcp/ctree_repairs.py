"""Reviewed IDB-local Hex-Rays repairs. Never patch machine instructions."""

import json
import hashlib

import ida_bytes
import ida_funcs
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
