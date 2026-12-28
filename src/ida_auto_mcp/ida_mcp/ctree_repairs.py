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
    for kind, apply in (("registers", _split_branch), ("stores", _insert_store)):
        for key, record in edits.get(kind, {}).items():
            if apply(cf, record) and observed is not None:
                observed.add((kind, key))


def status(ea):
    from .api_workflow import _tree

    edits = _read(ea, strict=True)
    records = [
        (kind, key) for kind in ("calls", "registers", "stores", "virtual") for key in edits.get(kind, {})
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
            _tree(ea)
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


def _uncast(e):
    while e.op == h.cot_cast:
        e = e.x
    return e


def _indexed_role(expr):
    """Match an indexed collection, keeping base, field, stride and bias."""
    node = _uncast(expr)
    if node.op == h.cot_ref and node.x.op == h.cot_idx:
        node = node.x
    elif node.op != h.cot_add:
        return None
    base, index = _uncast(node.x), _uncast(node.y)
    field = None
    if base.op in (h.cot_memptr, h.cot_memref):
        field = (base.op, base.m)
        base = _uncast(base.x)
    if base.op != h.cot_var or not node.x.type.is_ptr():
        return None
    stride = node.x.type.get_pointed_object().get_size()
    if not 0 < stride < ida_idaapi.BADADDR:
        return None
    bias = 0
    mode = "index"
    if index.op == h.cot_num:
        mode = "start"
        bias = index.numval()
    elif index.op == h.cot_add and index.y.op == h.cot_num:
        mode = "step"
        bias = index.y.numval()
        index = _uncast(index.x)
        if index.op not in (h.cot_preinc, h.cot_postinc) or index.x.op != h.cot_var:
            return None
    elif index.op != h.cot_var or field is None:
        return None
    return mode, (base.v.idx, field, str(node.x.type), stride, bias, str(expr.type))


def _tail_link(cf, assignments, found, idx):
    """Prove oldTail[link] = savedNew, owner.tail = savedNew."""
    if len(assignments) != 2:
        return False
    first, last = sorted(assignments, key=lambda a: a.ea)
    block, i, uses = found
    if (block[i].cexpr.ea != last.ea or len(uses) != 1 or i + 2 >= len(block)
            or _uncast(first.y).op != h.cot_call):
        return False
    tail = _uncast(last.y)
    if tail.op != h.cot_memptr or tail.x.op != h.cot_var:
        return False
    link, update = block[i + 1].cexpr, block[i + 2].cexpr
    if (link.op != h.cot_asg or link.x.op != h.cot_idx or link.x.x.op != h.cot_var
            or link.x.x.v.idx != idx or link.x.y.op != h.cot_num or link.x.y.numval() != 1
            or update.op != h.cot_asg or update.x.op != tail.op or update.x.m != tail.m
            or update.x.x.op != h.cot_var or update.x.x.v.idx != tail.x.v.idx):
        return False
    lhs, rhs = _uncast(link.y), _uncast(update.y)
    if not (lhs.op == rhs.op == h.cot_var and lhs.v.idx == rhs.v.idx != idx):
        return False
    # The saved node must be a unique direct copy of the allocation result
    # in the very next statement. An unrelated value is a different role.
    writes = [item.cexpr for item in cf.treeitems if item.op == h.cot_asg
              and item.cexpr.x.op == h.cot_var and item.cexpr.x.v.idx == lhs.v.idx]
    if len(writes) != 1 or writes[0].y.op != h.cot_var or writes[0].y.v.idx != idx:
        return False
    _, blocks = _tree_items(cf)
    return any(st.op == h.cit_expr and st.cexpr.index == first.index and j + 1 < len(body)
               and body[j + 1].op == h.cit_expr and body[j + 1].cexpr.index == writes[0].index
               for body in blocks for j, st in enumerate(body))


def _aligned_allocation(found, width):
    """Recognize a rounded allocation followed by saving its base one slot back."""
    block, i, uses = found
    if width not in (4, 8) or len(uses) != 1 or uses[0][1] != -width or i + 1 >= len(block):
        return None
    def pointer_bits(expr):
        while expr.op == h.cot_cast and expr.type.get_size() == width:
            expr = expr.x
        return expr if expr.type.get_size() == width else None

    masked = pointer_bits(block[i].cexpr.y)
    if block[i + 1].op != h.cit_expr:
        return None
    store = block[i + 1].cexpr
    if (masked is None or masked.op != h.cot_band or masked.y.op != h.cot_num or masked.type.get_size() != width
            or store.op != h.cot_asg or store.x.index != uses[0][0].index or store.x.type.get_size() != width):
        return None
    alignment = -masked.y.numval() % (1 << (width * 8))
    if alignment < width or alignment & (alignment - 1):
        return None
    biased, saved = pointer_bits(masked.x), pointer_bits(store.y)
    if (biased is None or saved is None or biased.op != h.cot_add or biased.y.op != h.cot_num or biased.x.type.is_ptr()
            or biased.y.numval() != alignment + width - 1):
        return None
    base = pointer_bits(biased.x)
    if (base is not None and base.op == saved.op == h.cot_var and base.v.idx == saved.v.idx
            and base.v.idx != block[i].cexpr.x.v.idx and base.type.get_size() == width):
        return f"{alignment}-byte aligned allocation with original pointer saved at [-{width}]"


def repeated_pointers(cf, assignment_exprs=None):
    from .utils import local_id

    by_var = {}
    sources = {}
    assignments = {}
    discriminators = set()
    if assignment_exprs is None:
        assignment_exprs = (item.cexpr for item in cf.treeitems if item.op == h.cot_asg)
    for a in assignment_exprs:
        if a.x.op == h.cot_var and a.x.type.is_ptr() and a.ea != ida_idaapi.BADADDR:
            by_var.setdefault(a.x.v.idx, []).append(a.ea)
            # Compare entire sources, including factory arguments and casts.
            # A common destination type alone can mask unrelated object roles.
            import ida_lines
            source = (ida_lines.tag_remove(a.y.print1(cf)), str(a.y.type))
            # A narrow integer used as a switch discriminator can share
            # the physical register with a subsequent full-width pointer.
            # Exclude that discriminator only from the source comparison.
            if (a.y.op == h.cot_cast and a.y.x.type.is_integral()
                    and a.y.x.type.get_size() < a.x.type.get_size()
                    and a.y.x.op == h.cot_cast and a.y.x.x.op == h.cot_sub
                    and a.y.x.x.y.op == h.cot_num):
                discriminators.add((a.x.v.idx, a.ea))
                continue
            sources.setdefault(a.x.v.idx, []).append(source)
            assignments.setdefault(a.x.v.idx, []).append(a)
    for idx, sites in by_var.items():
        var = cf.get_lvars()[idx]
        if len(sites) < 2 or not var.is_reg1() or var.is_arg_var:
            continue
        values = sources.get(idx, ())
        same = len(values) >= 2 and len(set(values)) == 1
        indexed = False
        if not same and len(values) == len(sites):
            roles = {_indexed_role(a.y) for a in assignments[idx]}
            if None not in roles and len({key for _, key in roles}) == 1:
                indexed = {mode for mode, _ in roles} in ({"index"}, {"start", "step"})
        for site in sorted(set(sites))[1:]:
            found = _branch_uses(cf, idx, site)
            if found:
                from .recovery_evidence import block_copy_offsets
                reg = h.get_mreg_name(var.get_reg1(), var.width)
                copy_offsets = block_copy_offsets(site, reg)
                if not copy_offsets and (idx, site) not in discriminators and same:
                    continue
                role = None
                if not copy_offsets and len(values) == len(sites):
                    if indexed:
                        role = "Indexed accesses to the same collection"
                    elif _tail_link(cf, assignments[idx], found, idx):
                        role = "Tail link and owner update use the same node"
                    elif len(found[2]) == 1 and found[2][0][1] == -var.width:
                        role = _aligned_allocation(found, var.width)
                yield dict(
                    role=role, local=local_id(cf.entry_ea, var),
                    site=hex(site),
                    register=reg, block_copy=bool(copy_offsets),
                    offsets=copy_offsets or sorted({n for _, n in found[2]}),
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
