"""Generation-local pointer analysis, independent of the persistent repair hook."""

import ida_hexrays as h
import ida_idaapi

from .ctree_repairs import _branch_uses, _tree_items


def wrapped_index(expr):
    """Recognize a negative element scale rendered as an unsigned divisor."""
    if expr.op != h.cot_idx:
        return
    div = expr.y
    if div.op == h.cot_sub and div.y.op == h.cot_num:
        div = div.x
    if div.op != h.cot_udiv or div.y.op != h.cot_num:
        return
    size = div.type.get_size()
    width = expr.type.get_size()
    if (size in (4, 8) and width in (2, 4, 8, 16)
            and div.y.type.get_size() == size and div.y.numval() == (1 << (size * 8)) - width):
        return div, width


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


def repeated_pointers(cf, assignment_exprs=None, statements=None):
    from .utils import local_id

    by_var = {}
    if assignment_exprs is None:
        assignment_exprs = (item.cexpr for item in cf.treeitems if item.op == h.cot_asg)
    for a in assignment_exprs:
        target = a.x
        if target.op == h.cot_var and target.type.is_ptr() and a.ea != ida_idaapi.BADADDR:
            by_var.setdefault(target.v.idx, []).append(a)
    # Hot reload retains the original native hooks until IDA exits.
    from . import ctree_repairs
    build_index = getattr(ctree_repairs, "_branch_locations", None)
    locations = None
    for idx, writes in by_var.items():
        if len(writes) < 2:
            continue
        sites = sorted({a.ea for a in writes})[1:]
        if not sites:
            continue
        var = cf.get_lvars()[idx]
        if not var.is_reg1() or var.is_arg_var:
            continue
        # Source rendering crosses the IDA boundary. Only compare sources
        # when a later site actually has branch uses. Preserve duplicate
        # writes in the comparison even though sites are visited once.
        values = None
        for site in sites:
            if build_index is None:
                found = _branch_uses(cf, idx, site)
            else:
                if locations is None:
                    indexed_blocks = getattr(ctree_repairs, "_branch_locations_from_statements", None)
                    locations = (indexed_blocks(cf, statements) if statements is not None and indexed_blocks
                                 else build_index(cf))
                found = _branch_uses(cf, idx, site, locations)
            if found:
                if values is None:
                    import ida_lines
                    values, assignments, discriminators = [], [], set()
                    for a in writes:
                        rhs = a.y
                        # Narrow switch discriminators may reuse the pointer register.
                        if (rhs.op == h.cot_cast and rhs.x.type.is_integral()
                                and rhs.x.type.get_size() < a.x.type.get_size()
                                and rhs.x.op == h.cot_cast and rhs.x.x.op == h.cot_sub
                                and rhs.x.x.y.op == h.cot_num):
                            discriminators.add(a.ea)
                            continue
                        values.append((ida_lines.tag_remove(rhs.print1(cf)), str(rhs.type)))
                        assignments.append(a)
                    same = len(values) >= 2 and len(set(values)) == 1
                    indexed = False
                    if not same and not discriminators:
                        roles = {_indexed_role(a.y) for a in assignments}
                        if None not in roles and len({key for _, key in roles}) == 1:
                            indexed = {mode for mode, _ in roles} in ({"index"}, {"start", "step"})
                from .recovery_evidence import block_copy_offsets
                reg = h.get_mreg_name(var.get_reg1(), var.width)
                copy_offsets = block_copy_offsets(site, reg)
                if not copy_offsets and site not in discriminators and same:
                    continue
                role = None
                if not copy_offsets and not discriminators:
                    if indexed:
                        role = "Indexed accesses to the same collection"
                    elif _tail_link(cf, assignments, found, idx):
                        role = "Tail link and owner update use the same node"
                    elif len(found[2]) == 1 and found[2][0][1] == -var.width:
                        role = _aligned_allocation(found, var.width)
                yield dict(
                    role=role, local=local_id(cf.entry_ea, var),
                    site=hex(site),
                    register=reg, block_copy=bool(copy_offsets),
                    offsets=copy_offsets or sorted({n for _, n in found[2]}),
                )
