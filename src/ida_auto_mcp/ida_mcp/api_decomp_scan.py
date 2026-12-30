"""Read-only, evidence-based inspection of final Hex-Rays ctrees."""

from bisect import bisect_right
from collections import Counter, defaultdict
from functools import lru_cache
from itertools import islice
from typing import Annotated, NotRequired, TypedDict
import re
import time

import ida_bytes
import ida_funcs
import ida_frame
import ida_hexrays as hx
import ida_ida
import ida_idaapi
import ida_idp
import ida_gdl
import ida_lines
import ida_name
import ida_nalt
import ida_problems
import ida_segment
import ida_tryblks
import ida_typeinf
import ida_xref
import ida_ua
import idautils

from . import compat
from .rpc import tool
from .sync import CancelledError, IDAError, IDASyncError, idasync, operation_progress, scan_loop, tool_timeout
from .utils import enclosing_named_aggregate, has_subscript_in_name, parse_address

BAD = ida_idaapi.BADADDR
GROUPS = {
    "names": ("function_name", "argument_name", "local_name", "global_name"),
    "globals": ("global_name",),
    "layout": (
        "raw_fields",
        "object_type",
        "field_type",
        "table_element",
        "pointer_stride",
        "type_conflict",
        "array_end",
    ),
    "data": ("global_name", "absolute_memory", "untyped_constant", "global_write_extent"),
    "prototypes": (
        "function_prototype",
        "callback_prototype",
        "return_cast",
        "call_signature",
        "argument_type",
        "register_argument",
        "return_width",
        "additional_result",
    ),
    "virtual_calls": ("method_table", "virtual_slot"),
    "width": ("partial_value", "bit_coercion", "packed_bits", "x87_rounding_cast"),
    "control_flow": (
        "xadd_zero_test",
        "missing_nan_call",
        "missing_x87_env_store",
        "folded_x87_word",
        "seh_target_data",
        "jumpout",
        "ida_problem",
        "decompile_failed",
        "warning",
        "noreturn",
    ),
    "uninitialized": ("uninitialized_local",),
    "remnants": ("inline_assembly", "partial_value", "packed_bits", "bit_coercion", "array_end"),
}
BITS = re.compile(r"S?(?:HI|LO)(?:BYTE|WORD|DWORD)|S?(?:BYTE|WORD|DWORD)\d+")
AUTO_DATA = re.compile(
    r"(?:unk|off|dword|word|qword|byte|oword|xmmword|flt|dbl|stru|asc|jpt)_[0-9A-Fa-f]+"
)
AUTO_FN = re.compile(
    r"(?:unknown_libname_\d+|(?:\w+_)?sub_[0-9A-Fa-f]+(?:_\w+)?|get_(?:dword|byte|word)_(?:0x[0-9A-Fa-f]+|[0-9]+)(?:_\w*)?)"
)
PLACEHOLDER = re.compile(r"(?:field|gap|pad|unk)_[0-9a-fA-F]+")
STUB = re.compile(r"(?:_+purecall|nullsub_\d+|ret[01]_?\w*)")
NUMBERED_ROLE = re.compile(r"(?:handler|callback|hook|group|func)_?(\d+)", re.I)
READABLE_CHAR_LITERAL = re.compile(r"""(?:L|u8|u|U)?'(?:[^'\\]|\\[abfnrtv0'"?\\])+'""")
X87_PUSH = {"fld", "fild", "fbld", "fld1", "fldz", "fldpi", "fldl2e", "fldl2t", "fldlg2", "fldln2"}
X87_POP = {
    "fstp", "fstp1", "fstp8", "fstp9", "fistp", "fisttp", "fbstp", "faddp", "fmulp",
    "fsubp", "fsubrp", "fdivp", "fdivrp", "fcomp", "fcomp3", "fcomp5", "ficomp",
    "fucomp", "fcomip", "fucomip", "fpatan", "fyl2x", "fyl2xp1",
}
# The instruction may rotate, reset or restore the stack, or push conditionally.
X87_UNTRACKED = {
    "fincstp", "fdecstp", "ffree", "ffreep", "fsincos", "fptan", "fxtract", "frstor",
    "fldenv", "finit", "fninit", "fsave", "fnsave", "emms", "femms",
}
RULES = {rule for rules in GROUPS.values() for rule in rules}
DEFAULT_RULES = RULES.copy()
GROUPS["audit"] = ("placeholder_name", "function_inside_data", "function_boundary", "table_argument", "calling_convention",
                   "stack_offset_conflict", "local_lifetime_conflict", "unused_return",
                   "unused_argument", "prototype_mismatch", "image_base_offset","offset_without_load")
RULES.update(GROUPS["audit"])
DATA_AUDIT = {"global_auto_name", "item_size_mismatch", "alignment_content"}
KIND_HELP = "Select all, a group, or individual rules. " + ". ".join(
    f"{group}: {', '.join(rules)}" for group, rules in GROUPS.items()
) + ". The audit group is opt-in. Standalone pages use unowned_code or hidden_function (code_start), data_audit or global_auto_name or item_size_mismatch or alignment_content (global_start). raw_code_pointer scans aligned pointers without xrefs by global_start."


class CallbackStub(TypedDict):
    field: str
    implementation_ea: str
    stack_cleanup_bytes: int


class Finding(TypedDict):
    rule: str
    status: Annotated[str, "defect, review or remnant"]
    function: Annotated[
        str | None, "Containing function entry address, or null for standalone database findings"
    ]
    end_ea: NotRequired[Annotated[str, "Exclusive end of an unowned instruction range"]]
    global_ea: NotRequired[
        Annotated[str, "Start address of the unnamed global data object"]
    ]
    ea: Annotated[
        str,
        "Evidence location; falls back to the function entry for locationless ctree items",
    ]
    evidence: str
    subject: NotRequired[str]
    local_id: NotRequired[str]
    unnamed_cases: NotRequired[Annotated[int, "Exact number of distinct case values without a symbolic label on an enum switch. Evidence lists at most 12 examples."]]
    selector_counts: NotRequired[Annotated[dict[str, int], "Stored bytes by direct case range and exact byte-enum membership. Counts include duplicates and do not imply reachability."]]
    switch_table: NotRequired[Annotated[str, "PE RVA table cross-check for jpt names. Counts distinct targets, not input reachability."]]
    callback_stub: NotRequired[CallbackStub]
    callback_uses: NotRequired[Annotated[list[str], "Observed triggers for this finding: assignment, cast, indirect_call or argument. Assignment alone does not establish a call."]]
    instruction_context: NotRequired[str]
    review_id: NotRequired[str]
    review_state: NotRequired[str]
    failed_function: NotRequired[str]
    review_note: NotRequired[str]
    changed_components: NotRequired[list[str]]
    decompiler_variation: NotRequired[str]
    requires_reconfirmation: NotRequired[bool]
    unverified_dependencies: NotRequired[list[str]]
    related_addrs: NotRequired[list[str]]


class ScanError(TypedDict):
    addr: str | None
    error: str


class ScanPage(TypedDict):
    truncated: NotRequired[bool]
    cache_id: NotRequired[str]
    history_warning: NotRequired[str]
    history_compared: NotRequired[int]
    counts_omitted: NotRequired[bool]
    errors_total: NotRequired[int]
    changed_ctrees_total: NotRequired[int]
    changed_findings_total: NotRequired[int]
    unstable_functions_total: NotRequired[int]
    timed_out: NotRequired[bool]
    partial: NotRequired[bool]
    coverage_warning: NotRequired[str]
    ctree_digests: NotRequired[dict[str, str]]
    unstable_functions: NotRequired[list[str]]
    changed_ctrees: NotRequired[list[str]]
    changed_findings: NotRequired[list[str]]
    page_digest: NotRequired[str]
    page_reused: NotRequired[bool]
    primed_functions: NotRequired[int]
    priming_restarted: NotRequired[bool]
    functions_skipped: NotRequired[int]
    batch_groups: NotRequired[list[dict]]
    warning_trace: NotRequired[list[dict]]
    library_local_names: NotRequired[dict[str, int]]
    cache_mode: NotRequired[str]
    reviewed_omitted: NotRequired[int]
    legacy_reopened: NotRequired[int]
    legacy_unverified: NotRequired[int]
    rules_version: NotRequired[str]
    unreviewed_by_rule: NotRequired[dict[str, int]]
    code_spans_scanned: NotRequired[Annotated[int, "Executable segment spans inspected"]]
    next_code_start: NotRequired[Annotated[str | None, "Inclusive address for the next executable segment page"]]
    switch_table_counts: NotRequired[Annotated[dict[str, int], "Subset of visible global_auto_name findings by PE jump table status. Included in the original counts."]]
    data_items_scanned: NotRequired[
        Annotated[int, "Defined item heads inspected on this global data page"]
    ]
    next_global_start: NotRequired[
        Annotated[
            str | None,
            "Inclusive address for the next global data page, or null at the end",
        ]
    ]
    functions_total: int
    functions_scanned: Annotated[int, "Inputs attempted on this page, including errors"]
    errors: list[ScanError]
    counts: Annotated[
        dict[str, int],
        "Findings per rule on this page before finding pagination",
    ]
    findings: list[Finding] | list[list]
    finding_columns: NotRequired[list[str]]
    finding_values: NotRequired[dict[str, list[str]]]
    findings_total: int
    next_finding_offset: int | None
    next_offset: int | None


def _select(kinds, include_remnants):
    if isinstance(kinds, str):
        kinds = [s.strip() for s in kinds.split(",")]
    selected = set()
    visible_remnants = set()
    for kind in kinds:
        if kind == "all":
            selected.update(DEFAULT_RULES)
        elif kind in GROUPS:
            selected.update(GROUPS[kind])
            if kind in {"width", "remnants"}:
                visible_remnants.update(GROUPS[kind])
        elif kind in RULES:
            selected.add(kind)
            visible_remnants.add(kind)
        else:
            raise IDAError(f"Unknown kind {kind!r}. Use a rule ID, all, or a group: {', '.join(GROUPS)}.")
    if not selected:
        raise IDAError("Choose at least one kind.")
    return selected, selected if include_remnants else visible_remnants


def _bare(e):
    while e.op == hx.cot_cast:
        e = e.x
    return e


def _return_reads(cf):
    """Match direct local reads to their return statement, including casts."""
    for item in cf.treeitems:
        if item.op == hx.cit_return:
            expr = _bare(item.cinsn.creturn.expr)
            if expr.op == hx.cot_var and item.ea != BAD:
                yield expr.index, expr.v.idx, item.ea


def _switch_values(values, width):
    """Keep Hex-Rays formatting for unique labels and flag aliases at selector width."""
    if width not in (1, 2, 4, 8) or len(values) < 2:
        return values, None
    mask = (1 << (8 * width)) - 1
    if 0 <= values[0] and values[-1] <= mask:
        return values, None
    representatives = {}
    examples = []
    for raw in values:
        key = raw & mask
        first = representatives.setdefault(key, raw)
        if first != raw and len(examples) < 4:
            examples.append(f"{first:#x} and {raw:#x} both select {key:#x}")
    if not examples:
        return values, None
    evidence = (f"Switch has {len(values)} raw case values but {len(representatives)} distinct "
                f"values at {width * 8} bits. Check the original branches. " + ", ".join(examples))
    return list(representatives.values()), evidence


def _selector_index_domain(ea, info, values, data):
    """Report a verified case-number domain without changing switch metadata."""
    if not hasattr(info, "get_lowcase") or not hasattr(ida_xref, "calc_switch_cases"):
        return ""
    if not 0 < len(data) == info.ncases <= 256 or len(values) > len(data):
        return ""
    try:
        cases = ida_xref.calc_switch_cases(ea, info)
        if not cases or not 0 < len(cases.cases) == len(cases.targets) <= len(data):
            return ""
        low = info.get_lowcase()
        by_index, targets = {}, {}
        for group, target in zip(cases.cases, cases.targets):
            if target == BAD or len(group) > len(data):
                return ""
            for case in group:
                index = int(case) - low
                if not 0 <= index < len(data) or index in by_index:
                    return ""
                slot = data[index]
                if targets.setdefault(slot, target) != target:
                    return ""
                by_index[index] = target
        if len(by_index) != len(data):
            return ""
        indices = {index for index, target in by_index.items() if target != info.defjump}
        if not indices or len(indices) != len(values) or indices != set(values):
            return ""
        return (f" Labels match all {len(indices)} non-default input indices "
                f"(case minus {low:#x}, {len(data) - len(indices)} defaults). "
                "Check whether the selector lookup was already applied.")
    except (CancelledError, IDASyncError):
        raise
    except (AttributeError, TypeError, ValueError, OverflowError, RuntimeError):
        return ""


def _selector_counts(table, data, low, end):
    """Count stored occurrences, keeping enum membership separate from reachability."""
    element = table.type.get_array_element()
    if (not element or not element.is_enum() or element.get_size() != 1
            or element.is_signed() or element.is_bitmask_enum()):
        return {}
    members = ida_typeinf.enum_type_data_t()
    if not element.get_enum_details(members) or not len(members):
        return {}
    labels = {int(member.value) for member in members}
    if not all(0 <= value <= 255 for value in labels):
        return {}
    outside = [value for value in data if not low <= value < end]
    labeled = sum(value in labels for value in outside)
    return dict(inside=len(data) - len(outside), outside_labeled=labeled,
                outside_unlabeled=len(outside) - labeled)


def _direct_selector_gap(ea, info, table, values, counts=None):
    # After an indexed switch becomes a direct subtable, the byte lookup
    # can survive in the ctree. Storage alone does not prove reachability.
    if info.flags & ida_nalt.SWI_SPARSE or not 1 <= info.ncases <= 256:
        return
    low = info.get_lowcase()
    end = low + info.ncases
    size = table.type.get_size()
    if not (0 <= low < end <= 256 and 1 <= size <= 256
            and all(low <= v < end for v in values)
            and ida_bytes.get_item_size(table.obj_ea) == size):
        return
    refs = set(idautils.CodeRefsFrom(ea, False))
    if not refs:
        return
    cases = ida_xref.calc_switch_cases(ea, info)
    if not cases or not cases.targets or BAD in cases.targets:
        return
    covered = set(cases.targets)
    if info.defjump != BAD:
        covered.add(info.defjump)
    extra = refs - covered
    if not extra or not covered.issubset(refs):
        return
    data = ida_bytes.get_bytes(table.obj_ea, size)
    if not data or len(data) != size or not all(ida_bytes.is_loaded(table.obj_ea + i) for i in range(size)):
        return
    below = sum(v < low for v in data)
    above = sum(v >= end for v in data)
    if below or above:
        if counts is not None:
            counts.update(_selector_counts(table, data, low, end))
        return (f"Direct switch has extra code references outside recorded cases and default ({len(extra)}). "
                f"Selector storage ({size} bytes) has {below} below {low} and {above} above {end - 1}. "
                "Check input bounds before inferring which bytes are reachable.")


def _indexed_switch_gap(ea, selector, values, counts=None):
    """Compare an indexed expression with recorded switch metadata and code references."""
    if selector.op != hx.cot_idx or selector.type.get_size() != 1 or ea == BAD:
        return
    table = _bare(selector.x)
    if table.op != hx.cot_obj or not table.type.is_array():
        return
    info = ida_nalt.get_switch_info(ea)
    if not info:
        return
    if not info.flags & ida_nalt.SWI_INDIRECT:
        return _direct_selector_gap(ea, info, table, values, counts)
    if info.get_vtable_element_size() != 1:
        return
    offset = info.values - table.obj_ea
    if not 0 <= offset < table.type.get_size():
        return
    slots = info.get_jtable_size()
    if not 0 < slots <= 256:
        return
    outside = [value for value in values if value >= slots]
    if outside:
        detail = ""
        # Limit the read to the exact declared selector window. A larger
        # backing array can contain adjacent unrelated data.
        if 0 < info.ncases <= 256 and offset + info.ncases <= table.type.get_size():
            data = ida_bytes.get_bytes(info.values, info.ncases)
            if data and len(data) == info.ncases and all(
                    ida_bytes.is_loaded(info.values + i) for i in range(info.ncases)):
                invalid = sum(b >= slots for b in data)
                detail = (f" Selector window at {info.values:#x} (array +{offset:#x}) has "
                          f"{invalid} of {info.ncases} bytes outside the slot range.")
                if not invalid:
                    detail += _selector_index_domain(ea, info, values, data)
        return (f"Indexed switch has {len(outside)} of {len(values)} labels outside the recorded "
                f"{slots} jump slots (first {outside[0]:#x}).{detail} Verify selector bytes and switch "
                "metadata before assigning an enum.")


def _shift_x87_arguments(pending, st0, delta):
    """Move the surviving incoming values to their new TOP-relative register numbers."""
    floating = [(reg, arg) for reg, arg in pending.items() if st0 <= reg < st0 + 8]
    for reg, _ in floating:
        del pending[reg]
    for reg, arg in floating:
        if st0 <= reg + delta < st0 + 8:
            pending[reg + delta] = arg


def _data_segment(seg):
    return (
        seg
        and seg.type in (ida_segment.SEG_DATA, ida_segment.SEG_BSS)
        and ida_segment.get_segm_class(seg).upper() != "STACK"
    )


def _unnamed_global(ea):
    """Resolve interior references to the owning IDB item before checking its name."""
    head = ida_bytes.get_item_head(ea)
    flags = ida_bytes.get_flags(head)
    if ida_bytes.is_align(flags) or ida_bytes.is_code(flags) or ida_bytes.is_strlit(flags):
        return None
    if not ida_bytes.is_data(flags) and not _data_segment(ida_segment.getseg(ea)):
        return None
    name = ida_name.get_ea_name(head) or ""
    if name and not (AUTO_DATA.fullmatch(name) or ida_bytes.has_dummy_name(flags)):
        return None
    if ida_bytes.is_data(flags):
        aggregate = enclosing_named_aggregate(head)
        if aggregate and not AUTO_DATA.fullmatch(ida_name.get_ea_name(aggregate[0])):
            return None
    return head, name


def _global_row(head, name, reference=None, function=None):
    addr = hex(head)
    return Finding(
        rule="global_name",
        status="defect",
        global_ea=addr,
        function=hex(function) if function is not None else None,
        ea=hex(reference) if reference is not None else addr,
        subject=name or addr,
        evidence=f"Global data at {addr} "
        + (f"has a generated name ({name})" if name else "has no name"),
    )


def _data_heads(start):
    seg = ida_segment.getseg(start) or ida_segment.get_next_seg(start)
    while seg:
        if _data_segment(seg):
            yield from idautils.Heads(max(start, seg.start_ea), seg.end_ea)
        seg = ida_segment.get_next_seg(seg.start_ea)


def _global_rows_from_data_item(ea):
    flags = ida_bytes.get_flags(ea)
    if ida_bytes.is_strlit(flags):
        name = ida_name.get_ea_name(ea)
        if (name and AUTO_DATA.fullmatch(name) and not ida_bytes.has_user_name(flags)
                and any(ida_bytes.is_code(ida_bytes.get_flags(ref)) for ref in idautils.DataRefsTo(ea))):
            yield _global_row(ea, name)
    obj = _unnamed_global(ea)
    if obj:
        yield _global_row(*obj)
    for target in idautils.DataRefsFrom(ea):
        if not ida_bytes.is_unknown(ida_bytes.get_flags(target)):
            continue
        obj = _unnamed_global(target)
        if not obj or enclosing_named_aggregate(target):
            continue
        # Attribute the target to one scanned data item, even across pages.
        first = next((src for src in idautils.DataRefsTo(target)
                      if ida_bytes.is_data(ida_bytes.get_flags(src))
                      and _data_segment(ida_segment.getseg(src))), None)
        if ea == first:
            row = _global_row(*obj)
            row["related_addrs"] = [hex(ea)]
            row["evidence"] += f"; undefined target referenced by data item at {ea:#x}"
            yield row


def _rules_version():
    from .rpc import MCP_SERVER
    return MCP_SERVER.version


def _ctree_digest(cf):
    from ..snapshot_sample import ctree_digest
    return scan_loop(lambda check: ctree_digest(cf, hx, checkpoint=check))


def _check_finding_offset(offset, total):
    if offset and offset >= total:
        raise IDAError(f"finding_offset={offset} is outside the {total} findings on this page. Restart at finding_offset=0.")


def _continuation(end, total, following, cursor):
    if end < total:
        return {"coverage_warning": f"{total - end} more findings on this page. Repeat with finding_offset={end} before advancing."}
    if following is not None:
        return {"coverage_warning": f"Continue with {cursor}={following} and finding_offset=0."}
    return {}


def _scan_globals(start, count, finding_offset, limit, reviews):
    heads = iter(_data_heads(start))
    rows = []
    checked = 0
    for ea in islice(heads, count):
        checked += 1
        if ida_bytes.is_data(ida_bytes.get_flags(ea)):
            for row in _global_rows_from_data_item(ea):
                if reviews.visible(row):
                    rows.append(row)
    following = next(heads, None)
    _check_finding_offset(finding_offset, len(rows))
    end = finding_offset + limit
    return ScanPage(
        rules_version=_rules_version(), partial=following is not None or end < len(rows),
        functions_total=0,
        functions_scanned=0,
        errors=[],
        counts={"global_name": len(rows)} if rows else {},
        findings=rows[finding_offset:end],
        findings_total=len(rows),
        next_offset=None,
        next_finding_offset=end if end < len(rows) else None,
        reviewed_omitted=reviews.omitted, legacy_reopened=reviews.legacy_reopened,
        data_items_scanned=checked,
        next_global_start=hex(following) if following is not None else None,
        **_continuation(end, len(rows), hex(following) if following is not None else None, "global_start"),
    )


def _unowned_code_row(ea, seg_end):
    end = ea
    instructions = 0
    while (end < seg_end and instructions < 256 and ida_bytes.is_code(ida_bytes.get_flags(end))
           and not ida_funcs.get_fchunk(end)):
        end = ida_bytes.get_item_end(end)
        instructions += 1
    if not instructions:
        return None
    return Finding(
        rule="unowned_code", status="review", function=None, ea=hex(ea), end_ea=hex(end),
        subject=ida_name.get_ea_name(ea) or hex(ea),
        evidence=f"{instructions} decoded instruction(s) at [{ea:#x}, {end:#x}) outside all function chunks",
    )


def _code_spans(start):
    seg = ida_segment.getseg(start) or ida_segment.get_next_seg(start)
    while seg:
        if seg.perm & ida_segment.SEGPERM_EXEC or (not seg.perm and seg.type == ida_segment.SEG_CODE):
            ea = max(start, seg.start_ea)
            while ea < seg.end_ea:
                chunk = ida_funcs.get_fchunk(ea)
                row = None
                if chunk:
                    end = chunk.end_ea
                elif ida_bytes.is_code(ida_bytes.get_flags(ea)):
                    row = _unowned_code_row(ea, seg.end_ea)
                    end = int(row["end_ea"], 16)
                else:
                    end = ida_bytes.next_head(ea, seg.end_ea)
                yield ea, row
                ea = end
        seg = ida_segment.get_next_seg(seg.start_ea)


def _scan_unowned_code(start, count, finding_offset, limit, reviews):
    spans = _code_spans(start)
    page = list(islice(spans, count))
    rows = [row for _, row in page if row and reviews.visible(row)]
    following = next(spans, None)
    _check_finding_offset(finding_offset, len(rows))
    end = finding_offset + limit
    return ScanPage(
        rules_version=_rules_version(), partial=following is not None or end < len(rows),
        functions_total=0, functions_scanned=0, errors=[], code_spans_scanned=len(page),
        counts={"unowned_code": len(rows)} if rows else {}, findings_total=len(rows),
        findings=rows[finding_offset:end], reviewed_omitted=reviews.omitted, legacy_reopened=reviews.legacy_reopened,
        next_finding_offset=end if end < len(rows) else None, next_offset=None,
        next_code_start=hex(following[0]) if following else None,
        **_continuation(end, len(rows), hex(following[0]) if following else None, "code_start"),
    )


def _root(e):
    if e.op == hx.cot_var:
        return ("local", e.v.idx)
    if e.op == hx.cot_obj:
        return ("global", e.obj_ea)
    return None


def _scale(t):
    if t.is_ptr_or_array():
        size = t.get_ptrarr_object().get_size()
        if 0 < size < 0x10000000:
            return size
    return 1


def _named_enum_literal(e):
    e = _bare(e)
    if e.op != hx.cot_num or not (e.n.nf.is_enum() or e.type.is_enum()):
        return False
    label = ida_lines.tag_remove(e.n._print(e.type))
    return all(part.isidentifier() for part in label.split("::"))


def _number(e):
    e = _bare(e)
    if e.op != hx.cot_num:
        return None
    n = e.numval()
    bits = min(64, max(1, e.type.get_size()) * 8)
    if e.type.is_signed() and n & (1 << (bits - 1)):
        return (n & ((1 << bits) - 1)) - (1 << bits)
    return n


def _address(e, union_field=None):
    """Return the root, byte offset and whether the expression takes the root's address."""
    e = _bare(e)
    if e.op == hx.cot_ref:
        root = _root(_bare(e.x))
        return (root, 0, True) if root else _address(e.x)
    if e.op in (hx.cot_add, hx.cot_sub, hx.cot_idx):
        base, index = e.x, e.y
        n = _number(index)
        if n is None and e.op == hx.cot_add:
            base, n = index, _number(base)
        if n is None:
            return None  # varying index or multiple roots
        part = _address(base, union_field)
        if part:
            root, off, by_ref = part
            delta = n * _scale(base.type)
            return root, (off - delta if e.op == hx.cot_sub else off + delta), by_ref
        return None
    root = _root(e)
    # Only the access collector accepts a numeric union arm as a distinct
    # address. Taking the address of the arm itself is a storage access.
    if (union_field is not None and e.op == hx.cot_memref and e.type.is_integral()
            and e.x.op == hx.cot_var and e.x.type.is_union()):
        root = union_field(e)
    return (root, 0, False) if root else None


def _adjusted_temporaries(block):
    """Match tmp = p + delta, if (!p) tmp = NULL, use(tmp) in one block."""
    statements = list(block.cblock)
    for init, guard, use in zip(statements, statements[1:], statements[2:]):
        if (init.op != hx.cit_expr or init.cexpr.op != hx.cot_asg or guard.op != hx.cit_if
                or guard.cif.ielse is not None or use.op != hx.cit_expr
                or guard.label_num >= 0 or use.label_num >= 0):
            continue
        test = _bare(guard.cif.expr)
        if test.op == hx.cot_eq and _number(test.y) == 0:
            pointer = _root(_bare(test.x))
        elif test.op == hx.cot_lnot:
            pointer = _root(_bare(test.x))
        else:
            continue
        temp = _root(init.cexpr.x)
        address = _address(init.cexpr.y)
        if (not temp or temp[0] != "local" or temp == pointer or not address
                or address[0] != pointer or address[1] <= 0 or address[2]):
            continue
        zero = guard.cif.ithen
        if zero.op == hx.cit_block and len(zero.cblock) == 1:
            zero = zero.cblock.front()
        if (zero.op != hx.cit_expr or zero.cexpr.op != hx.cot_asg or _root(zero.cexpr.x) != temp
                or _number(zero.cexpr.y) != 0):
            continue
        call = _bare(use.cexpr.y if use.cexpr.op == hx.cot_asg else use.cexpr)
        if call.op == hx.cot_call and any(_root(_bare(arg)) == temp for arg in call.a):
            yield pointer, (address[1], call.index)


def _adjusted_argument(expr):
    """Recognize a null-preserving C++ base adjustment, including MSVC's mask."""
    e = _bare(expr)
    if e.op == hx.cot_tern:
        test = _bare(e.x)
        if test.op == hx.cot_ne and _number(e.z) == 0:
            value = e.y
        elif test.op == hx.cot_eq and _number(e.y) == 0:
            value = e.z
        else:
            return None
    elif e.op == hx.cot_band:
        mask, value = _bare(e.y), e.x
        if mask.op != hx.cot_neg:
            mask, value = _bare(e.x), e.y
        if mask.op != hx.cot_neg:
            return None
        test = _bare(mask.x)
        if test.op != hx.cot_ne:
            return None
    else:
        return None
    pointer = test.x if _number(test.y) == 0 else test.y if _number(test.x) == 0 else None
    address = _address(value)
    if (pointer is not None and address and not address[2] and address[1] > 0
            and _root(_bare(pointer)) == address[0]):
        return address[:2]
    return None


def _global_destination(expr):
    expr = _bare(expr)
    if expr.op in (hx.cot_add, hx.cot_sub):
        offset = _number(expr.y)
        if offset is None:
            return None
        base = _global_destination(expr.x)
        if base:
            delta = offset * _scale(expr.x.type)
            return base[0], base[1] + (delta if expr.op == hx.cot_add else -delta)
    if expr.op == hx.cot_ref:
        obj = expr.x
        if obj.op == hx.cot_obj:
            return obj.obj_ea, 0
    if expr.op == hx.cot_obj and expr.type.is_array():
        return expr.obj_ea, 0
    return None


def _split_vector_definition(var, ea, uses, parents):
    """Recognize two aligned ctree half-stores from one full AVX2 definition."""
    if (var.width != 32 or var.defea == BAD or ida_ida.inf_get_procname() != "metapc"
            or ida_bytes.get_item_head(var.defea) != ea):
        return None
    insn = ida_ua.insn_t()
    if not ida_ua.decode_insn(insn, ea):
        return None
    mnemonic = insn.get_canon_mnem()
    if mnemonic not in ("vpxor", "vpand", "vpandn", "vpor"):
        return None
    dst, a, b = (insn.ops[i] for i in range(3))
    if (dst.type != ida_ua.o_reg or ida_ua.get_dtype_size(dst.dtype) != 32
            or dst.reg != hx.mreg2reg(var.get_reg1(), 32)
            or a.type != ida_ua.o_reg or a.reg == dst.reg
            or b.type == ida_ua.o_void or (b.type == ida_ua.o_reg and b.reg == dst.reg)
            or insn.ops[3].type != ida_ua.o_void):
        return None
    halves = set()
    for use in uses:
        member = parents.get(use.index)
        if member is None or member.op != hx.cot_memref or not member.type.is_array():
            continue
        if member.type.get_size() != 32 or not member.x.type.is_union():
            continue
        ptr = parents.get(member.index)
        offset = 0
        if ptr is not None and ptr.op == hx.cot_idx:
            if ptr.y.op != hx.cot_num:
                continue
            offset = ptr.y.numval() * ptr.type.get_size()
            ptr = parents.get(ptr.index)
            if ptr is None or ptr.op != hx.cot_ref:
                continue
            ptr = parents.get(ptr.index)
        if ptr is not None and ptr.op == hx.cot_cast:
            ptr = parents.get(ptr.index)
        if ptr is None or ptr.op != hx.cot_ptr or ptr.type.get_size() != 16:
            continue
        store = parents.get(ptr.index)
        if store is not None and store.op == hx.cot_asg and store.x.index == ptr.index and store.ea == ea:
            halves.add(offset)
    return mnemonic if halves == {0, 16} else None


def _zero_byte_store_source(func, ea, var):
    """Prove a stored AL is zero on the fallthrough of TEST AL, AL / JNZ."""
    if (ida_ida.inf_get_procname() != "metapc" or not ida_ida.inf_is_32bit_exactly()
            or var.width != 1 or hx.get_mreg_name(var.get_reg1(), 1) != "al"):
        return None
    insn = ida_ua.insn_t()
    if not ida_ua.decode_insn(insn, ea) or insn.get_canon_mnem() != "mov":
        return None
    dst, src = insn.ops[0], insn.ops[1]
    if (dst.type not in (ida_ua.o_displ, ida_ua.o_phrase, ida_ua.o_mem)
            or src.type != ida_ua.o_reg or ida_ua.get_dtype_size(src.dtype) != 1
            or ida_idp.get_reg_name(src.reg, 1) != "al"):
        return None
    al = src.reg
    after_jnz = False
    for _ in range(12):
        prev = ida_bytes.prev_head(ea, func.start_ea)
        if (prev == BAD or not compat.function_contains(func, prev)
                or list(idautils.CodeRefsTo(ea, True)) != [prev]
                or ida_tryblks.is_ea_tryblks(ea, ida_tryblks.TBEA_SEHLPAD)
                or not ida_ua.decode_insn(insn, prev) or prev + insn.size != ea):
            return None
        mnemonic = insn.get_canon_mnem()
        left, right = insn.ops[0], insn.ops[1]
        if after_jnz:
            if (mnemonic == "test" and left.type == right.type == ida_ua.o_reg
                    and left.reg == right.reg == al and ida_ua.get_dtype_size(left.dtype) == 1):
                return prev
            return None
        if mnemonic == "jnz":
            if left.type != ida_ua.o_near or left.addr >= prev:
                return None
            after_jnz = True
        elif mnemonic in ("add", "sub"):
            if (left.type != ida_ua.o_reg or ida_ua.get_dtype_size(left.dtype) != 4
                    or ida_idp.get_reg_name(left.reg, 4) == "eax"):
                return None
        elif mnemonic not in ("cmp", "jl", "jnb"):
            return None
        ea = prev
    return None


def _leaf_instruction_context(func):
    """Describe narrow x86 leaf idioms without changing the warning or its status."""
    if ida_ida.inf_get_procname() != "metapc" or not 2 <= func.end_ea - func.start_ea <= 16:
        return None
    ea = func.start_ea
    ins = ida_ua.insn_t()
    width = ida_ua.decode_insn(ins, ea)
    if (width <= 0 or ea + width + 1 != func.end_ea or ida_bytes.get_byte(ea + width) != 0xC3
            or not ida_bytes.is_code(ida_bytes.get_flags(ea + width))
            or list(idautils.Chunks(ea)) != [(ea, func.end_ea)]):
        return None
    op = ida_ua.print_insn_mnem(ea).lower()
    if (re.fullmatch(r"cmp(?:eq|lt|le|neq|nlt|nle|ord|unord)?s[sd]", op)
            and ins.ops[0].type == ida_ua.o_reg
            and ins.ops[1].type in (ida_ua.o_mem, ida_ua.o_phrase, ida_ua.o_displ)):
        bits = 32 if op.endswith("ss") else 64
        if ida_ua.get_dtype_size(ins.ops[1].dtype) * 8 == bits:
            return (f"{op} + RET reads a {bits}-bit memory operand. Upper lanes come from the "
                    "destination register. Check whether the highlighted temporary is the scalar source.")
    if 0xD8 <= ida_bytes.get_byte(ea) <= 0xDF and op.startswith("f"):
        return (f"{op} + RET uses the x87 register stack. Check entry depth, TOP and the "
                "expected exit depth before changing the C return type.")
    return None


def _popped_x87_control_word(func, cf, warning, locals_):
    """Match FNSTCW [ESP], POP reg32, and a read confined to the stored word."""
    if (ida_ida.inf_get_procname() != "metapc" or not ida_ida.inf_is_32bit_exactly()
            or warning.ea == BAD):
        return None
    read = ida_ua.insn_t()
    if not ida_ua.decode_insn(read, warning.ea) or read.get_canon_mnem() not in ("and", "test", "cmp"):
        return None
    dst = read.ops[0]
    width = ida_ua.get_dtype_size(dst.dtype)
    if dst.type != ida_ua.o_reg or width not in (1, 2) or read.ops[1].type != ida_ua.o_imm:
        return None

    # Both the POP and its consumer must be reached through these instructions.
    chain = []
    ea = read.ea
    for _ in range(2):
        prev = ida_bytes.prev_head(ea, func.start_ea)
        insn = ida_ua.insn_t()
        if (prev == BAD or not compat.function_contains(func, prev)
                or not ida_ua.decode_insn(insn, prev) or prev + insn.size != ea
                or list(idautils.CodeRefsTo(ea, True)) != [prev]
                or ida_tryblks.is_ea_tryblks(ea, ida_tryblks.TBEA_SEHLPAD)):
            return None
        chain.append(insn)
        ea = prev
    pop, store = chain
    reg = pop.ops[0]
    if (pop.get_canon_mnem() != "pop" or reg.type != ida_ua.o_reg or reg.dtype != ida_ua.dt_dword
            or ida_idp.get_reg_name(reg.reg, width) != ida_idp.get_reg_name(dst.reg, width)):
        return None
    mem = store.ops[0]
    if (store.get_canon_mnem() not in ("fnstcw", "fstcw") or store.segpref or mem.dtype != ida_ua.dt_word
            or mem.type != ida_ua.o_phrase or mem.specflag1 != 1 or mem.specflag2 != 0x24
            or not ida_bytes.is_stkvar(ida_bytes.get_flags(store.ea), 0)):
        return None
    matches = [v for v in locals_ if warning.text == f"variable '{v.name}' is possibly undefined"]
    if len(matches) != 1:
        return None
    var = matches[0]
    if (not var.is_stk_var() or var.width not in (1, 2)
            or var.get_stkoff() - cf.get_stkoff_delta() != ida_frame.calc_frame_offset(func, 0, store, mem)):
        return None
    return var.name, store.ea


def _local_call_returns(ret_ea):
    """Match IDA's RET-to-continuation edges to direct internal calls."""
    edges = set()
    for continuation in idautils.CodeRefsFrom(ret_ea, False):
        call_ea = ida_bytes.prev_head(continuation, 0)
        insn = ida_ua.insn_t()
        if (call_ea != BAD and ida_ua.decode_insn(insn, call_ea)
                and call_ea + insn.size == continuation and ida_idp.is_call_insn(insn)
                and insn.ops[0].type == ida_ua.o_near):
            edges.add((continuation, insn.ops[0].addr))
    return edges


def _isolated_epilogue_after_noreturn(block, func):
    """Recognize retained bytes immediately after an IDA-confirmed terminal call."""
    start = block.start_ea
    if start == func.start_ea or any(block.preds()):
        return False
    call_ea = ida_bytes.prev_head(start, 0)
    insn = ida_ua.insn_t()
    if (call_ea == BAD or not compat.function_contains(func, call_ea)
            or not ida_ua.decode_insn(insn, call_ea) or call_ea + insn.size != start
            or not ida_idp.is_call_insn(insn) or insn.ops[0].type != ida_ua.o_near):
        return False
    target = ida_funcs.get_func(insn.ops[0].addr)
    if target is None or target.start_ea != insn.ops[0].addr or ida_funcs.func_does_return(target.start_ea):
        return False
    for ea in idautils.Heads(start, block.end_ea):
        if (ida_tryblks.is_ea_tryblks(ea, ida_tryblks.TBEA_ANY)
                or ida_bytes.has_user_name(ida_bytes.get_flags(ea))
                or any(not start <= ref.frm < block.end_ea for ref in idautils.XrefsTo(ea, 0))):
            return False
    return True


def _exception_funclet_exit(block, entry, local_calls, unwind_actions):
    """Exempt exits reachable only from confirmed filters or C++ unwind actions."""
    pending = [block]
    seen = set()
    found_funclet = False
    while pending:
        current = pending.pop()
        ea = current.start_ea
        if ea in seen:
            continue
        seen.add(ea)
        if ea == entry or ida_tryblks.is_ea_tryblks(ea, ida_tryblks.TBEA_SEHLPAD):
            return False
        # A normal-path CALL into this cleanup returns to the instruction after
        # the CALL. An ordinary branch into the very same block is still relevant.
        preds = [p for p in current.preds() if (p.end_ea, ea) not in local_calls]
        if not preds:
            if ea not in unwind_actions and not ida_tryblks.is_ea_tryblks(ea, ida_tryblks.TBEA_SEHFILT):
                return False
            found_funclet = True
        pending.extend(preds)
    return found_funclet


def _target_type(t):
    return t.get_ptrarr_object() if t.is_ptr_or_array() else t


def _function_details(tif):
    func = tif.get_pointed_object() if tif.is_funcptr() else tif
    details = ida_typeinf.func_type_data_t()
    if func.is_func() and func.get_func_details(details, ida_typeinf.GTD_NO_ARGLOCS):
        return details
    return None


def _callback_signature(tif):
    """Compare by-value parameters without their top-level cv-qualifiers."""
    original = _target_type(tif)
    normalized = ida_typeinf.tinfo_t(original)
    normalized.detach()
    for i in range(normalized.get_nargs()):
        arg = normalized.get_nth_arg(i)
        if arg.is_const() or arg.is_volatile():
            arg.detach()
            if (not arg.clr_const_volatile()
                    or normalized.set_funcarg_type(i, arg) != ida_typeinf.TERR_OK):
                return original
    return normalized


def _zero_return_cleanup(ea):
    if ida_ida.inf_get_procname() != "metapc" or not ida_ida.inf_is_32bit_exactly():
        return None
    func = ida_funcs.get_func(ea)
    if func is None or func.start_ea != ea or func.end_ea - ea not in (3, 5):
        return None
    if list(idautils.Chunks(ea)) != [(ea, func.end_ea)]:
        return None
    data = ida_bytes.get_bytes(ea, func.end_ea - ea)
    if not data or data[:2] not in (b"\x31\xc0", b"\x33\xc0"):
        return None
    if data[2:] == b"\xc3":
        return 0
    if len(data) == 5 and data[2] == 0xc2:
        return int.from_bytes(data[3:], "little")
    return None


def _call_operand_type(ea):
    operand = ida_typeinf.tinfo_t()
    if ea != BAD and ida_nalt.get_op_tinfo(operand, ea, 0) and (operand.is_funcptr() or operand.is_func()):
        insn = ida_ua.insn_t()
        if ida_ua.decode_insn(insn, ea) and (ida_idp.is_call_insn(insn) or ida_idp.is_indirect_jump_insn(insn)):
            return operand
    return None


def _declared_type(ea):
    tif = ida_typeinf.tinfo_t()
    # IDA also caches guesses in the IDB. USERTI covers both user and library declarations.
    if ida_nalt.is_userti(ea):
        ida_nalt.get_tinfo(tif, ea)
    return tif


def _library_buffer_view(func, cf, idx, local_type, cast_type):
    """Recognize SIMD views of byte buffers in type-library-identified CRT routines."""
    if not func.flags & ida_funcs.FUNC_LIB or not local_type.is_ptr():
        return False
    target = local_type.get_pointed_object()
    if not target.is_void() or target.is_volatile():
        return False
    qualifier = "const " if target.is_const() else ""
    if cast_type not in {f"{qualifier}__m{bits}i *" for bits in (128, 256, 512)}:
        return False
    name = ida_funcs.get_func_name(func.start_ea)
    symbol = re.fullmatch(r"(_?(?:memcpy|memmove|memset))(?:_\d+)?", name)
    if not symbol:
        return False
    entry = _declared_type(func.start_ea)
    if not entry.is_func():
        return False
    if name != symbol[1]:
        primary_ea = ida_name.get_name_ea(BAD, symbol[1])
        primary = ida_funcs.get_func(primary_ea) if primary_ea != BAD else None
        if not (primary and primary.start_ea == primary_ea and primary.flags & ida_funcs.FUNC_LIB
                and entry.equals_to(_declared_type(primary_ea))):
            return False
    param = next((i for i, lvar in enumerate(cf.argidx) if lvar == idx), -1)
    if param < 0 or param >= entry.get_nargs() or not entry.get_nth_arg(param).equals_to(local_type):
        return False
    til = ida_typeinf.get_idati()
    for i in range(til.nbases):
        record = ida_typeinf.get_named_type(til.base(i), symbol[1], ida_typeinf.NTF_SYMM)
        standard = ida_typeinf.tinfo_t()
        if record and standard.deserialize(til, record[1], record[2]) and standard.equals_to(entry):
            return True
    return False


def _addressed_object(expr):
    if expr.op == hx.cot_ref and expr.x.op == hx.cot_obj:
        return expr.x.obj_ea
    if expr.op == hx.cot_obj and _declared_type(expr.obj_ea).is_array():
        return expr.obj_ea
    return BAD


def _array_end_reference(cast, parent, func, cf, endpoint=None):
    """Correlate a range endpoint in the ctree with a user-selected array offset."""
    if endpoint is None:
        endpoint = _addressed_object(cast.x)
    if endpoint == BAD or parent is None:
        return None
    comparison = hx.is_relational(parent.op)
    if parent.op != hx.cot_call and not comparison:
        return None
    if comparison:
        peer = parent.y if parent.x.index == cast.index else parent.x
        if not peer.type.is_ptr() or not peer.type.equals_to(cast.type):
            return None

    ea = cast.x.ea if cast.x.ea != BAD else cast.ea
    insn = ida_ua.insn_t()
    if ea == BAD and comparison:
        ea = parent.ea
        if ida_ida.inf_get_procname() != "metapc" or ea == BAD or not ida_ua.decode_insn(insn, ea):
            return None
        # Hex-Rays can anchor the comparison on the conditional jump.
        if insn.get_canon_mnem() in {
            "jz", "jnz", "je", "jne", "ja", "jae", "jb", "jbe", "jg", "jge", "jl", "jle",
        }:
            pred = ida_bytes.prev_head(ea, 0)
            if (pred == BAD or not compat.function_contains(func, pred)
                    or set(idautils.CodeRefsTo(ea, True)) != {pred}
                    or not ida_ua.decode_insn(insn, pred) or pred + insn.size != ea
                    or insn.get_canon_mnem() != "cmp"):
                return None
            ea = pred
        elif insn.get_canon_mnem() != "cmp":
            return None
    if ea == BAD or not ida_ua.decode_insn(insn, ea):
        return None
    for op in insn.ops:
        if op.type == ida_ua.o_void:
            break
        if op.type != ida_ua.o_imm or op.value != endpoint:
            continue
        ref = ida_nalt.refinfo_t()
        if (not ida_nalt.get_refinfo(ref, ea, op.n) or ref.target == BAD or ref.base != 0
                or ref.tdelta <= 0 or ref.target + ref.tdelta != endpoint):
            continue
        array = _declared_type(ref.target)
        if not array.is_array() or array.get_size() != ref.tdelta:
            continue
        if array.get_array_element().get_final_type_name() != _target_type(cast.type).get_final_type_name():
            continue
        if parent.op == hx.cot_call and not any(
            _addressed_object(arg) == ref.target for arg in parent.a if arg.index != cast.index
        ):
            continue
        name = ida_name.get_ea_name(ref.target) or hex(ref.target)
        evidence = (f"Operand {op.n} references the exclusive end &{name}[{array.get_array_nelems()}] "
                    f"({hex(ref.target)} + {hex(ref.tdelta)}); Hex-Rays displays {_text(cast, cf)}")
        if cast.op == hx.cot_ref:
            evidence += f" at {ida_name.get_ea_name(endpoint) or hex(endpoint)}"
        return ea, evidence
    return None


def _accessed_bitfield(e):
    """Match the exact declared bit range of a masked access to a typed record."""
    bits = e.type.get_size() * 8
    if not 0 < bits <= 64:
        return None
    if e.op in (hx.cot_band, hx.cot_asgxor):
        masked = e.y if e.op == hx.cot_asgxor else e
        if masked.op != hx.cot_band:
            return None
        load, mask = masked.x, _number(masked.y)
        if mask is None:
            load, mask = masked.y, _number(masked.x)
        if mask is None:
            return None
        mask &= (1 << bits) - 1
        first = 0
        if e.op == hx.cot_asgxor and mask:
            # Only bits set in this mask can change in word ^= (replacement & mask).
            first = (mask & -mask).bit_length() - 1
            mask >>= first
            load = e.x
        elif load.op == hx.cot_ushr:
            first, load = _number(load.y), load.x
        if not mask or mask & (mask + 1):
            return None
        width = mask.bit_length()
    else:
        # A same-width signed cast followed by an arithmetic shift sign-extends the slice.
        left = e.x
        if left.op == hx.cot_cast and left.type.is_integral():
            left = left.x
        if left.op != hx.cot_shl or left.type.get_size() * 8 != bits:
            return None
        right_shift, left_shift = _number(e.y), _number(left.y)
        if (
            right_shift is None
            or left_shift is None
            or not 0 <= left_shift <= right_shift < bits
        ):
            return None
        first, width, load = right_shift - left_shift, bits - right_shift, left.x
    if first is None or first < 0 or first + width > bits:
        return None
    if load.op != hx.cot_ptr or load.type.get_size() * 8 != bits:
        return None
    pointer = load.x
    while (
        pointer.op == hx.cot_cast and pointer.x.type.is_ptr() and pointer.type.is_ptr()
    ):
        pointer = pointer.x
    owner = _target_type(pointer.type)
    if not owner.is_struct():
        return None
    offset = bits - first - width if ida_ida.inf_is_be() else first
    _, field = owner.get_udm_by_offset(offset)
    if (
        field
        and field.type.is_bitfield()
        and field.offset == offset
        and field.size == width
    ):
        return owner, field
    return None


def _scaled_base(e):
    """Find a scalar base plus a scaled variable index, allowing nested constant offsets."""
    e = _bare(e)
    if e.op not in (hx.cot_add, hx.cot_sub):
        return None
    if _number(e.y) is not None:
        return _scaled_base(e.x)
    if e.op == hx.cot_add:
        for base, index in ((e.x, e.y), (e.y, e.x)):
            base, index = _bare(base), _bare(index)
            if not _root(base) or base.type.is_ptr_or_array():
                continue
            if index.op == hx.cot_mul:
                for factor in (index.x, index.y):
                    stride = _number(factor)
                    if stride and 1 < stride <= 65536:
                        return base, stride
            if index.op == hx.cot_shl:
                shift = _number(index.y)
                if shift and 0 < shift <= 16:
                    return base, 1 << shift
    return None


def _generic(t):
    base = _target_type(t)
    return base.is_void() or base.is_integral() or base.empty()


def _record_prefix(tif):
    """Names of the record and recursively embedded objects at offset zero."""
    seen = set()
    pending = [tif]
    while pending:
        record = pending.pop()
        if record.is_array() and record.get_size() > 0:
            pending.append(record.get_array_element())
            continue
        if not record.is_udt():
            continue
        name = record.get_final_type_name()
        if name in seen:
            continue
        if name:
            seen.add(name)
        members = ida_typeinf.udt_type_data_t()
        if record.get_udt_details(members):
            # Member type wrappers borrow storage from the UDT details vector.
            pending.extend(ida_typeinf.tinfo_t(m.type) for m in members if m.offset == 0)
    return seen


# Number of arguments in the UCRT heap implementation entry points.
_UCRT_HEAP_ARITY = {
    "malloc_base": 1,
    "calloc_base": 2,
    "realloc_base": 2,
    "recalloc_base": 3,
    "aligned_malloc_base": 2,
    "aligned_offset_malloc_base": 3,
    "aligned_realloc_base": 3,
    "aligned_recalloc_base": 4,
    "aligned_offset_realloc_base": 4,
    "aligned_offset_recalloc_base": 5,
}


def _ucrt_heap_call(name, call):
    arity = _UCRT_HEAP_ARITY.get(name)
    if arity is None or len(call.a) != arity:
        return False
    if ida_ida.inf_get_filetype() not in (ida_ida.f_PE, ida_ida.f_COFF):
        return False
    details = _function_details(call.x.type)
    if details is None or len(details) != arity or details.is_vararg_cc():
        return False
    if (ida_ida.inf_is_32bit_exactly() and ida_ida.inf_get_procname() == "metapc"
            and compat.SDK.calling_convention(details) != ida_typeinf.CM_CC_CDECL):
        return False
    result = details.rettype
    if not result.is_ptr() or not result.get_pointed_object().is_void():
        return False
    for i, arg in enumerate(details):
        ty = arg.type
        if i == 0 and ("realloc" in name or "recalloc" in name):
            if not ty.is_ptr() or not ty.get_pointed_object().is_void():
                return False
        elif not (ty.is_integral() and ty.is_unsigned() and ty.get_size() == result.get_size()):
            return False
    return True


def _allocator(call):
    target = _bare(call.x)
    if target.op != hx.cot_obj:
        return False
    name = ida_funcs.get_func_name(target.obj_ea) or ida_name.get_ea_name(target.obj_ea)
    if name.startswith(("??2@", "??_U@", "_Znwm", "_Znwj", "_Znam", "_Znaj")):
        return True
    name = name.lstrip("_")
    return name in {
        "malloc",
        "calloc",
        "realloc",
        "aligned_malloc",
        "operator new",
        "operator new[]",
    } or _ucrt_heap_call(name, call)


def _bool_call_text(text, call, cf):
    # HO_CPP_CONSTANTS can change the literal's ctree type as well as its
    # spelling. Require a bool formal and an exact rendering of every argument.
    if not re.search(r"[(,] *[01][,)]", text):
        return text
    replacements = {}
    for i, arg in enumerate(call.a):
        formal = getattr(arg, "formal_type", None)
        if arg.op == hx.cot_num and formal is not None and formal.is_bool():
            value = arg.numval()
            if value in (0, 1):
                replacements[i] = value
    if not replacements:
        return text
    args = [compat.pseudocode_text(arg.print1(cf)) for arg in call.a]
    suffix = "(" + ", ".join(args) + ")"
    if not text.endswith(suffix):
        return text
    for i, value in replacements.items():
        if args[i] == str(value):
            args[i] = "true" if value else "false"
    return text[:-len(suffix)] + "(" + ", ".join(args) + ")"


def _text(expr, cf, call=None):
    text = compat.pseudocode_text(expr.print1(cf))
    if call is not None:
        text = _bool_call_text(text, call, cf)
    if "nullptr" in text:
        # Keep evidence and review IDs stable before truncating a long call.
        # Never rewrite strings, comments, member names or larger identifiers.
        pattern = r""""(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|//[^\n]*|/\*[\s\S]*?\*/|\x60[^'\n]*'|(?:->|\.|::)\s*nullptr\b|(?<![\w$])nullptr(?![\w$])"""
        text = re.sub(pattern, lambda m: "0" if m[0] == "nullptr" else m[0], text)
    return text[:200]


@lru_cache(maxsize=256)
def _operand_names(op):
    # Operand arity is fixed by the SDK opcode. Never retain a ctree object here.
    return tuple(name for name, uses in (("x", hx.op_uses_x), ("y", hx.op_uses_y), ("z", hx.op_uses_z))
                 if uses(op))


def _children(e):
    op = e.op
    for name in _operand_names(op):
        yield getattr(e, name)
    if op == hx.cot_call:
        yield from e.a


def _table_slots(ea, opd=None):
    """Require consecutive entries resolving to actual function starts in one segment."""
    seg = ida_segment.getseg(ea)
    if not seg:
        return []
    size = 8 if seg.bitness == 2 else 4 if seg.bitness == 1 else 2
    read = {2: ida_bytes.get_word, 4: ida_bytes.get_dword, 8: ida_bytes.get_qword}[size]
    slots = []
    for pos in range(ea, min(seg.end_ea, ea + size * 32) - size + 1, size):
        if pos != ea and ida_bytes.has_user_name(ida_bytes.get_flags(pos)):
            break
        target = read(pos)
        if opd:
            descriptor = opd.resolve(target)
            if not descriptor:
                break
            target = descriptor[0]
        fn = ida_funcs.get_func(target)
        if not fn or fn.start_ea != target:
            break
        slots.append((pos, target, ida_funcs.get_func_name(target)))
    return slots


def _named_by_table_index(ea, index):
    """A numbered handler may have a real, recoverable slot number in the IDB."""
    for ref in idautils.DataRefsTo(ea):
        seg = ida_segment.getseg(ref)
        if not seg or ida_bytes.is_code(ida_bytes.get_flags(ref)):
            continue
        size = 2 << seg.bitness
        head = ida_bytes.get_item_head(ref)
        if ref - head == size * index and ida_bytes.get_item_size(head) >= size * (
            index + 1
        ):
            return True
    return False


def _preserves_null_local(stmt):
    if stmt.label_num >= 0:
        return False  # A jump could enter after the test.
    if stmt.op == hx.cit_empty:
        return True
    if stmt.op != hx.cit_expr:
        return False
    expr = stmt.cexpr
    return (
        expr.op == hx.cot_call
        and expr.x.op == hx.cot_helper
        and expr.x.helper == "__debugbreak"
        and not len(expr.a)
    )


def _guarded_null_return_casts(block):
    """Yield direct casts of the local proved null by an adjacent pointer test."""
    statements = list(block.cblock)
    for pos, guard in enumerate(statements):
        if guard.op != hx.cit_if:
            continue
        cond = guard.cif.expr
        negated = cond.op == hx.cot_lnot
        var = cond.x if negated else cond
        # Hex-Rays can represent the same guard as p, !p, p != 0 or p == 0.
        if cond.op in (hx.cot_eq, hx.cot_ne):
            negated = cond.op == hx.cot_eq
            if _number(cond.y) == 0:
                var = cond.x
            elif _number(cond.x) == 0:
                var = cond.y
        if var.op != hx.cot_var or not var.type.is_ptr() or var.type.is_volatile():
            continue

        zero = guard.cif.ithen if negated else guard.cif.ielse
        other = guard.cif.ielse if negated else guard.cif.ithen
        if zero is not None and zero.label_num >= 0:
            continue
        path = []
        if zero is not None:
            path = list(zero.cblock) if zero.op == hx.cit_block else [zero]
        if path and path[-1].op == hx.cit_return:
            result = path.pop()
        else:
            # A return after the if is guarded only if the other arm cannot fall through.
            if other is None or pos + 1 == len(statements):
                continue
            end = other.cblock.back() if other.op == hx.cit_block and len(other.cblock) else other
            if end.op != hx.cit_return:
                continue
            result = statements[pos + 1]

        if result.op != hx.cit_return or result.label_num >= 0:
            continue
        cast = result.creturn.expr
        if cast.op != hx.cot_cast or cast.x.op != hx.cot_var or cast.x.v.idx != var.v.idx:
            continue
        if all(_preserves_null_local(stmt) for stmt in path):
            yield cast.index


def _register_placeholder(v):
    # A trailing zero alone is not evidence. Match the actual x86 argument
    # location, including width, without guessing from a calling convention.
    if (not v.name or not v.name.endswith("0") or v.width not in (1, 2, 4, 8)
            or ida_ida.inf_get_procname() != "metapc" or not v.is_reg_var()):
        return False
    reg = hx.mreg2reg(v.get_reg1(), v.width)
    if reg < 0:
        return False
    name = ida_idp.get_reg_name(reg, v.width)
    return bool(name and v.name.casefold() == name.casefold() + "0")

def _local_name_issue(v):
    if not v.name or re.fullmatch(r"[av]\d+", v.name) or has_subscript_in_name(v.name):
        return "defect"
    if v.is_arg_var and _register_placeholder(v):
        return "review"
    return None


class Inspection:
    def __init__(self, func, selected, visible_remnants):
        self.func = func
        self.ea = func.start_ea
        self.selected = selected
        self.visible_remnants = visible_remnants
        self.rows = {}
        self.access = defaultdict(list)
        self.union_addresses = {}
        self.prefix_arguments = {}
        self.base_calls = {}
        self.adjusted_calls = {}
        self.writes = set()
        self.asm_eas = set()
        self.reads = defaultdict(list)
        self.transfer_sites = []
        self.transfer_arrays = {}
        self.tables = {}
        self.sources = {}
        self.uses = defaultdict(list)
        self.comparisons = defaultdict(set)
        self.conditions = []
        self.definitions = {}
        self.mutable = set()
        self.parents = {}
        self.global_objects = {}
        self.jump_warnings = set()
        self.undefined_warnings = {}
        self.callback_subjects = {}
        self.null_return_casts = set()
        self.opd = None
        if ida_ida.inf_get_procname().lower() == "ppc" and ida_ida.inf_is_be():
            from .cpp_ppc64 import powerpc_descriptors

            self.opd = powerpc_descriptors()

    def add(self, rule, ea, evidence, *, status="review", subject=""):
        if rule not in self.selected or (
            status == "remnant" and rule not in self.visible_remnants
        ):
            return
        ea = self.ea if ea == BAD else ea
        key = (rule, ea, subject or evidence)
        self.rows[key] = dict(
            rule=rule,
            status=status,
            function=hex(self.ea),
            ea=hex(ea),
            evidence=evidence,
        )
        if subject:
            self.rows[key]["subject"] = subject
        return self.rows[key]

    def anchor(self, e):
        while e.ea == BAD and e.index in self.parents:
            e = self.parents[e.index]
        return e.ea

    def global_reference(self, e, address, *, filtered=False):
        if "global_name" not in self.selected:
            return
        # A stability repeat creates a new Inspection and reads the database again.
        if address not in self.global_objects:
            self.global_objects[address] = _unnamed_global(address)
        obj = self.global_objects[address]
        if obj and ("global_name", obj[0]) not in self.rows:
            if filtered and e.ea == BAD and not self.parents:
                # The general path indexes every parent. Here only the first
                # reference to an actual unnamed object needs an anchor.
                if len(self.global_objects) <= 32:
                    while e.ea == BAD:
                        parent = self.cf.body.find_parent_of(e)
                        if parent is None or not parent.is_expr():
                            break
                        e = parent
                else:
                    # Bound repeated native tree walks on large functions.
                    for item in self.cf.treeitems:
                        if item.is_expr():
                            expr = item.cexpr
                            for child in _children(expr):
                                self.parents[child.index] = expr
            ref = self.anchor(e)
            self.rows["global_name", obj[0]] = _global_row(*obj, self.ea if ref == BAD else ref, self.ea)

    def global_expressions(self):
        # Preserve ctree order and the enclosing expression for synthetic addresses.
        for item in self.cf.treeitems:
            op = item.op
            if op == hx.cot_obj:
                expr = item.cexpr
                address = expr.obj_ea
            elif op == hx.cot_ptr:
                expr = item.cexpr
                value = _number(expr.x)
                if value is None or _address(expr.x):
                    continue
                address = value & BAD
            else:
                continue
            self.global_reference(expr, address, filtered=True)

    def union_address(self, field):
        name = _text(field, self.cf)
        root = ("union_address", field.x.v.idx, name)
        self.union_addresses[root] = (name, field.type)
        return root

    def describe_root(self, root):
        if root[0] == "union_address":
            return self.union_addresses[root]
        if root[0] == "local":
            v = self.locals[root[1]]
            return v.name, v.type()
        name = ida_name.get_ea_name(root[1])
        tif = ida_typeinf.tinfo_t()
        ida_nalt.get_tinfo(tif, root[1])
        return name or hex(root[1]), tif

    def problem_list(self):
        for start, end in idautils.Chunks(self.ea):
            for kind in range(ida_problems.PR_END):
                pos = ida_problems.get_problem(kind, start)
                while pos != BAD and pos < end:
                    label = ida_problems.get_problem_name(kind)
                    detail = ida_problems.get_problem_desc(kind, pos)
                    evidence = f"{label}: {detail}" if detail and detail != label else label
                    self.add("ida_problem", pos, evidence)
                    pos = ida_problems.get_problem(kind, pos + 1)

    def inspect(self, cfunc=None, use_cache=False):
        if "function_inside_data" in self.selected:
            owner = enclosing_named_aggregate(self.ea)
            if owner:
                self.add("function_inside_data", self.ea, f"Entry overlaps {owner[1]} at {hex(owner[0])}")
            else:
                from .recovery_extended import table_overlap
                clue = table_overlap(self.ea)
                if clue:
                    self.add("function_inside_data",self.ea,clue)
        if "function_boundary" in self.selected:
            from .api_coverage import interior_evidence
            for site, reason in interior_evidence(self.ea):
                self.add("function_boundary", site, reason)
            for site in idautils.FuncItems(self.ea):
                for ref in idautils.XrefsFrom(site, 0):
                    if ref.type not in (ida_xref.fl_CN, ida_xref.fl_CF):
                        continue
                    target = ida_funcs.get_func(ref.to)
                    if target and target.start_ea != ref.to:
                        self.add("function_boundary", site, f"Call to {hex(ref.to)} inside {hex(target.start_ea)}")
        name = None
        if "placeholder_name" in self.selected:
            name = ida_funcs.get_func_name(self.ea)
            if AUTO_FN.fullmatch(name):
                self.add("placeholder_name", self.ea, f"Generated function name {name}", status="defect")
        if self.selected & {"function_prototype", "callback_prototype"}:
            entry_type = _declared_type(self.ea)
            self.prototype = (
                _function_details(entry_type) if entry_type.is_func() else None
            )
            if not entry_type.is_func():
                self.add(
                    "function_prototype",
                    self.ea,
                    "No applied function prototype at the function entry",
                )
        if "ida_problem" in self.selected:
            self.problem_list()
        if "seh_target_data" in self.selected:
            self.check_seh_target_data()
        # A union of metadata checks still needs no decompilation.
        if self.selected <= {"function_boundary", "function_inside_data", "placeholder_name",
                             "function_prototype", "ida_problem", "seh_target_data"}:
            return None
        if "function_name" in self.selected and name is None:
            name = ida_funcs.get_func_name(self.ea)
        if "function_name" in self.selected and AUTO_FN.fullmatch(name):
            self.add(
                "function_name",
                self.ea,
                f"Generated function name {name}",
                status="defect",
            )
        elif "function_name" in self.selected:
            role = NUMBERED_ROLE.fullmatch(name)
            if role and not _named_by_table_index(self.ea, int(role[1])):
                self.add(
                    "function_name",
                    self.ea,
                    f"Numbered role {name} has no corroborating slot in a defined pointer array; verify the number or identify its behavior",
                )
        failure = hx.hexrays_failure_t()
        try:
            self.cf = cfunc if cfunc is not None else getattr(self, "timed_decompile", hx.decompile)(
                self.ea,
                failure,
                hx.DECOMP_NO_WAIT | (0 if use_cache else hx.DECOMP_NO_CACHE) | hx.DECOMP_GXREFS_NOUPD,
            )
        except hx.DecompilationFailure as exc:
            self.add("decompile_failed", self.ea, str(exc), status="defect")
            return str(exc)
        if not self.cf:
            reason = failure.desc() or "No cfunc returned"
            self.add("decompile_failed", failure.errea, reason, status="defect")
            return reason
        self.cf.get_pseudocode()  # materializes item indexes and late warnings
        # function_name also checks callees and therefore needs expression traversal.
        if self.selected <= {"function_boundary", "function_inside_data", "placeholder_name",
                             "function_prototype", "ida_problem", "seh_target_data", "decompile_failed", "global_name"}:
            if "global_name" in self.selected:
                self.global_expressions()
            return None
        self.locals = self.cf.get_lvars()
        if self.selected <= {"local_name", "argument_name", "function_boundary",
                             "function_inside_data", "placeholder_name", "function_prototype",
                             "ida_problem", "seh_target_data", "decompile_failed"}:
            # Metadata has already been checked. Function and callee names
            # still require the full expression walk below.
            scan_loop(self._inspect_names)
            return None
        if "callback_prototype" in self.selected:
            self.argument_types = {
                idx: ida_typeinf.tinfo_t(arg.type)
                for idx, arg in zip(self.cf.argidx, self.prototype or ())
            }
        for w in self.cf.get_warnings():
            if w.id == hx.WARN_JUMPOUT:
                rule = "jumpout"
                if w.text:
                    self.jump_warnings.update(
                        int(n, 16)
                        for n in re.findall(r"\b(?:0x)?([0-9A-Fa-f]{4,})\b", w.text)
                    )
            elif w.id in (
                hx.WARN_BAD_PURGED,
                hx.WARN_ILL_PURGED,
                hx.WARN_ILL_FUNCTYPE,
                hx.WARN_ODD_ABI,
                hx.WARN_BAD_CALL_SP,
            ):
                rule = "call_signature"
            elif w.id in (hx.WARN_UNINITED_REG, hx.WARN_UNDEF_LVAR):
                rule = "uninitialized_local"
                if rule in self.selected and w.id == hx.WARN_UNDEF_LVAR:
                    source = _popped_x87_control_word(self.func, self.cf, w, self.locals)
                    if source:
                        name, store_ea = source
                        self.add(rule, w.ea, f"{w.text} (x87 control word stored at {hex(store_ea)} "
                                 "and read through the low part of the popped register)",
                                 status="remnant", subject=name)
                        continue
            else:
                rule = "warning"
            evidence = w.text or f"Hex-Rays warning {w.id}"
            if ("optimized away" in evidence.lower() and rule in self.selected and w.ea != BAD
                    and ida_ida.inf_get_procname()=="metapc"):
                from .recovery_evidence import context
                previous = context(w.ea)
                if previous:
                    evidence += ". Reaching comparisons and input writes (bounded control flow): " + " / ".join(previous)
            from .recovery_evidence import bounded_default
            guarded = rule == "warning" and w.ea != BAD and bounded_default(w.ea, evidence)
            if guarded:
                evidence += ". Verified unsigned cmp/ja guard and switch default target"
            row = self.add(rule, w.ea, evidence, status="remnant" if guarded else "review")
            if row and rule in ("uninitialized_local", "warning"):
                context_note = _leaf_instruction_context(self.func)
                if context_note:
                    row["instruction_context"] = context_note
            if row and rule == "uninitialized_local" and w.ea != BAD:
                self.undefined_warnings[w.ea, w.text] = row
        if self.selected & {
            "call_signature",
            "register_argument",
            "return_width",
            "additional_result",
            "noreturn",
        }:
            self.check_abi()
        if self.selected <= {
            "decompile_failed",
            "ida_problem",
            "warning",
        }:
            return None

        if "return_cast" in self.selected and self.selected <= {
            "return_cast", "warning", "decompile_failed", "ida_problem",
        }:
            scan_loop(self._inspect_return_casts)
            return None

        narrow = self.selected <= {
            "local_name", "argument_name", "warning", "untyped_constant", "decompile_failed",
            "function_boundary", "function_inside_data", "placeholder_name", "function_prototype",
            "ida_problem", "seh_target_data",
        }
        if narrow and "untyped_constant" not in self.selected:
            if self.selected & {"local_name", "argument_name"}:
                scan_loop(self._inspect_names)
            return None
        exprs, statements, by_op = scan_loop(self._index_constants if narrow else self._index_tree)
        if "type_conflict" in self.selected:
            from .pointer_evidence import repeated_pointers
            for row in repeated_pointers(self.cf, by_op[hx.cot_asg], statements):
                if row.get("role"):
                    self.add("type_conflict", int(row["site"], 0), row["role"],
                             subject=row["local"], status="remnant")
                    continue
                if row.get("block_copy"):
                    self.add("type_conflict", int(row["site"], 0),
                             f"Unrolled 128-byte block copy advances {row['register']}. Relative offsets {row['offsets']}",
                             subject=row["local"], status="remnant")
                    continue
                self.add("type_conflict",int(row["site"],0),
                         f"Repeated {row['register']} pointer definition with field offsets {row['offsets']}. Check split_register_local at {row['site']}",
                         subject=row["local"])
        for item in statements:
            if item.op == hx.cit_block:
                if "type_conflict" in self.selected:
                    self.null_return_casts.update(_guarded_null_return_casts(item.cinsn))
                if "raw_fields" in self.selected:
                    for root, adjustment in _adjusted_temporaries(item.cinsn):
                        self.adjusted_calls.setdefault(root, []).append(adjustment)
            elif item.op == hx.cit_asm:
                self.asm_eas.update(item.cinsn.casm)
                self.add(
                    "inline_assembly",
                    item.ea,
                    "Inline assembly block in the final ctree",
                    status="remnant",
                )
            elif item.op == hx.cit_if and "untyped_constant" in self.selected:
                self.conditions.append(item.cinsn.cif.expr)
            elif item.op == hx.cit_switch and "untyped_constant" in self.selected:
                switch = item.cinsn.cswitch
                selector = _bare(switch.expr)
                values = sorted(
                    {int(value) for case in switch.cases for value in case.values}
                )
                raw_values = values
                values, aliases = _switch_values(raw_values, switch.expr.type.get_size())
                if aliases:
                    self.add("untyped_constant", item.ea, aliases, subject="case aliases")
                if len(raw_values) >= 3:
                    selector_counts = {}
                    gap = _indexed_switch_gap(item.ea, selector, raw_values, selector_counts)
                    if gap:
                        row = self.add("untyped_constant", item.ea, gap, subject="selector range")
                        if row is not None and selector_counts:
                            row["selector_counts"] = selector_counts
                    number = hx.cnumber_t()
                    number.nf = switch.mvnf.nf
                    labels = []
                    unnamed = 0
                    enum_labels = selector.type.is_enum() or number.nf.is_enum()
                    only_characters = number.nf.is_char()
                    for value in values:
                        number._value = value
                        label = ida_lines.tag_remove(number._print(switch.expr.type))
                        if enum_labels and all(part.strip().split("::")[-1].isidentifier() for part in label.split("|")):
                            continue
                        unnamed += 1
                        if only_characters and not READABLE_CHAR_LITERAL.fullmatch(label):
                            only_characters = False
                        if len(labels) < 12:
                            labels.append(label)
                        if len(labels) == 12 and not only_characters and not enum_labels:
                            break
                    if not labels or only_characters:
                        continue
                    finding = self.add(
                        "untyped_constant",
                        item.ea,
                        f"Integral switch on {_text(selector, self.cf)} has {len(values)} distinct case values: [{', '.join(labels)}]",
                    )
                    # Preserve the evidence text because it identifies saved reviews.
                    if finding is not None and enum_labels:
                        finding["unnamed_cases"] = unnamed
        if self.selected.intersection(GROUPS["audit"]):
            self.audit(exprs)
            if self.selected.intersection({"image_base_offset","offset_without_load","unused_return","unused_argument",
                                           "local_lifetime_conflict","stack_offset_conflict"}):
                from .recovery_evidence import inspect as inspect_machine
                inspect_machine(self,exprs)
        if "missing_nan_call" in self.selected and ida_ida.inf_get_procname() == "metapc":
            self.check_nan_calls(by_op[hx.cot_call])
        if ("missing_x87_env_store" in self.selected and ida_ida.inf_is_32bit_exactly()
                and ida_ida.inf_get_procname() == "metapc"):
            self.check_x87_env_stores(exprs)
        if ("folded_x87_word" in self.selected and ida_ida.inf_is_32bit_exactly()
                and ida_ida.inf_get_procname() == "metapc"):
            self.check_folded_x87_words(by_op[hx.cot_call])
        if ("x87_rounding_cast" in self.selected and ida_ida.inf_is_32bit_exactly()
                and ida_ida.inf_get_procname() == "metapc"):
            self.check_x87_rounding_casts(by_op[hx.cot_cast])
        if "callback_prototype" in self.selected:
            self.local_occurrences = Counter(e.v.idx for e in by_op[hx.cot_var])
            sources = defaultdict(list)
            for e in by_op[hx.cot_asg]:
                if e.x.op == hx.cot_var:
                    sources[e.x.v.idx].append(_bare(e.y))
            for e in by_op[hx.cot_ref]:
                if e.x.op == hx.cot_var:
                    sources[e.x.v.idx].append(None)
            self.field_callbacks = {}
            for idx, values in sources.items():
                var = self.locals[idx]
                if (var.is_arg_var or var.has_user_type or not var.type().is_funcptr()
                        or any(v is None or v.op not in (hx.cot_memptr,hx.cot_memref) for v in values)):
                    continue
                types = [self.callback_storage(v)[1] for v in values]
                if all(t is not None and t.is_funcptr() and t.equals_to(var.type()) for t in types):
                    self.field_callbacks[idx] = types[0]
        scan_loop(self._inspect_expressions, exprs)
        if self.conditions:
            self.inspect_discriminants()
        self.finish()
        return None

    def _add_name_issue(self, idx, v, rule, issue):
        evidence = f"{v.name or '(unnamed)'}: {v.type()}"
        if issue == "review":
            evidence += " (incoming register name with zero suffix)"
        elif v.name and has_subscript_in_name(v.name):
            evidence = f"Square brackets in local identifier {v.name!r}; declared type {v.type()}"
        row = self.add(rule, v.defea, evidence, status=issue, subject=f"lvar {idx}")
        if row is not None and getattr(self, "include_local_ids", False):
            from .utils import local_id
            row["local_id"] = local_id(self.ea, v)

    def _inspect_names(self, checkpoint):
        pending = set()
        candidates = []
        for idx, var in enumerate(self.locals):
            checkpoint()
            rule = "argument_name" if var.is_arg_var else "local_name"
            if rule not in self.selected:
                continue
            issue = _local_name_issue(var)
            if issue:
                candidates.append((idx, rule, issue))
                if rule == "local_name":
                    pending.add(idx)
        # Arguments are always visible. Only suspect nonarguments need
        # a cot_var reference. Preserve lvar order even on an early exit.
        if pending:
            for item in self.cf.treeitems:
                checkpoint()
                if item.op == hx.cot_var:
                    pending.discard(item.cexpr.v.idx)
                    if not pending:
                        break
        for idx, rule, issue in candidates:
            checkpoint()
            if idx not in pending:
                self._add_name_issue(idx, self.locals[idx], rule, issue)

    def _track_definition(self, e, op):
        if (
            hx.is_assignment(op)
            or op
            in (
                hx.cot_preinc,
                hx.cot_predec,
                hx.cot_postinc,
                hx.cot_postdec,
                hx.cot_ref,
            )
        ):
            target = _bare(e.x)
            if target.op == hx.cot_var:
                idx = target.v.idx
                if op == hx.cot_asg and idx not in self.definitions:
                    self.definitions[idx] = e.y
                else:
                    self.mutable.add(idx)

    def _index_constants(self, checkpoint):
        # Preserve ctree order. Relational expressions and visible locals need
        # no parent map. Include all mutations, even those before the first if.
        exprs, statements = [], []
        names = "local_name" in self.selected
        for item in self.cf.treeitems:
            checkpoint()
            op = item.op
            if not item.is_expr():
                if op in (hx.cit_if, hx.cit_switch):
                    statements.append(item)
            elif hx.is_relational(op) or (names and op == hx.cot_var):
                exprs.append(item.cexpr)
            else:
                self._track_definition(item.cexpr, op)
        return exprs, statements, {}

    def _inspect_return_casts(self, checkpoint):
        # Only cast() emits return_cast. Keep the same traversal order and
        # materialize the parent index once if a call lacks its own address.
        indexed = False
        for item in self.cf.treeitems:
            checkpoint()
            if item.op != hx.cot_cast:
                continue
            expr = item.cexpr
            source = _bare(expr.x)
            if source.op != hx.cot_call:
                continue
            if source.ea == BAD and not indexed:
                self._index_tree(checkpoint)
                indexed = True
            self.cast(expr)

    def _index_tree(self, checkpoint):
        # Keep only references owned by this freshly materialized cfunc.
        # Do not publish or reuse an index across inspections.
        exprs, statements, by_op = [], [], defaultdict(list)
        for item in self.cf.treeitems:
            checkpoint()
            if not item.is_expr():
                statements.append(item)
                continue
            e = item.cexpr
            op = item.op
            exprs.append(e)
            by_op[op].append(e)
            for name in _operand_names(op):
                self.parents[getattr(e, name).index] = e
            if op == hx.cot_call:
                for arg in e.a:
                    checkpoint()
                    self.parents[arg.index] = e
        return exprs, statements, by_op

    def _inspect_expressions(self, checkpoint, exprs):
        for e in exprs:
            checkpoint()
            self.expression(e)

    @staticmethod
    def image_root(expr, base):
        for _ in range(8):
            expr = _bare(expr)
            if expr.op == hx.cot_obj:
                return expr.obj_ea == base
            if expr.op not in (hx.cot_add, hx.cot_idx, hx.cot_ref):
                return False
            expr = expr.x
        return False

    def audit(self, exprs):
        declared = _declared_type(self.ea)
        if declared.is_func() and not declared.equals_to(self.cf.type):
            self.add("prototype_mismatch", self.ea, f"Declared {declared}, effective {self.cf.type}")
        uses = defaultdict(list)
        base = ida_nalt.get_imagebase()
        for e in exprs:
            if e.op == hx.cot_var:
                uses[e.v.idx].append(self.anchor(e))
            elif e.op == hx.cot_num and base and "image_base_offset" in self.selected:
                value = _number(e)
                parent = self.parents.get(e.index)
                if (value is not None and 0x1000 <= value < BAD - base and not ida_bytes.is_mapped(value)
                        and parent is not None and parent.op in (hx.cot_add, hx.cot_idx)
                        and ida_bytes.is_mapped(base + value) and self.image_root(parent,base)):
                    self.add("image_base_offset", self.anchor(e), f"Possible RVA {hex(value)} points to {hex(base + value)}")
            elif e.op == hx.cot_call and e.x.op == hx.cot_obj:
                typ = _declared_type(e.x.obj_ea)
                if typ.is_func() and e.x.type.is_funcptr() and not _callback_signature(typ).equals_to(_callback_signature(e.x.type)):
                    self.add("prototype_mismatch", self.anchor(e), f"Target {typ}, effective {e.x.type}")
        if self.selected.intersection({"table_argument","calling_convention"}):
            from .recovery_extended import table_arguments, convention_findings
            for expr in exprs:
                if expr.op==hx.cot_call:
                    if "table_argument" in self.selected:
                        table_arguments(self,expr)
                    if "calling_convention" in self.selected:
                        convention_findings(self,expr)
        if "unused_return" in self.selected:
            for item in self.cf.treeitems:
                if item.op == hx.cit_expr:
                    call = _bare(item.cinsn.cexpr)
                    if call.op == hx.cot_call and not call.type.is_void():
                        self.add("unused_return", self.anchor(call), f"Discarded {call.type} result of {_text(call, self.cf)}")
        slots = defaultdict(list)
        for idx, var in enumerate(self.locals):
            sites = uses[idx]
            if var.is_arg_var and not sites:
                self.add("unused_argument", self.ea, f"No ctree references to argument {idx}", subject=var.name or str(idx))
            if not sites or not var.is_stk_var():
                continue
            start = var.get_stkoff() - self.cf.get_stkoff_delta()
            for other_start, others in slots.items():
                for width, name, first, last in others:
                    if start >= other_start + width or other_start >= start + var.width:
                        continue
                    text = f"{name} and {var.name} share frame bytes at {max(start, other_start):+#x}"
                    if start != other_start or width != var.width:
                        self.add("stack_offset_conflict", min(sites), text)
                    if min(sites) <= last and max(sites) >= first:
                        self.add("local_lifetime_conflict", min(sites), text + " with overlapping reference ranges")
            slots[start].append((var.width, var.name, min(sites), max(sites)))

    def check_x87_rounding_casts(self, exprs):
        candidates = {}
        insn = ida_ua.insn_t()
        for expr in exprs:
            if (expr.op != hx.cot_cast or not expr.type.is_integral() or not expr.type.is_signed()
                    or not expr.x.type.is_floating()):
                continue
            site = expr.ea
            if site == BAD:
                # Hex-Rays can anchor only the floating operand of a locationless cast.
                src = expr.x.ea
                if src == BAD or not compat.function_contains(self.func, src) or not ida_ua.decode_insn(insn, src):
                    continue
                op = insn.get_canon_mnem()
                if op not in X87_PUSH and not op.startswith(("fadd", "fsub", "fmul", "fdiv")):
                    continue
                site = src + insn.size
                if list(idautils.CodeRefsTo(site, True)) != [src]:
                    continue
            if not compat.function_contains(self.func, site) or not ida_ua.decode_insn(insn, site):
                continue
            op = insn.get_canon_mnem()
            if op not in ("fist", "fistp"):
                continue
            # IDA 9.2 can report dt_double for an m32int FISTP. Use its encoding.
            raw = (ida_bytes.get_bytes(site, insn.size) or b"").lstrip(bytes.fromhex("26 2e 36 3e 64 65 66 67"))
            if len(raw) < 2:
                continue
            width = {(0xDF, 2): 2, (0xDF, 3): 2, (0xDB, 2): 4, (0xDB, 3): 4,
                     (0xDF, 7): 8}.get((raw[0], (raw[1] >> 3) & 7))
            if width == expr.type.get_size():
                candidates[site] = op
        if not candidates:
            return
        for ea in idautils.FuncItems(self.ea):
            if ida_ua.decode_insn(insn, ea):
                op = insn.get_canon_mnem()
                if op in ("fldcw", "fldenv", "frstor") or op.startswith(("fxrstor", "xrstor")):
                    return
        for site, op in candidates.items():
            self.add("x87_rounding_cast", site, f"{op.upper()} rounds according to the x87 control word. "
                     "Hex-Rays shows a floating-to-integer cast, which truncates in C. Verify the rounding mode.")

    def _structure_refs(self, checkpoint):
        # Same ascending dref chain as DataRefsFrom, without allocating an
        # xrefblk and generator for each instruction without a reference.
        seen = {}
        for ea in idautils.FuncItems(self.ea):
            checkpoint()
            table = ida_xref.get_first_dref_from(ea)
            while table != BAD:
                checkpoint()
                if table not in seen and ida_bytes.is_struct(ida_bytes.get_flags(table)):
                    seen[table] = None
                table = ida_xref.get_next_dref_from(ea, table)
        return seen

    def check_seh_target_data(self):
        if ida_ida.inf_get_procname() != "metapc" or not ida_ida.inf_is_32bit_exactly():
            return
        for table in scan_loop(self._structure_refs):
            table_type = ida_typeinf.tinfo_t()
            if not ida_nalt.get_tinfo(table_type, table) or table_type.get_final_type_name() != "_EH4_SCOPETABLE":
                continue
            # Four cookie offsets followed by 12-byte x86 EH4 scope records.
            size = ida_bytes.get_item_size(table)
            if size < 28 or (size - 16) % 12:
                continue
            slots = [(record + off, role, ida_bytes.get_dword(record + off))
                     for record in range(table + 16, table + size, 12)
                     for off, role in ((4, "filter"), (8, "handler"))]
            targets = sorted({target for _, _, target in slots})
            for slot, role, target in slots:
                seg = ida_segment.getseg(target)
                if not seg or not (seg.perm & ida_segment.SEGPERM_EXEC):
                    continue
                head = ida_bytes.get_item_head(target)
                if not ida_bytes.is_data(ida_bytes.get_flags(head)):
                    continue
                following = bisect_right(targets, target)
                limit = min(seg.end_ea, target + 16)
                if following < len(targets):
                    limit = min(limit, targets[following])
                preview = []
                pc = target
                while pc < limit and len(preview) < 4:
                    insn = ida_ua.insn_t()
                    length = ida_ua.decode_insn(insn, pc)
                    if length <= 0 or pc + length > limit:
                        break
                    preview.append(f"{pc:#x} {insn.get_canon_mnem()}")
                    pc += length
                detail = ", ".join(preview) or "no complete instruction"
                self.add("seh_target_data", target, f"EH4 {role} pointer at {slot:#x} in table "
                         f"{table:#x} refers to data in an executable segment. Preview: {detail}.",
                         subject=f"{slot:#x}")

    def check_folded_x87_words(self, exprs):
        for call in exprs:
            if (call.op != hx.cot_call or call.x.op != hx.cot_obj or not len(call.a)
                    or _bare(call.a[0]).op != hx.cot_num or call.ea == BAD):
                continue
            tif = call.x.type
            if tif.is_ptr():
                tif = tif.get_pointed_object()
            details = ida_typeinf.func_type_data_t()
            if (not tif.get_func_details(details) or not len(details)
                    or not details[0].argloc.is_stkoff() or details[0].argloc.stkoff() != 0):
                continue
            insn = ida_ua.insn_t()
            if (not ida_ua.decode_insn(insn, call.ea) or not ida_idp.is_call_insn(insn)
                    or insn.ops[0].type != ida_ua.o_near or insn.ops[0].addr != call.x.obj_ea):
                continue
            store = self._pushed_x87_word(call.ea)
            if store is not None:
                self.add("folded_x87_word", store,
                         f"x87 word saved at {store:#x} is loaded as the first stack argument "
                         f"to the call at {call.ea:#x}, rendered as {_text(call.a[0], self.cf)}.")

    def _pushed_x87_word(self, call_ea):
        # Walk the bounded producer sequence backwards. Only a forward conditional
        # bypass of flag tests or a disjoint MXCSR store may intervene before MOVZX.
        insn = ida_ua.insn_t()
        pc = call_ea

        def previous():
            nonlocal pc
            prev = ida_bytes.prev_head(pc, self.func.start_ea)
            if (prev == BAD or not compat.function_contains(self.func, prev)
                    or not ida_ua.decode_insn(insn, prev) or prev + insn.size != pc):
                return ""
            pc = prev
            return insn.get_canon_mnem()

        if previous() != "push" or insn.ops[0].type != ida_ua.o_reg or insn.ops[0].dtype != ida_ua.dt_dword:
            return None
        reg = insn.ops[0].reg
        if ida_idp.get_reg_name(reg, 4) in ("esp", "ebp"):
            return None
        mnemonic = previous()
        if mnemonic == "push" and insn.ops[0].type == ida_ua.o_reg:
            mnemonic = previous()
        if (mnemonic != "movzx" or insn.ops[0].type != ida_ua.o_reg or insn.ops[0].reg != reg
                or insn.ops[0].dtype != ida_ua.dt_dword or insn.ops[1].dtype != ida_ua.dt_word
                or insn.segpref or not self._ebp_displacement(insn.ops[1])):
            return None
        slot, load = insn.ops[1].addr, pc
        for _ in range(8):
            mnemonic = previous()
            op = insn.ops[0]
            if mnemonic in ("fnstcw", "fstcw", "fnstsw", "fstsw"):
                if not (self._ebp_displacement(op) and op.addr == slot and op.dtype == ida_ua.dt_word
                        and not insn.segpref and ida_bytes.is_stkvar(ida_bytes.get_flags(pc), 0)):
                    return None
                # Every incoming path to each head after the store must execute it.
                heads = set(idautils.Heads(pc, call_ea + 1))
                if any(ida_tryblks.is_ea_tryblks(ea, ida_tryblks.TBEA_SEHLPAD) for ea in heads if ea != pc):
                    return None
                if any(pred not in heads or pred >= ea for ea in heads if ea != pc
                       for pred in idautils.CodeRefsTo(ea, True)):
                    return None
                return pc
            if mnemonic in ("cmp", "test", "nop"):
                continue
            if (mnemonic.startswith("j") and mnemonic != "jmp" and op.type == ida_ua.o_near
                    and pc < op.addr <= load):
                continue
            if (mnemonic == "stmxcsr" and self._ebp_displacement(op) and not insn.segpref
                    and (op.addr + 4 <= slot or slot + 2 <= op.addr)):
                continue
            break
        return None

    def check_x87_env_stores(self, exprs):
        restores = {ea for ea in self.asm_eas if ida_ua.print_insn_mnem(ea) == "fldenv"}
        if not restores:
            return

        def uses_32bit_env(ea):
            # The operand-size override selects the 14-byte environment with different slot offsets.
            opcode = ea + (ida_bytes.get_byte(ea) == 0x9B)
            return ida_bytes.get_byte(opcode) == 0xD9

        represented = self.asm_eas | {expr.ea for expr in exprs}
        byte_assignments = {expr.ea for expr in exprs if expr.op == hx.cot_asg and expr.x.type.get_size() == 1}
        for block in ida_gdl.FlowChart(self.func):
            sites = sorted(ea for ea in restores if block.start_ea <= ea < block.end_ea)
            for restore in sites:
                insn = ida_ua.insn_t()
                ida_ua.decode_insn(insn, restore)
                if not uses_32bit_env(restore) or not self._ebp_displacement(insn.ops[0]):
                    continue
                base = insn.ops[0].addr
                writes = {}
                for ea in reversed(list(idautils.Heads(block.start_ea, restore))):
                    if not ida_ua.decode_insn(insn, ea):
                        break
                    op = insn.ops[0]
                    mnemonic = insn.get_canon_mnem()
                    if mnemonic in {"fnstenv", "fstenv", "fldenv"}:
                        if (mnemonic != "fldenv" and uses_32bit_env(ea)
                                and self._ebp_displacement(op) and op.addr == base):
                            for offset, site in writes.items():
                                if site in represented and site not in byte_assignments:
                                    continue
                                field = "status" if offset else "control"
                                detail = ("is rendered as a byte assignment" if site in byte_assignments
                                          else "has no expression at the write address")
                                self.add("missing_x87_env_store", site,
                                         f"x87 {field} slot write between environment save at {ea:#x} "
                                         f"and reload at {restore:#x} {detail}. Verify the dword update.")
                        break
                    if mnemonic == "mov" and self._ebp_displacement(op) and op.dtype == ida_ua.dt_dword:
                        offset = op.addr - base
                        if offset in (0, 4):
                            writes.setdefault(offset, ea)

    @staticmethod
    def _ebp_displacement(op):
        return (op.type == ida_ua.o_displ and not op.specflag1
                and ida_idp.get_reg_name(op.reg, 4) == "ebp")

    def check_xadd_zero_test(self, call):
        if (ida_ida.inf_get_procname() != "metapc" or call.a.size() != 2
                or _number(call.a[1]) not in (-1, 0xFFFFFFFF)):
            return
        insn = ida_ua.insn_t()
        if (call.ea == BAD or ida_bytes.get_byte(call.ea) != 0xF0
                or not ida_ua.decode_insn(insn, call.ea)
                or insn.get_canon_mnem().lower() != "xadd"
                or insn.ops[0].dtype != ida_ua.dt_dword):
            return
        branch = call.ea + insn.size
        jump = ida_ua.print_insn_mnem(branch)
        if (jump not in {"jz", "jnz", "je", "jne"}
                or list(idautils.CodeRefsTo(branch, True)) != [call.ea]):
            return

        # Match the boolean operand belonging to this native branch. An explicit
        # comparison against 1 already accounts for the helper's pre-add result.
        test = call
        parent = self.parents.get(call.index)
        if parent is not None and parent.op == hx.cot_lnot:
            test = parent
        elif parent is not None and parent.op in (hx.cot_eq, hx.cot_ne):
            other = parent.y if parent.x.index == call.index else parent.x
            if _number(other) != 0:
                return
            test = parent
        owner = self.cf.body.find_parent_of(test)
        if owner is None:
            return
        # A synthetic short-circuit node may have no EA. Its first
        # comparison still has to be anchored to the verified XADD/Jcc.
        logical = owner.op in (hx.cot_land, hx.cot_lor)
        anchor = test.ea if logical and owner.ea == BAD else owner.ea
        if anchor not in (call.ea, branch):
            return
        if logical:
            if owner.cexpr.x.index != test.index:
                return
        elif owner.op != hx.cit_if or owner.cinsn.cif.expr.index != test.index:
            return
        self.add("xadd_zero_test", call.ea,
                 f"LOCK XADD decrements a 32-bit value. {jump.upper()} at {branch:#x} "
                 "tests the updated value for zero (previous value == 1). The pseudocode "
                 "tests the previous value returned by _InterlockedExchangeAdd for zero.",
                 status="defect")

    def check_nan_calls(self, exprs):
        represented = {expr.ea for expr in exprs if expr.op == hx.cot_call} | self.asm_eas
        for block in ida_gdl.FlowChart(self.func):
            branch = ida_bytes.prev_head(block.end_ea, block.start_ea)
            jump = ida_ua.print_insn_mnem(branch)
            if jump not in {"jp", "jpe", "jnp", "jpo"}:
                continue
            compare = ida_bytes.prev_head(branch, block.start_ea)
            insn = ida_ua.insn_t()
            if compare == BAD or not ida_ua.decode_insn(insn, compare):
                continue
            mnemonic = insn.get_canon_mnem().lower().removeprefix("v")
            if mnemonic not in {"comisd", "comiss", "ucomisd", "ucomiss"}:
                continue
            left, right = insn.ops[0], insn.ops[1]
            if left.type != ida_ua.o_reg or right.type != ida_ua.o_reg or left.reg != right.reg:
                continue
            for successor in block.succs():
                fallthrough = successor.start_ea == block.end_ea
                if fallthrough != (jump in {"jnp", "jpo"}) or len(list(successor.preds())) != 1:
                    continue
                for ea in idautils.Heads(successor.start_ea, successor.end_ea):
                    if ea in represented or not ida_ua.decode_insn(insn, ea):
                        continue
                    if ida_idp.is_call_insn(insn) and insn.ops[0].type == ida_ua.o_near:
                        self.add("missing_nan_call", ea,
                                 f"Unordered self-comparison at {compare:#x} and parity branch at {branch:#x} "
                                 f"reach a direct call to {insn.ops[0].addr:#x} without a call at this site "
                                 "in the final pseudocode. Verify the NaN path.")

    def check_abi(self):
        if ida_ida.inf_get_procname() != "metapc" or not ida_ida.inf_is_32bit_exactly():
            return
        tif = self.cf.type
        args = ida_typeinf.func_type_data_t()
        if not tif.get_func_details(args):
            return
        if "additional_result" in self.selected:
            from .return_registers import scalar_result_evidence

            for reg, defs, site, use in scalar_result_evidence(self.func, args):
                locations = ", ".join(hex(e) for e in defs)
                self.add("additional_result", defs[0],
                         f"Scalar prototype omits {reg.upper()}; defined at {locations} on return paths. "
                         f"Direct call at {site:#x} reads it at {use:#x} before overwriting it.", subject=reg)
        purges = tif.is_purging_cc()
        size = 0
        for arg in args:
            if arg.argloc.is_stkoff():
                end = arg.argloc.stkoff() + arg.type.get_size()
                size = max(size, (end + 3) & ~3)
            elif not arg.argloc.is_reg1():
                purges = False  # custom or scattered ABI
        if self.selected & {"register_argument", "return_width"}:
            self.check_entry_registers(args)
        noret = args.is_noret() or bool(self.func.flags & ida_funcs.FUNC_NORET)
        if not purges and not noret:
            return
        unwind_actions = None
        for block in ida_gdl.FlowChart(self.func):
            ea = ida_bytes.prev_head(block.end_ea, block.start_ea)
            insn = ida_ua.insn_t()
            if ea == BAD or not ida_ua.decode_insn(insn, ea):
                continue
            if insn.get_canon_mnem() not in ("ret", "retn"):
                continue
            pop = insn.ops[0].value if insn.ops[0].type == ida_ua.o_imm else 0
            if not noret and pop == size:
                continue
            if unwind_actions is None:
                unwind_actions = set()
                if ida_ida.inf_get_filetype() == ida_ida.f_PE:
                    from .cpp_x86_eh import unwind_action_targets
                    unwind_actions = unwind_action_targets(self.func.start_ea)
            if _exception_funclet_exit(block, self.func.start_ea, _local_call_returns(ea), unwind_actions):
                continue
            if _isolated_epilogue_after_noreturn(block, self.func):
                continue
            if noret:
                self.add(
                    "noreturn",
                    ea,
                    "Function marked noreturn has a RET in its flow graph",
                )
            if purges and pop != size:
                self.add(
                    "call_signature",
                    ea,
                    f"RET pops {pop} bytes; the declared callee-cleanup prototype has {size} stack argument bytes",
                    status="defect",
                )

    def check_entry_registers(self, args):
        """Only use a straight-line prefix with known register access semantics."""
        block = next(iter(ida_gdl.FlowChart(self.func)), None)
        if not block or block.start_ea != self.ea:
            return
        pending = {
            arg.argloc.reg1(): arg for arg in args
            if arg.argloc.is_reg1() and not arg.flags & ida_typeinf.FAI_UNUSED
        }
        st0 = ida_idp.str2reg("st0")
        tracks_x87 = any(st0 <= reg < st0 + 8 for reg in pending)
        eax = ida_idp.str2reg("eax")
        # A custom return location need not be EAX. Only apply the standard return check
        # to a return value which Hex-Rays explicitly locates there.
        check_width = (
            args.rettype.is_integral()
            and args.rettype.get_size() == 4
            and args.retloc.is_reg1()
            and args.retloc.reg1() == eax
            and eax not in pending
        )
        if not pending and not check_width:
            return
        written = 0
        for ea in idautils.Heads(self.ea, block.end_ea):
            insn = ida_ua.insn_t()
            if not ida_ua.decode_insn(insn, ea) or ida_idp.is_call_insn(insn):
                return
            mnemonic = insn.get_canon_mnem()
            if mnemonic in ("ret", "retn"):
                if check_width and 0 < written < 0xFFFFFFFF:
                    self.add(
                        "return_width",
                        ea,
                        f"32-bit return in EAX, but this straight-line leaf defines only bits {written:#010x}",
                    )
                return
            accesses = ida_idp.reg_accesses_t()
            if ida_idp.ph_get_reg_accesses(accesses, insn, 0) <= 0:
                return
            zeroing = (
                mnemonic in ("xor", "sub")
                and insn.ops[0].type == ida_ua.o_reg
                and insn.ops[1].type == ida_ua.o_reg
                and insn.ops[0].reg == insn.ops[1].reg
            )
            # XOR r,r and SUB r,r produce zero independently of their input.
            for access in accesses:
                if access.access_type & ida_idp.READ_ACCESS and not (
                    zeroing and access.opnum in (0, 1)
                ):
                    pending.pop(access.regnum, None)
                    if access.regnum == eax and written == 0:
                        check_width = False
            if tracks_x87:
                if mnemonic in X87_PUSH:
                    # The source of FLD ST(i) is read before the new ST(0) is written.
                    _shift_x87_arguments(pending, st0, 1)
                elif mnemonic in X87_UNTRACKED or mnemonic.startswith(("fxrstor", "xrstor", "fcmov")):
                    pending = {reg: arg for reg, arg in pending.items() if not st0 <= reg < st0 + 8}
                    tracks_x87 = False
            for access in accesses:
                if not access.access_type & ida_idp.WRITE_ACCESS:
                    continue
                bits, start = access.range.bitsize(), access.range.bitoff()
                if access.regnum == eax and 0 < bits <= 32 and start < 32:
                    written |= ((1 << bits) - 1) << start
                arg = pending.get(access.regnum)
                if arg and start == 0 and bits >= 8 * arg.type.get_size():
                    reg = ida_idp.get_reg_name(arg.argloc.reg1(), arg.type.get_size())
                    self.add(
                        "register_argument",
                        ea,
                        f"Incoming {arg.name or 'argument'} in {reg} overwritten by {mnemonic} before any read",
                    )
                    del pending[access.regnum]
            if tracks_x87:
                if mnemonic in X87_POP:
                    _shift_x87_arguments(pending, st0, -1)
                elif mnemonic in ("fcompp", "fucompp"):
                    _shift_x87_arguments(pending, st0, -2)
            if not pending and (not check_width or written == 0xFFFFFFFF):
                return

    def expression(self, e):
        op = e.op
        if op == hx.cot_asg and "type_conflict" in self.selected and e.x.op == hx.cot_call and e.ea != BAD:
            from .ctree_repairs import partial_movd
            if partial_movd(e):
                self.add("type_conflict", e.ea,
                         f"x64 {ida_ua.print_insn_mnem(e.ea).upper()} zero-extends its 32-bit destination. Preview separate_stores with mode=movd_zext.")
        if op == hx.cot_idx and "type_conflict" in self.selected:
            from .pointer_evidence import wrapped_index
            match = wrapped_index(e)
            if match:
                div, width = match
                self.add("type_conflict", self.anchor(div),
                         f"Unsigned index division by {div.y.numval():#x} encodes -{width}. "
                         "Check native subtraction and preview repair_pointer_index.")
        if (op == hx.cot_call and "type_conflict" in self.selected and e.x.op == hx.cot_helper
                and e.x.helper == "_mm_stream_si32" and e.ea != BAD):
            from .ctree_repairs import is_stream64
            if is_stream64(e.ea):
                self.add("type_conflict", e.ea,
                         "64-bit MOVNTI rendered as _mm_stream_si32. Preview separate_stores with mode=stream64.")
        if ("xadd_zero_test" in self.selected and op == hx.cot_call
                and e.x.op == hx.cot_helper and e.x.helper == "_InterlockedExchangeAdd"):
            self.check_xadd_zero_test(e)
        if (
            op in (hx.cot_band, hx.cot_sshr, hx.cot_asgxor)
            and "field_type" in self.selected
        ):
            matched = _accessed_bitfield(e)
            if matched:
                owner, field = matched
                if PLACEHOLDER.fullmatch(field.name):
                    self.add(
                        "field_type",
                        self.anchor(e),
                        f"Masked access to placeholder bitfield {owner}.{field.name} at bit {field.offset}, width {field.size}",
                    )
        if self.conditions:
            self._track_definition(e, op)
        if op == hx.cot_var:
            self.reads[e.v.idx].append(e)
        elif op == hx.cot_obj:
            name = ida_name.get_ea_name(e.obj_ea)
            self.global_reference(e, e.obj_ea)
            if not name and not ida_funcs.get_func(e.obj_ea):
                mapped = ida_segment.getseg(e.obj_ea) is not None
                self.add(
                    "absolute_memory",
                    self.anchor(e),
                    f"Absolute object at {hex(e.obj_ea)}, mapped={mapped}",
                    status="remnant" if not mapped and e.obj_ea < 0x1000 else "review",
                )
        elif op in (hx.cot_ptr, hx.cot_idx):
            p = _address(e.x if op == hx.cot_ptr else e,
                         self.union_address if 'raw_fields' in self.selected else None)
            if p:
                root, off, by_ref = p
                width = e.type.get_size()
                var = self.locals[root[1]] if by_ref and root[0] == "local" else None
                if (var is not None and var.is_reg_var() and var.type().is_integral()
                        and var.width == var.type().get_size()
                        and 0 < width < var.width and 0 <= off <= var.width - width):
                    self.add("partial_value", self.anchor(e),
                             f"{width}-byte access at byte offset {off} in register local {var.name}",
                             status="remnant", subject=var.name)
                else:
                    self.access[root].append((off, width, e))
            elif op == hx.cot_ptr and _number(e.x) is not None:
                addr = _number(e.x) & BAD
                self.global_reference(e, addr)
                self.add(
                    "absolute_memory",
                    self.anchor(e),
                    f"Dereference of numeric address {hex(addr)}",
                    status="remnant"
                    if addr < 0x1000 and not ida_segment.getseg(addr)
                    else "review",
                )
            if op == hx.cot_ptr:
                self.table_element(e)
                scaled = _scaled_base(e.x)
                if scaled:
                    base, stride = scaled
                    self.add(
                        "pointer_stride",
                        self.anchor(e),
                        f"Scalar address base {_text(base, self.cf)} ({base.type}), variable index at byte stride {stride}, {e.type.get_size()}-byte load/store",
                    )
        elif op in (hx.cot_memref, hx.cot_memptr):
            tif = _target_type(e.x.type)
            if tif.is_udt():
                # Hex-Rays stores an ordinal for union accesses and an offset for structs.
                if tif.is_union():
                    _, member = compat.tinfo_get_udm(tif, e.m)
                else:
                    _, member = tif.get_udm_by_offset(compat.SDK.struct_member_bitoff(e))
                if member and PLACEHOLDER.fullmatch(member.name):
                    self.add(
                        "field_type",
                        self.anchor(e),
                        f"Access to placeholder bitfield {tif}.{member.name} at bit {member.offset}, width {member.size}"
                        if member.type.is_bitfield()
                        else f"Access to placeholder member {tif}.{member.name}",
                    )
        elif op == hx.cot_asg:
            left, right = _bare(e.x), _bare(e.y)
            if "type_conflict" in self.selected and left.op == hx.cot_ptr:
                address = _bare(left.x)
                if address.op == hx.cot_ref:
                    field = _bare(address.x)
                    if field.op == hx.cot_var:
                        # Register storage can exceed the type selected for the local.
                        size = self.locals[field.v.idx].type().get_size()
                        width = left.type.get_size()
                        if 0 < size < width < BAD:
                            self.add(
                                "type_conflict", self.anchor(e),
                                f"{width}-byte store through the address of the {size}-byte local "
                                f"{_text(field, self.cf)}. Check the declared type against the native write.",
                                status="review",
                            )
                    elif left.type.is_udt() and field.op in (hx.cot_memptr, hx.cot_memref):
                        owner = _target_type(field.x.type)
                        if owner.is_struct():
                            offset = compat.SDK.struct_member_bitoff(field) // 8
                            width, size = left.type.get_size(), owner.get_size()
                            if 0 <= offset < size and 0 < width < BAD and offset + width > size:
                                self.add(
                                    "type_conflict", self.anchor(e),
                                    f"{width}-byte {left.type} store through {_text(field, self.cf)} "
                                    f"at offset {offset} spans beyond the {size}-byte {owner} record. "
                                    "Check the destination type and native stores for a folded copy.",
                                    status="review",
                                )
            if "packed_bits" in self.visible_remnants and left.op == hx.cot_ptr and right.op == hx.cot_num:
                self.packed_field_store(e, left, right)
            # A null assignment clears a slot. The GUI may give zero a
            # contextual function-pointer type even when IDA Library does not.
            if ("callback_prototype" in self.selected
                    and not (right.op == hx.cot_num and right.numval() == 0)
                    and (e.y.type.is_funcptr() or right.type.is_funcptr() or right.type.is_func())):
                source, expected = self.callback_storage(right)
                if expected is not None and (
                    not (expected.is_func() or expected.is_funcptr())
                    or (right.op == hx.cot_call and expected.get_final_type_name() == "FARPROC")
                ):
                    expected = None
                row = self.check_callback(left, e, expected, trigger="assignment", assigned_from=source)
                target = _bare(right.x) if right.op == hx.cot_ref else right
                if row and left.op in (hx.cot_memptr, hx.cot_memref) and target.op == hx.cot_obj:
                    cleanup = _zero_return_cleanup(target.obj_ea)
                    if cleanup is not None:
                        row["callback_stub"] = dict(
                            field=row["subject"].removeprefix("field "),
                            implementation_ea=hex(target.obj_ea),
                            stack_cleanup_bytes=cleanup,
                        )
            if left.op == hx.cot_var:
                self.writes.add(left.v.idx)
                if right.op in (hx.cot_call, hx.cot_ref):
                    self.sources[left.v.idx] = (right, e)
            else:
                base = left
                while base.op == hx.cot_memref or (
                    base.op == hx.cot_idx and base.x.type.is_array()
                ):
                    base = _bare(base.x)
                if base.op == hx.cot_var:
                    self.writes.add(base.v.idx)
            if self.selected & {"method_table", "object_type"} and left.op in (
                hx.cot_ptr,
                hx.cot_memptr,
                hx.cot_idx,
            ):
                self.table_store(left, right, e)
        elif op == hx.cot_ref:
            base = _bare(e.x)
            # Anonymous aggregate nodes may print as ->0 in isolation even
            # when a named child renders correctly. Check the address taken
            # by the enclosing expression, never every intermediate node.
            if ("field_type" in self.selected and base.op in (hx.cot_memref, hx.cot_memptr)
                    and base.type.is_udt()):
                address_text = compat.pseudocode_text(e.print1(self.cf))
                if re.search(r"(?:->|\.)[0-9]+\)*$", address_text):
                    self.add("field_type", self.anchor(base),
                             f"Numeric member in address {address_text[-160:]}. "
                             "Check anonymous aggregate layout and inspect union_selection at this site.")
            # IDA 9.0 can fold the offset into &array[count] with no cast.
            if (self.selected & {"array_end","type_conflict"} and base.op == hx.cot_idx
                    and base.x.op == hx.cot_obj and base.y.op == hx.cot_num):
                array = _declared_type(base.x.obj_ea)
                if array.is_array() and base.y.numval() == array.get_array_nelems():
                    endpoint = base.x.obj_ea + array.get_size()
                    adjacent = _declared_type(endpoint)
                    parent = self.parents.get(e.index)
                    end = _array_end_reference(e,parent,self.func,self.cf,endpoint)
                    if end:
                        self.add("array_end",*end,status="remnant")
                    elif (parent is not None and parent.op == hx.cot_call and adjacent.is_struct()
                          and not adjacent.equals_to(array.get_array_element())):
                        self.add("type_conflict", self.anchor(e),
                                 f"One-past pointer {_text(e,self.cf)} at {endpoint:#x} passed without the array base. Adjacent object has type {adjacent}")
            if base.op == hx.cot_var:
                self.writes.add(base.v.idx)  # may be initialized indirectly
        elif op == hx.cot_call:
            self.call(e)
        elif op == hx.cot_cast:
            self.cast(e)
        elif "untyped_constant" in self.selected and hx.is_relational(op):
            for left, right in ((e.x, e.y), (e.y, e.x)):
                root, n = _root(_bare(left)), _number(right)
                if (
                    root
                    and n is not None
                    and 255 < n < 0x80000000
                    and not left.type.is_enum()
                ):
                    self.comparisons[root].add((n, _named_enum_literal(right), op in (hx.cot_eq, hx.cot_ne)))
        elif op == hx.cot_bor:
            for a, b in ((e.x, e.y), (e.y, e.x)):
                a, b = _bare(a), _bare(b)
                if a.op == hx.cot_band and b.op == hx.cot_shl:
                    mask, shift = _number(a.y), _number(b.y)
                    if (
                        mask is not None
                        and shift
                        and 0 < shift < 64
                        and not (mask & (1 << shift))
                    ):
                        self.add(
                            "packed_bits",
                            self.anchor(e),
                            _text(e, self.cf),
                            status="remnant",
                        )

    def packed_field_store(self, assignment, dest, literal):
        """Decode a wide constant store covering whole adjacent integer members."""
        pointer = _bare(dest.x)
        if pointer.op != hx.cot_ref:
            return
        field = _bare(pointer.x)
        width = dest.type.get_size()
        if field.op not in (hx.cot_memref, hx.cot_memptr) or width not in (2, 4, 8):
            return
        if field.type.get_size() >= width:
            return
        owner = field.x.type
        if field.op == hx.cot_memptr:
            owner = owner.get_pointed_object()
        members = ida_typeinf.udt_type_data_t()
        if not owner.is_struct() or not owner.get_udt_details(members):
            return
        start = compat.SDK.struct_member_bitoff(field)
        end = start + width * 8
        offset = start
        fields = []
        number = literal.numval()
        for member in members:
            if member.offset < start:
                continue
            if (member.offset != offset or not member.name or not member.size or member.size % 8
                    or member.type.is_bitfield() or not (member.type.is_integral() or member.type.is_enum())
                    or member.size != member.type.get_size() * 8 or offset + member.size > end):
                return
            shift = end - offset - member.size if ida_ida.inf_is_be() else offset - start
            value = (number >> shift) & ((1 << member.size) - 1)
            fields.append(f"{member.name}={value:#x}")
            offset += member.size
            if offset == end:
                self.add("packed_bits", self.anchor(assignment), f"{width}-byte constant store in "
                         f"{owner}: {', '.join(fields)}", status="remnant")
                return

    def table_element(self, e):
        addr = _bare(e.x)
        if addr.op == hx.cot_ref:
            addr = _bare(addr.x)
        if addr.op not in (hx.cot_add, hx.cot_idx):
            return
        for base, index in ((addr.x, addr.y), (addr.y, addr.x)):
            base = _bare(base)
            if base.op == hx.cot_ref:
                base = _bare(base.x)
            if base.op != hx.cot_obj or _number(index) is not None:
                continue
            tif = base.type
            size = e.type.get_size()
            if tif.is_ptr_or_array() and 1 <= _scale(tif) < size <= 16:
                self.add(
                    "table_element",
                    self.anchor(e),
                    f"{tif} indexed with a {size}-byte load: {_text(e, self.cf)}",
                )

    def inspect_discriminants(self):
        """Recover case numbers in compiler-lowered chains such as t=op-7; if (t-1)."""
        choices = defaultdict(set)
        for cond in self.conditions:
            e = cond.x if cond.op == hx.cot_lnot else cond
            value = 0
            named = False
            if e.op in (hx.cot_eq, hx.cot_ne):
                lhs, literal = e.x, e.y
                if _number(literal) is None:
                    lhs, literal = literal, lhs
                value = _number(literal)
                if value is None:
                    continue
                named = _named_enum_literal(literal)
                e = lhs
            visited = set()
            while len(visited) <= 32:
                if e.op == hx.cot_cast and e.type.get_size() == e.x.type.get_size():
                    e = e.x
                    continue
                if e.op in (hx.cot_sub, hx.cot_add):
                    delta = _number(e.y)
                    if delta is None:
                        break
                    if delta:
                        named = value == 0 and e.op == hx.cot_sub and _named_enum_literal(e.y)
                    value += delta if e.op == hx.cot_sub else -delta
                    e = e.x
                    continue
                if e.op != hx.cot_var or e.v.idx in visited or e.v.idx in self.mutable:
                    break
                idx = e.v.idx
                if self.locals[idx].is_arg_var:
                    if e.type.is_integral() and not e.type.is_enum():
                        choices[idx].add((value, named))
                    break
                visited.add(idx)
                source = self.definitions.get(idx)
                if source is None or source.type.get_size() != e.type.get_size():
                    break
                e = source
        for idx, values in choices.items():
            if len({value for value, _ in values}) >= 3:
                self.comparisons[("local", idx)].update((v, named, True) for v, named in values)

    def table_store(self, left, right, e):
        if right.op == hx.cot_ref:
            right = _bare(right.x)
        if right.op != hx.cot_obj:
            return
        if left.op == hx.cot_memptr:
            addr = _address(left.x)
            if left.m:
                return
        else:
            addr = _address(left.x if left.op == hx.cot_ptr else left)
        if not addr or addr[1]:
            return
        slots = _table_slots(right.obj_ea, self.opd)
        if not slots or (
            len(slots) < 2 and "vft" not in ida_name.get_ea_name(right.obj_ea).lower()
        ):
            return
        root = addr[0]
        self.tables[root] = right.obj_ea
        name = ida_name.get_ea_name(right.obj_ea)
        unnamed = [
            hex(ea)
            for _, ea, n in slots
            if AUTO_FN.fullmatch(n) and not STUB.fullmatch(n)
        ]
        if not name or AUTO_DATA.fullmatch(name) or unnamed:
            self.add(
                "method_table",
                self.anchor(e),
                f"Table {hex(right.obj_ea)} stored at object offset 0; {len(slots)} consecutive function pointers; unnamed targets {unnamed[:4]}",
            )

    def callback_cast_only_compares(self, cast):
        parent = self.parents.get(cast.index)
        if parent is None:
            return False
        if parent.op in (hx.cot_eq, hx.cot_ne):
            return True
        if parent.op != hx.cot_asg or parent.y.index != cast.index or parent.x.op != hx.cot_var:
            return False
        # Hex-Rays can save one side across a call in the other operand:
        # (tmp = (Callback)value, get_slot() == tmp).
        local = parent.x.v.idx
        comma = self.parents.get(parent.index)
        if (self.local_occurrences[local] != 2 or comma is None or comma.op != hx.cot_comma
                or comma.x.index != parent.index or comma.y.op not in (hx.cot_eq, hx.cot_ne)):
            return False
        return any(arg.op == hx.cot_var and arg.v.idx == local for arg in (comma.y.x, comma.y.y))

    def cast(self, e):
        source = _bare(e.x)
        if ("callback_prototype" in self.selected and e.type.is_funcptr()
                and not self.callback_cast_only_compares(e)):
            self.check_callback(source, e, trigger="cast")
        if e.type.is_ptr() and _target_type(e.type).is_udt():
            if (
                source.op == hx.cot_call
                and _generic(source.type)
                and not _allocator(source)
            ):
                # Hex-Rays represents extraction and concatenation helpers
                # as cot_call too. There is no callee prototype to edit.
                target = _bare(source.x)
                origin = (f"Hex-Rays helper {target.helper} produces {source.type}; cast to {e.type}"
                          if target.op == hx.cot_helper else f"Call returns {source.type}; caller uses {e.type}")
                self.add("return_cast", self.anchor(source), f"{origin}: {_text(e, self.cf, source)}")
            if source.op == hx.cot_var and _generic(source.type):
                self.uses[source.v.idx].append((str(e.type), self.anchor(e)))
            actual = _target_type(source.type)
            wanted = _target_type(e.type)
            if (self.selected & {"type_conflict", "array_end"} and source.type.is_ptr()
                    and actual.is_struct() and wanted.is_struct()):
                actual_name = actual.get_final_type_name()
                wanted_name = wanted.get_final_type_name()
                if (
                    actual_name
                    and wanted_name
                    and actual_name != wanted_name
                    and e.index not in self.null_return_casts
                    and actual_name not in _record_prefix(wanted)
                    and wanted_name not in _record_prefix(actual)
                ):
                    end = _array_end_reference(e, self.parents.get(e.index), self.func, self.cf)
                    if end is not None:
                        self.add("array_end", *end, status="remnant")
                        return
                    self.add(
                        "type_conflict",
                        self.anchor(e),
                        f"Object typed {source.type} used as {e.type}; neither record contains the other at offset zero: {_text(e, self.cf)}",
                    )

    def callback_storage(self, expr):
        source = _bare(expr)
        if source.op == hx.cot_ref:
            source = _bare(source.x)
        if source.op == hx.cot_var:
            idx = source.v.idx
            var = self.locals[idx]
            declared = var.type() if var.has_user_type else self.argument_types.get(idx)
            if declared is None:
                declared = self.field_callbacks.get(idx)
            subject = f"{'argument' if var.is_arg_var else 'local'} {var.name or idx}"
        elif source.op == hx.cot_obj:
            func = ida_funcs.get_func(source.obj_ea)
            code = func is not None and func.start_ea == source.obj_ea
            declared = _declared_type(source.obj_ea)
            name = ida_name.get_ea_name(source.obj_ea) or hex(source.obj_ea)
            subject = f"{'function' if code else 'global'} {name}"
        elif source.op == hx.cot_call:
            callee = _bare(source.x)
            if callee.op != hx.cot_obj:
                return "", None
            operand = _call_operand_type(source.ea)
            details = _function_details(operand if operand is not None else _declared_type(callee.obj_ea))
            declared = details.rettype if details is not None else None
            name = ida_name.get_ea_name(callee.obj_ea) or hex(callee.obj_ea)
            subject = f"return of {name}"
        elif source.op in (hx.cot_memptr, hx.cot_memref):
            owner = _target_type(source.x.type)
            if not owner.is_udt():
                return "", None
            _, member = (
                compat.tinfo_get_udm(owner, source.m)
                if owner.is_union()
                else owner.get_udm_by_offset(compat.SDK.struct_member_bitoff(source))
            )
            if not member:
                return "", None
            declared = member.type
            subject = f"field {owner.get_final_type_name() or owner}.{member.name}"
        elif source.op in (hx.cot_ptr, hx.cot_idx):
            address = _bare(source.x)
            if source.op == hx.cot_ptr and address.op == hx.cot_add:
                # Hex-Rays can lower a callback array access to a byte offset.
                for pointer, offset in ((address.x, address.y), (address.y, address.x)):
                    if pointer.type.is_ptr_or_array() and offset.type.is_integral():
                        address = pointer
                        break
            _, base = self.callback_storage(address)
            declared = (
                _target_type(base)
                if base is not None and base.is_ptr_or_array()
                else None
            )
            subject = f"slot {_text(source, self.cf)}"
        else:
            return "", None
        # The member or function-detail wrapper owns its tinfo_t.
        if declared is None or declared.empty():
            return subject, None
        return subject, ida_typeinf.tinfo_t(declared)

    def check_callback(self, expr, use, expected=None, *, trigger, assigned_from="", storage=None):
        subject, declared = self.callback_storage(expr) if storage is None else storage
        if not subject:
            return
        if declared is not None and (declared.is_funcptr() or declared.is_func()):
            if (expected is None or _target_type(declared).equals_to(_target_type(expected))
                    or _callback_signature(declared).equals_to(_callback_signature(expected))):
                return
            if assigned_from:
                evidence = f"Destination {subject} has type {declared}. Assigned {assigned_from} has type {expected}"
            else:
                evidence = f"Applied type for {subject} is {declared}. This callback use requires {expected}"
        else:
            evidence = (
                f"{subject} used as a callback without an applied callable prototype"
            )
        key = subject, evidence
        previous = self.callback_subjects.get(key)
        if previous is not None:
            if trigger not in previous["callback_uses"]:
                previous["callback_uses"].append(trigger)
            return
        row = self.add("callback_prototype", self.anchor(use), evidence, subject=subject)
        if row is not None:
            row["callback_uses"] = [trigger]
            self.callback_subjects[key] = row
        return row

    def global_write_extent(self, e, target):
        if target.op != hx.cot_obj:
            return
        name = ida_name.get_ea_name(target.obj_ea)
        if not re.fullmatch(r"(?:__imp_)?_?(?:memcpy|memmove|memset)(?:@12)?", name):
            return
        length = _number(e.a[2])
        dest = _global_destination(e.a[0])
        if not dest or length is None or length <= 0:
            return
        address, delta = dest
        head = ida_bytes.get_item_head(address)
        if not _data_segment(ida_segment.getseg(head)) or not ida_bytes.is_data(ida_bytes.get_flags(head)):
            return
        offset = address - head + delta
        size = ida_bytes.get_item_size(head)
        if offset < 0 or offset + length > size:
            label = ida_name.get_ea_name(head) or hex(head)
            self.add("global_write_extent", self.anchor(e),
                     f"{name} writes {length} bytes at offset {offset} in {label} ({hex(head)}); "
                     f"the IDB data item spans {size} bytes. Verify the destination layout.",
                     subject=hex(head))

    def call(self, e):
        target = _bare(e.x)
        if "global_write_extent" in self.selected and len(e.a) == 3:
            self.global_write_extent(e, target)
        if "raw_fields" in self.selected and target.op != hx.cot_helper:
            self.checked_transfer(e)
            for arg in e.a:
                address = _address(arg) if arg.type.is_ptr() else None
                if address and address[1] < 0 and not address[2]:
                    self.prefix_arguments.setdefault(address[:2], e)
                elif address and address[1:] == (0, False):
                    self.base_calls.setdefault(address[0], e.index)
                elif arg.type.is_ptr() and (adjustment := _adjusted_argument(arg)):
                    self.adjusted_calls.setdefault(adjustment[0], []).append((adjustment[1], e.index))
        if target.op == hx.cot_obj and "function_name" in self.selected:
            name = ida_funcs.get_func_name(target.obj_ea)
            if name and AUTO_FN.fullmatch(name):
                self.add(
                    "function_name",
                    self.anchor(e),
                    f"Call to {name} at {hex(target.obj_ea)}",
                    status="defect",
                    subject=name,
                )
        if target.op == hx.cot_helper:
            name = target.helper
            if name == "JUMPOUT":
                if not e.a.size() or _number(e.a[0]) not in self.jump_warnings:
                    self.add("jumpout", self.anchor(e), _text(e, self.cf))
            elif BITS.fullmatch(name):
                self.add(
                    "partial_value", self.anchor(e), _text(e, self.cf), status="remnant"
                )
            elif name.startswith(("__PAIR", "__SPAIR", "COERCE_")):
                self.add(
                    "bit_coercion", self.anchor(e), _text(e, self.cf), status="remnant"
                )
            if e.a.size() and (
                BITS.fullmatch(name) or name in ("va_copy", "va_start", "__va_copy")
            ):
                arg = _bare(e.a[0])
                parent = self.parents.get(e.index)
                if arg.op == hx.cot_var and (
                    not BITS.fullmatch(name)
                    or (
                        parent is not None
                        and parent.op == hx.cot_asg
                        and parent.x.index == e.index
                    )
                ):
                    self.writes.add(arg.v.idx)
            return
        operand = None
        if self.selected & {"callback_prototype", "call_signature"}:
            operand = _call_operand_type(e.ea)
        if "callback_prototype" in self.selected:
            callee = target
            if self.opd and target.op == hx.cot_ptr:
                from .cpp_ppc64 import descriptor_call

                if (
                    descriptor_call(e.ea, 8 if ida_ida.inf_is_64bit() else 4)
                    is not None
                ):
                    callee = _bare(target.x)
            func = (
                ida_funcs.get_func(callee.obj_ea) if callee.op == hx.cot_obj else None
            )
            indirect = func is None or func.start_ea != callee.obj_ea
            storage = self.callback_storage(callee) if indirect or operand is None else None
            if indirect:
                self.check_callback(callee, e, trigger="indirect_call", storage=storage)
            callee_type = operand if operand is not None else storage[1]
            params = _function_details(callee_type) if callee_type is not None else None
            if params is not None:
                for arg, param in zip(e.a, params):
                    if param.type.is_funcptr():
                        self.check_callback(arg, e, param.type, trigger="argument")
        if target.op == hx.cot_ptr:
            addr = _bare(target.x)
            base = _bare(addr.x) if addr.op in (hx.cot_add, hx.cot_idx) else addr
            if base.op == hx.cot_ptr and e.a.size():
                obj = _root(_bare(base.x))
                if obj and obj == _root(_bare(e.a[0])):
                    self.add(
                        "virtual_slot",
                        self.anchor(e),
                        f"Raw table dispatch on receiver passed as argument 1: {_text(e, self.cf)}",
                    )
        if "call_signature" not in self.selected:
            return
        tif = _target_type(operand if operand is not None else target.type)
        details = ida_typeinf.func_type_data_t()
        if tif.is_func() and tif.get_func_details(details):
            # A typed member can fix the displayed result while Hex-Rays
            # retains an integer return in the call's own argument list.
            if (target.op in (hx.cot_memptr, hx.cot_memref)
                    and operand is None and target.index == e.x.index
                    and e.type.is_ptr() and details.rettype.equals_to(e.type)
                    and len(details) == len(e.a) and e.a.functype.is_func()
                    and e.a.functype.get_rettype().is_integral()):
                self.add(
                    "call_signature", self.anchor(e),
                    f"Member and expression return pointer {e.type}, but the effective call "
                    f"returns an integer. Member {tif}. Effective type {e.a.functype}. "
                    f"Verify the callsite prototype: {_text(e, self.cf)}",
                )
            variadic = tif.is_vararg_cc()
            if variadic:
                if len(e.a) >= len(details):
                    return
                minimum = compat.variadic_minimum(details)
                if len(e.a) >= minimum:
                    return
            if len(details) != len(e.a):
                hidden = [i for i,a in enumerate(details) if a.flags & ida_typeinf.FAI_HIDDEN]
                visible = [a.type for i,a in enumerate(details) if i not in hidden]
                if (hidden and len(visible)==len(e.a) and
                        all(a.equals_to(b.type) for a,b in zip(visible,e.a))):
                    return
                from .recovery_extended import call_analysis
                abi=call_analysis(self.cf,e)
                from .recovery_evidence import unwritten_extra_registers
                extras = unwritten_extra_registers(self.anchor(e), len(details), e.a) if not hidden else []
                hint = (f". Possible stale register {', '.join(extras)}. No write in the call block. Check incoming values"
                        if extras else "")
                required = f"at least {minimum}" if variadic else str(len(details))
                actual = ", ".join(str(a.type) for a in e.a)
                self.add(
                    "call_signature",
                    self.anchor(e),
                    f"Declared {required} arguments, ctree passes {len(e.a)}. Target {tif}. "
                    f"Effective arguments ({actual}), hidden indices {hidden}. Call: {_text(e,self.cf)}. "
                    f"Effective type {e.a.functype}, member {abi.get('origin')}, ABI evidence {abi.get('reasons')}, stack {abi.get('stack_slots')}{hint}",
                )
        elif target.op != hx.cot_obj:
            self.add(
                "call_signature",
                self.anchor(e),
                f"Indirect target lacks a function prototype: {_text(e, self.cf)}",
            )

    def has_machine_register_source(self, var):
        if ida_ida.inf_get_procname() != "metapc":
            return False
        reg = hx.get_mreg_name(var.get_reg1(), var.width)
        if reg == "fps" and var.width in (1, 2):
            # Hex-Rays can model the hardware status word as a local even when
            # FNSTSW itself has become a plain assignment in the ctree.
            return any(ida_ua.print_insn_mnem(ea) in ("fstsw", "fnstsw")
                       for ea in idautils.FuncItems(self.ea))
        if not self.asm_eas or var.defea == BAD:
            return False
        # A Hex-Rays synthetic definition can point inside the opcode.
        ea = ida_bytes.get_item_head(var.defea)
        if ea not in self.asm_eas:
            return False
        insn = ida_ua.insn_t()
        if not ida_ua.decode_insn(insn, ea):
            return False
        mnemonic = insn.get_canon_mnem()
        if mnemonic == "cpuid":
            # In long mode each 32-bit CPUID output zero-extends its full
            # register. Hex-Rays can model these as eight-byte asm locals.
            return ((var.width == 4 and reg in ("eax", "ebx", "ecx", "edx"))
                    or (var.width == 8 and ida_ida.inf_is_64bit()
                        and reg in ("rax", "rbx", "rcx", "rdx")))
        if mnemonic in ("pmovmskb", "vpmovmskb", "movmskps", "vmovmskps", "movmskpd", "vmovmskpd"):
            dest = insn.ops[0]
            return (dest.type == ida_ua.o_reg and ida_ua.get_dtype_size(dest.dtype) == var.width
                    and dest.reg == hx.mreg2reg(var.get_reg1(), var.width))
        return False

    def checked_transfer(self, call):
        if len(call.a) < 2:
            return
        result = call
        check = self.parents.get(result.index)
        while check is not None and check.op == hx.cot_cast:
            result = check
            check = self.parents.get(result.index)
        if check is None or check.op not in (hx.cot_eq, hx.cot_ne):
            return
        size = _number(check.y if check.x.index == result.index else check.x)
        if size is None or not 3 <= size <= 65536:
            return
        for pos in range(len(call.a) - 1):
            if _number(call.a[pos + 1]) != size:
                continue
            arg = _bare(call.a[pos])
            base = _bare(arg.x) if arg.op == hx.cot_ref else arg
            if base.op != hx.cot_var:
                continue
            var = self.locals[base.v.idx]
            if not var.is_stk_var() or var.is_arg_var or var.width <= 0:
                continue
            array = var.type().is_array()
            if arg.op != hx.cot_ref and not array:
                continue
            site = self.anchor(call)
            if site == BAD:
                continue
            if var.width < size:
                self.transfer_sites.append((site, base.v.idx, size))
            elif array:
                key = (var.get_stkoff(), var.width)
                self.transfer_arrays[key] = max(site, self.transfer_arrays.get(key, -1))

    def checked_tail_read(self, idx, offset, remaining, site):
        """Require a compared scalar or a comparison at the last transferred byte."""
        if idx in self.writes:
            return False
        tail = self.locals[idx]
        ty = tail.type()
        array = ty.is_array()
        if array:
            if not (remaining <= tail.width <= remaining + 15 and ty.get_array_element().get_size() == 1):
                return False
        elif (not ty.is_integral() or tail.width not in (2, 4, 8)
              or offset % tail.width == 0 or remaining - tail.width not in (0, 1)):
            return False
        found = False
        for use in self.reads[idx]:
            parent = self.parents.get(use.index)
            if array:
                if parent is None or parent.op != hx.cot_idx or parent.x.index != use.index:
                    continue
                index = _number(parent.y)
                if index is None:
                    continue
                if not 0 <= index < remaining:
                    return False
                if index != remaining - 1:
                    continue
                use = parent
                parent = self.parents.get(use.index)
            while parent is not None and parent.op == hx.cot_cast:
                use = parent
                parent = self.parents.get(use.index)
            if (parent is not None and parent.op in (hx.cot_eq, hx.cot_ne)
                    and _number(parent.y if parent.x.index == use.index else parent.x) is not None
                    and site < self.anchor(use) < BAD):
                found = True
        return found

    def stack_transfers(self):
        """Suggest a split record only for a checked, constant transfer count."""
        if not self.transfer_sites:
            return
        slots = []
        for idx, uses in self.reads.items():
            var = self.locals[idx]
            if uses and var.is_stk_var() and not var.is_arg_var and var.width > 0:
                # The tree indexes of an if body can precede its condition.
                last = max((ea for e in uses if (ea := self.anchor(e)) != BAD), default=0)
                slots.append((var.get_stkoff(), var.width, last, idx))
        for site, idx, size in self.transfer_sites:
            var = self.locals[idx]
            start, width = var.get_stkoff(), var.width
            fields = sorted({off - start for off, span, last, _ in slots
                             if site < last and start + width <= off and off + span <= start + size})
            # A second checked call may address the tail of the same
            # buffer. Require both arrays to cover the count exactly.
            adjacent = (fields == [width] and var.type().is_array()
                        and self.transfer_arrays.get((start + width, size - width), -1) > site)
            if not adjacent and len(fields) < 2 and var.type().is_array() and var.type().get_array_element().get_size() == 1:
                if any(off == start + width and last > site and self.checked_tail_read(other, off, size - width, site)
                       for off, _, last, other in slots):
                    fields = sorted(set(fields) | {width})
                    adjacent = True
            if len(fields) >= 2 or adjacent:
                self.add("raw_fields", site,
                         f"Possible split stack record. Call count and checked result are {size} bytes, "
                         f"first local spans {width} bytes. Stack references at higher addresses use offsets {fields[:12]}.",
                         subject=f"lvar {idx}")

    def finish(self):
        if "raw_fields" in self.selected:
            self.stack_transfers()
        local_names = Counter(v.name for v in self.locals) if "uninitialized_local" in self.selected else {}
        for idx, v in enumerate(self.locals):
            used = self.reads.get(idx, [])
            rule = "argument_name" if v.is_arg_var else "local_name"
            if rule in self.selected and (v.is_arg_var or used):
                issue = _local_name_issue(v)
                if issue:
                    self._add_name_issue(idx, v, rule, issue)
            if ("uninitialized_local" in self.selected and used and idx not in self.writes
                    and not v.is_arg_var and v.is_reg_var() and not self.has_machine_register_source(v)):
                read = used[0]
                parent = self.parents.get(read.index)
                reason = "register local read with no ctree definition"
                if parent is not None and parent.op == hx.cot_call:
                    reason += f" in call to {_text(parent.x, self.cf)}"
                ea = self.anchor(read)
                if ea == BAD:
                    if not hasattr(self, "_return_sites"):
                        self._return_sites = {i: site for i, _, site in _return_reads(self.cf)}
                    ea = self._return_sites.get(read.index, BAD)
                unique_name = bool(v.name) and local_names[v.name] == 1
                native = self.undefined_warnings.get((ea, f"variable '{v.name}' is possibly undefined"))
                source = _zero_byte_store_source(self.func, ea, v) if unique_name and len(used) == 1 else None
                vector = _split_vector_definition(v, ea, used, self.parents) if unique_name and native is None else None
                if vector:
                    self.add("uninitialized_local", ea, f"{v.name}: {vector} defines all 32 bytes "
                             "via two 16-byte ctree stores at offsets 0 and 16",
                             status="remnant", subject=v.name)
                elif source is not None:
                    if native is not None:
                        self.rows.pop(("uninitialized_local", ea, native["evidence"]))
                    self.add("uninitialized_local", ea, f"{v.name}: AL is zero on loop exit "
                             f"after TEST at {hex(source)} and is preserved through the byte store",
                             status="remnant", subject=v.name)
                elif unique_name and native is not None:
                    native["evidence"] += f" ({reason})"
                    native["subject"] = v.name
                else:
                    self.add("uninitialized_local", ea, f"{v.name}: {reason}",
                             subject=v.name if unique_name else f"lvar {idx}")
            types = self.uses.get(idx, [])
            if "argument_type" in self.selected and types and len({t for t, _ in types}) == 1 and v.is_arg_var:
                cast_type, ea = types[0]
                evidence = f"{v.name}: declared {v.type()}, used as {cast_type}"
                buffer_view = _library_buffer_view(self.func, self.cf, idx, v.type(), cast_type)
                if buffer_view:
                    evidence += "; SIMD access to a byte buffer in the matching library prototype"
                self.add("argument_type", ea, evidence, status="remnant" if buffer_view else "review")
        for root, accesses in self.access.items():
            name, tif = self.describe_root(root)
            if not _generic(tif):
                continue
            if tif.is_ptr() and "raw_fields" in self.selected:
                for off, width, expr in accesses:
                    call = self.prefix_arguments.get((root, off))
                    if call is None:
                        continue
                    operand = expr
                    parent = self.parents.get(operand.index)
                    while parent is not None and parent.op == hx.cot_cast:
                        operand = parent
                        parent = self.parents.get(operand.index)
                    if parent is None or parent.op not in (hx.cot_eq, hx.cot_ne):
                        continue
                    other = parent.y if parent.x.index == operand.index else parent.x
                    if _number(other) is not None:
                        self.add("raw_fields", self.anchor(expr),
                                 f"{name}: {width}-byte value at byte offset {off} compared in "
                                 f"{_text(parent, self.cf)}; the same address is passed to {_text(call, self.cf)}",
                                 subject=name)
                if root in self.base_calls:
                    for delta, call_index in self.adjusted_calls.get(root, ()):
                        if call_index != self.base_calls[root] and any(off > delta for off, _, _ in accesses):
                            self.add("raw_fields", self.anchor(accesses[0][2]),
                                     f"{name}: passed to separate calls at offsets 0 and {delta} "
                                     f"with a null check, accessed at byte offset {max(a[0] for a in accesses)}",
                                     subject=name)
                            break
            offsets = sorted({off for off, _, _ in accesses})
            widths = sorted({size for _, size, _ in accesses})
            generic_receiver = (
                root[0] == "local"
                and self.locals[root[1]].is_arg_var
                and name == "this"
            )
            if not (tif.is_array() and widths == [_scale(tif)]) and (
                len(offsets) >= 3
                or (len(offsets) > 1 and len(widths) > 1)
                or (generic_receiver and any(offsets))
                or (tif.is_integral() and any(offsets))
                or (
                    tif.is_ptr()
                    and str(tif.get_pointed_object()) in {"_DWORD", "_QWORD", "_WORD"}
                    and len(offsets) >= 2
                )
            ):
                self.add(
                    "raw_fields",
                    self.anchor(accesses[0][2]),
                    f"{name}: {tif}, constant byte offsets {offsets[:16]}, access widths {widths}",
                    subject=name,
                )
            if root in self.tables and root[0] == "local":
                source = self.sources.get(root[1])
                evidence = f"{name}: {tif}, function table {hex(self.tables[root])} stored at object offset 0"
                if source:
                    evidence += f", source {_text(source[0], self.cf)}"
                self.add("object_type", self.anchor(accesses[0][2]), evidence)
        for root, comparisons in self.comparisons.items():
            values = {v for v, named, _ in comparisons if not named}
            if values and len({v for v, _, _ in comparisons}) >= 2:
                # Keep the same review coverage for ordered and mixed comparisons.
                equality = {eq for _, named, eq in comparisons if not named}
                role = "comparison constants"
                if len(equality) == 1:
                    role = "discriminants" if True in equality else "range thresholds"
                name, tif = self.describe_root(root)
                if not tif.is_enum():
                    self.add(
                        "untyped_constant",
                        self.ea,
                        f"{name} compared against unnamed {role} {sorted(values)[:12]}",
                    )


_warm_state = {}


def _page_revision():
    """Only reuse detached results within a monitored database generation."""
    import ida_kernwin
    import ida_loader
    from .api_core import _observe_cache_changes
    from .rpc import MCP_SERVER

    _observe_cache_changes()
    watch = getattr(MCP_SERVER, "_metadata_watch", None)
    if watch is None:
        return None
    # Local edits from a pseudocode view need not bump the IDB counter.
    # Headless mutations go through the serialized tool dispatcher instead.
    if ida_kernwin.is_idaq() and not getattr(watch, "views", None):
        def changed(*args):
            _warm_state.pop("page", None)
            _warm_state.pop("selection", None)
            return 0

        events = ("lvar_name_changed", "lvar_type_changed", "lvar_cmt_changed",
                  "lvar_mapping_changed", "cmt_changed")
        hooks = type("ScanViews", (hx.Hexrays_Hooks,), dict.fromkeys(events, changed))()
        if not hooks.hook():
            return None
        watch.views = hooks
    return (watch, ida_loader.get_path(ida_loader.PATH_TYPE_IDB),
            ida_ida.inf_get_database_change_count(), getattr(MCP_SERVER, "_scan_epoch", 0))


def _read_scan_page(key, start, limit, expected):
    import json
    page = _warm_state.get("page")
    if not page or page[0] != key or page[1] != _page_revision():
        return None
    if expected and expected != page[2]:
        raise IDAError("Function page changed. Restart this page at finding_offset=0.")
    result = json.loads(page[3])
    total = result["findings_total"]
    _check_finding_offset(start, total)
    end = start + limit
    following = result["next_offset"]
    result.pop("coverage_warning", None)
    result.update(_continuation(end, total, following, "offset"))
    result.update(findings=result["findings"][start:end],
                  next_finding_offset=end if end < total else None,
                  partial=bool(end < total or following is not None or result["errors"]
                               or result["unstable_functions"] or result["timed_out"]),
                  page_reused=True)
    return result


def _save_scan_page(key, result, rows):
    import json
    revision = _page_revision()
    if revision is None:
        return
    # Keep one immutable reply, never cfunc_t, review bindings or native handles.
    blob = json.dumps(dict(result, findings=rows), separators=(",", ":")).encode()
    if len(blob) <= 16 * 1024 * 1024:
        _warm_state["page"] = (key, revision, result["page_digest"], blob)


def _prime_selection(items, deadline, excluded):
    """Warm a bounded neighborhood in address order without scanning the IDB."""
    from .api_core import _observe_cache_changes
    import ida_loader

    _observe_cache_changes()
    entries = set()
    for addr in items:
        try:
            fn = ida_funcs.get_func(parse_address(addr))
        except (ValueError, IDAError):
            continue  # Report invalid input on its own row.
        if fn and fn.start_ea not in excluded:
            entries.add(fn.start_ea)
    key = (ida_loader.get_path(ida_loader.PATH_TYPE_IDB), ida_funcs.get_func_qty(), frozenset(excluded))
    state = _warm_state.setdefault("selection", {})
    page = (key, frozenset(entries))
    import ida_auto
    revision = _page_revision() if ida_auto.auto_is_ok() else None
    # Only a complete successful pass or a still-current partial cursor
    # can survive another request. A failed neighbor is retried next time.
    same_generation = revision is not None and state.get("revision") == revision
    reusable = (same_generation and state.get("key") == page
                and ("covered" in state or state["cursor"] < len(state["scope"])))
    if not reusable:
        scope = _neighbors(entries, excluded, deadline)
        if scope is None:
            return 0, False
        # A smaller selection can have the same neighbors as a larger one.
        # Transfer only complete, successful priming within one monitored
        # revision. No findings or ctrees are reused by the fresh inspections.
        # Alternate selections are common during review. Keep up to four
        # complete passes separately. Never combine partial coverage from
        # different passes, or carry it across failed/interrupted priming.
        prior = ()
        if (same_generation and state.get("key", (None,))[0] == key and "covered" in state
                and _warm_state.get("selection") is state and ida_auto.auto_is_ok()
                and _page_revision() == revision):
            prior = (state["covered"], *state.get("prior", ()))
            for index, done in enumerate(prior):
                if done.issuperset(scope):
                    # Promote the complete pass, even on a subset hit. A page
                    # that is revisited between other scans should stay warm.
                    state.update(key=page, scope=scope, cursor=len(scope), covered=done,
                                 prior=prior[:index] + prior[index + 1:])
                    return len(scope), True
        state.clear()
        state.update(key=page, scope=scope, cursor=0, revision=revision, successful=True,
                     prior=prior[:3])
    scope = state["scope"]
    while state["cursor"] < len(scope):
        pos = state["cursor"]
        if time.monotonic() >= deadline:
            return pos, False
        ea = scope[pos]
        operation_progress(hex(ea), offset=pos, total=len(scope), phase="prime_selection")
        try:
            cf = hx.decompile(ea, None, hx.DECOMP_NO_WAIT | hx.DECOMP_NO_CACHE | hx.DECOMP_GXREFS_NOUPD)
            if cf:
                cf.get_pseudocode()
            else:
                state["successful"] = False
        except hx.DecompilationFailure:
            state["successful"] = False
        state["cursor"] += 1
    if (revision is not None and revision == state["revision"]
            and state["successful"] and "covered" not in state
            and ida_auto.auto_is_ok() and _page_revision() == revision):
        state["covered"] = frozenset(scope)
    return len(scope), True


def _neighbors(entries, excluded, deadline):
    from itertools import islice
    related = set()
    for ea in sorted(entries):
        if time.monotonic() >= deadline:
            return None
        if len(related) >= 256:
            break
        refs = {ea}
        for i, head in enumerate(islice(idautils.FuncItems(ea), 8192)):
            if not i % 128 and time.monotonic() >= deadline:
                return None
            refs.update(idautils.DataRefsFrom(head))
            refs.update(idautils.CodeRefsFrom(head, 0))
        for ref in sorted(refs):
            if time.monotonic() >= deadline:
                return None
            if len(related) >= 256:
                break
            fn = ida_funcs.get_func(ref)
            if fn:
                related.add(fn.start_ea)
                if ref != ea:
                    continue
            # A common import or symbol can have thousands of unrelated users.
            uses = list(islice(idautils.XrefsTo(ref), 33))
            if len(uses) <= 32:
                for x in uses:
                    owner = ida_funcs.get_func(x.frm)
                    if owner:
                        related.add(owner.start_ea)
    # A single table may refer to many enormous generated siblings. Keep
    # every requested entry, but never expand a page into megabytes of work.
    budget = 256 * 1024
    scope = entries.copy()
    for addr in sorted(related - entries - excluded.keys())[:256]:
        fn = ida_funcs.get_func(addr)
        size = compat.function_size(fn) if fn else 0
        if 0 < size <= min(budget, 16384):
            scope.add(addr)
            budget -= size
    return sorted(scope)


def _prime_whole(deadline, excluded):
    import ida_auto
    while True:
        total = ida_funcs.get_func_qty()
        state = _warm_state.setdefault("whole", {})
        state["priming"] = True
        try:
            primed = _prime_analysis(total, deadline, excluded)
            if primed < total:
                return primed, ida_funcs.get_func_qty(), False
            if not ida_auto.auto_is_ok():
                if time.monotonic() >= deadline or not ida_auto.auto_wait():
                    return primed, ida_funcs.get_func_qty(), False
                # Queued global analysis can change a caller without sending
                # a type notification for that caller. Reusing the old guesses
                # then loses stable findings. Require a coherent generation.
                if state.get("grew") and state.get("inferred"):
                    state["done"].clear()
                    state["restarted"] = True
        finally:
            state.pop("priming", None)
        current = ida_funcs.get_func_qty()
        if current == total and not state.get("grew"):
            state.pop("done", None)
            state.pop("inferred", None)
            return primed, current, True
        # Indexes may have shifted. Reconcile addresses and native inference
        # changes before publishing the first page, even across a timeout.
        if time.monotonic() >= deadline:
            return primed, current, False


def _prime_analysis(total, deadline, excluded):
    # Later callers can teach Hex-Rays about a global or callee from an
    # earlier page. Materialize guesses in IDB order once, before page zero.
    import ida_loader
    from .api_core import _observe_cache_changes
    _observe_cache_changes()
    key = (ida_loader.get_path(ida_loader.PATH_TYPE_IDB), total, frozenset(excluded))
    # Native callbacks can invalidate this cache mid-decompilation. Never
    # publish a stale cursor back into the new generation.
    state = _warm_state.setdefault("whole", {})
    if state.get("key") != key or state.get("grew"):
        old = state.get("key")
        if not (old and "done" in state and state.get("grew") and old[0] == key[0] and old[2] == key[2]):
            state["done"] = set()
            state.pop("restarted", None)
        else:
            # Previously inspected callers can have new signatures and frame
            # layouts after discovery. Revisit those entries at their new indexes.
            state["done"].difference_update(state["inferred"])
        state.update(key=key, cursor=0, grew=False, inferred=set())
    while state["cursor"] < total:
        i = state["cursor"]
        if time.monotonic() >= deadline:
            return i
        func = ida_funcs.getn_func(i)
        if func and func.start_ea not in excluded and func.start_ea not in state["done"]:
            ea = func.start_ea
            operation_progress(hex(ea), offset=i, total=total, phase="prime_database")
            state["active"] = ea
            try:
                cf = hx.decompile(ea, None, hx.DECOMP_NO_WAIT | hx.DECOMP_NO_CACHE | hx.DECOMP_GXREFS_NOUPD)
                if cf:
                    cf.get_pseudocode()
            except hx.DecompilationFailure:
                pass  # The normal scan supplies detailed per-function errors.
            finally:
                state.pop("active", None)
            state["done"].add(ea)
        state["cursor"] = i + 1
    return total


@tool
@idasync
@tool_timeout(120.0)
def decomp_scan(
    kinds: Annotated[
        list[str] | str,
        KIND_HELP,
    ] = "all",
    addrs: Annotated[
        list[str] | str,
        "Functions to inspect; omit to page through the IDB function list",
    ] = "",
    offset: Annotated[int, "Zero-based function index in the selected input"] = 0,
    count: Annotated[int | None, "1..100 per page. Defaults to up to 100 explicit addresses, otherwise 10."] = None,
    finding_offset: Annotated[int, "Finding offset within the current page"] = 0,
    limit: Annotated[int, "Maximum returned findings (1..500)"] = 50,
    include_remnants: Annotated[
        bool,
        "Include explained code-generation idioms alongside defects and review candidates",
    ] = False,
    global_start: Annotated[
        str,
        "Inclusive IDB address to resume a standalone globals scan (next_global_start)",
    ] = "",
    include_reviewed: Annotated[bool, "Return previously accepted findings with their review notes"] = False,
    code_start: Annotated[str, "Inclusive address to resume unowned_code (next_code_start)"] = "",
    timeout_sec: Annotated[int, "Page time budget in seconds (1..900). Resume an incomplete function page at next_offset."] = 120,
    use_cache: Annotated[bool, "Allow cached ctrees. Leave off for validation after edits."] = False,
    skip_failed: Annotated[list[dict] | None, "Explicit previous errors with addr and error. Skip only these functions and keep them in errors."] = None,
    deduplicate_globals: Annotated[bool, "Exclude names already covered by the standalone globals pass. Used in whole summaries."] = False,
    stabilize: Annotated[bool | None, "All-rules scans prime inferred types once in IDB order, or a bounded neighborhood for selected addresses. True requests the whole IDB even for selected addresses. False skips priming. Resume at the same offset after partial priming."] = None,
    verify_stability: Annotated[bool | None, "Fresh scans recheck new and changed functions. True rechecks every function. False rechecks changes only."] = None,
    strict_legacy: Annotated[bool, "Reopen exact legacy name reviews whose global dependencies were not recorded. Set false to retain exact matches with a legacy_unverified count."] = True,
    expected_page_digest: Annotated[str, "Pass page_digest with finding_offset to read the same inspected page. Unchanged continuations return page_reused=true. Offset zero for findings always inspects anew. Restart at finding_offset=0 on digest mismatch."] = "",
    compact: Annotated[bool, "Prefer for bulk reads. If finding_columns is present, zip it with each findings row, resolve zero-based indexes via finding_values[column] where listed, then merge any trailing object. Otherwise ordinary objects."] = False,
    include_local_ids: Annotated[bool, "Add local_id to local_name and argument_name findings for guarded rename, set_type and review_batch. Keep unchanged while paging."] = False,
    include_batch_groups: Annotated[bool, "With include_reviewed, return review_batch groups for visible reopened function rows with unchanged saved evidence, notes and links. Inspect before use. Send at most 100 groups per batch."] = False,
    trace_warnings: Annotated[bool, "With kinds=warning, include warning_trace per function before filtering. Each pass lists native [hex site, ID] pairs or null for missing ctree. Use verify_stability=true for two passes."] = False,
) -> ScanPage:
    """Find machine traces using fresh Hex-Rays ctrees, database types and instructions.
    instruction_context explains single-instruction x87 and scalar comparison leaves without dismissing warnings.
    library_local_names counts local_name findings per FUNC_LIB address across this page, including later slices. Verify external provenance before exempting local names. All findings remain in counts and findings. Check partial, errors and both cursors. For 'function frame is wrong', preview repair_frame at the entry. On truncated responses use cache_id from offset 0 for all metadata or retry with max_output_chars=0. Fresh function scans compare hashes with prior runs on this database path and input, including prior sessions. history_compared counts persistent matches. Check history_warning if unavailable. changed_ctrees and changed_findings include edits. A changed entry is checked twice. unstable_functions indicates disagreement within the call. Use verify_stability to double-check every entry. Function pages report legacy_reopened and unreviewed_by_rule for rules expanded in 0.99. Verified switch bounds and unrolled 128-byte cursor advances are remnants. Check incoming values before dismissing a possible stale argument register. The default 'all' returns defects and review candidates. Use unowned_code alone to check decoded executable instructions outside every function chunk. After each page exhaust next_finding_offset, then pass next_code_start as code_start. argument_type keeps SIMD byte-buffer views in library-identified memset, memcpy and memmove as remnants when the entry matches a base type library. function_prototype checks the applied entry signature and ida_problem reads the IDA Problems list. Selecting either or both skips decompilation. On x86-32, additional_result checks for an undeclared result register written on return paths and read by a direct caller before overwrite. register_argument honors __unused parameters and follows the original x87 register through stack pushes and pops. uninitialized_local combines a Hex-Rays warning and a ctree read for the same unambiguous local at the same address. It recognizes x87 status reads and x86 SIMD sign-mask destinations as machine sources. A byte store from AL after a TEST AL, AL / JNZ loop exit is a remnant when a single fallthrough path preserves zero through the length and bounds checks. An x86-32 stack-local warning remains available as a remnant when an unconditional x87 control-word store, pop and low-register read prove initialization. call_signature honors explicit function and function-pointer operand types at indirect calls and tail calls and excludes returns confined to recorded SEH filters or the enclosing function's verified MSVC x86 unwind actions, including cleanup called by the normal path when IDA records the return to its caller. On x86-32, noreturn and call_signature omit a disconnected epilogue directly after a known nonreturning call when it has no independent reference, named entry or exception range. callback_prototype identifies missing callable types and conflicting declarations at registration or when passing callbacks, using the call operand prototype when present. Top-level const and volatile on by-value callback parameters do not change the signature. Pointee qualifiers are compared. Assignment conflicts identify both declarations, including callbacks copied from parameters, fields and function returns. For a field assigned an x86-32 XOR EAX,EAX and near-return stub, callback_stub includes the field, implementation address and stack cleanup in bytes. Pointer equality and inequality casts, including comparison-only comma temporaries, do not imply an indirect call. Windows FARPROC returns supply an opaque procedure address. On PowerPC64 ELFv1 and AIX XCOFF32/64, a verified descriptor call traces the callback prototype to its source. type_conflict flags stores wider than the addressed local and aggregate stores through a field address wider than the remaining record. Check native destinations for folded copies. It checks 64-bit MOVNTI instructions rendered as 32-bit stream stores. It includes casts between sibling record pointers and checks embedded records across every zero-offset union arm and the first element of embedded arrays. array_end shows explicit one-past-array immediate references in pointer comparisons and calls that also pass the array base. Evidence includes the operand, element count and Hex-Rays expression. A direct return cast of a local pointer known to be null on that branch is skipped. return_cast recognizes UCRT heap implementation calls in PE/COFF by name and parameter types, including aligned and offset allocation. field_type checks selected union members, numeric member addresses such as &p->0 and exact masked accesses to declared bitfields. 'names' includes unnamed referenced globals. Use kinds='globals' alone without addrs to inspect defined data and BSS items, including unreferenced objects and unnamed undefined destinations of data-item references, without decompilation. untyped_constant omits comparison values already displayed as named enum members and reports remaining numeric values in a mixed chain. It displays switch labels in their Hex-Rays format and skips switches whose labels are all readable character literals. The standalone globals pass includes generated string names with code references. Data items covered by a preceding named, explicitly typed array or record are treated as part of that object. Exhaust next_finding_offset before advancing next_global_start (globals) or next_offset (functions), then reset finding_offset. An in-bounds access through the address of an integral register local is a partial_value remnant when it covers only part of the register value. Using the integer itself as a memory address still supplies raw_fields evidence. raw_fields flags a possible split stack record when the next argument and checked return are the same byte count, larger than the first stack local, with at least two interior references, adjacent arrays spanning the count exactly with a later checked transfer into the second, or a byte array followed by a compared unaligned integer or a second byte array compared at the final transferred byte. Verify the layout before applying a type. raw_fields also reports a possible prefix when code compares a value at a fixed negative byte offset from a generic pointer with a literal and passes that same address to a call. packed_bits decodes an immediate store through the address of a member into raw hexadecimal values when contiguous integer or enum members cover the entire store. Exact rule IDs, width and remnants include their code-generation idioms. Inspect errors for incomplete coverage."""
    if include_batch_groups and not include_reviewed:
        raise IDAError("include_batch_groups requires include_reviewed")

    def present(page):
        if "page_digest" not in page and reviews.review_errors:
            page = dict(page, partial=True, errors=page["errors"] + review_errors())
        if include_batch_groups:
            from .api_reviews import _scan_review_groups
            groups = _scan_review_groups(page["findings"], reviews.records, reviews._indexes)
            page = dict(page, batch_groups=groups)
        if not compact:
            return page
        from ..compact_output import compact_scan
        return compact_scan(page)

    if count is None:
        count = min(len(addrs), 100) if isinstance(addrs, list) and addrs else 10
    import hashlib
    import json

    def fingerprint(obj):
        return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    if verify_stability and use_cache:
        raise IDAError("verify_stability requires fresh decompilation")
    if (
        offset < 0
        or finding_offset < 0
        or not 1 <= count <= 100
        or not 1 <= limit <= 500
    ):
        raise IDAError("Require nonnegative offsets, count 1..100 and limit 1..500")
    from .api_reviews import ReviewFilter
    reviews = ReviewFilter(include_reviewed)
    reviews.strict_legacy = strict_legacy

    def review_errors():
        return [{"addr": addr, "error": f"Review decompilation failed: {error}"}
                for addr, error in reviews.review_errors.items()]

    selectors = {s.strip() for s in (kinds.split(",") if isinstance(kinds, str) else kinds)}
    if trace_warnings and selectors != {"warning"}:
        raise IDAError("trace_warnings requires kinds=warning alone")
    if expected_page_digest and (selectors & (DATA_AUDIT | {"unowned_code","raw_code_pointer","data_audit","hidden_function"})
                                 or (selectors == {"globals"} and addrs == "")):
        raise IDAError("expected_page_digest requires a function scan")
    if "raw_code_pointer" in selectors:
        if len(selectors)!=1 or offset or code_start or addrs:
            raise IDAError("Use raw_code_pointer alone with global_start")
        return present(_audit_page(parse_address(global_start) if global_start else ida_ida.inf_get_min_ea(),
                           count,finding_offset,limit,reviews,selectors))
    if selectors & (DATA_AUDIT | {"data_audit", "hidden_function"}):
        hidden = selectors == {"hidden_function"}
        if (offset or addrs != "" or (global_start if hidden else code_start)
                or not (hidden or selectors == {"data_audit"} or selectors <= DATA_AUDIT)):
            raise IDAError("Use hidden_function with code_start, or data audit with global_start, without addrs/offset")
        start = (code_start if hidden else global_start)
        start = parse_address(start) if start else ida_ida.inf_get_min_ea()
        return present(_audit_page(start, count, finding_offset, limit, reviews,
                           DATA_AUDIT if "data_audit" in selectors else selectors, deduplicate_globals))
    if "unowned_code" in selectors:
        if selectors != {"unowned_code"} or addrs != "" or offset or global_start:
            raise IDAError("Use unowned_code alone without addrs, offset or global_start; resume with code_start")
        start = parse_address(code_start) if code_start else ida_ida.inf_get_min_ea()
        return present(_scan_unowned_code(start, count, finding_offset, limit, reviews))
    if code_start:
        raise IDAError("code_start requires kinds='unowned_code'")
    selected, visible_remnants = _select(kinds, include_remnants)
    if selectors == {"globals"} and addrs == "":
        if offset:
            raise IDAError("Use global_start to page through global data")
        start = (
            parse_address(global_start) if global_start else ida_ida.inf_get_min_ea()
        )
        return present(_scan_globals(start, count, finding_offset, limit, reviews))
    if global_start:
        raise IDAError("global_start requires kinds='globals' without addrs")
    items = ([addrs] if addrs else None) if isinstance(addrs, str) else addrs
    total = ida_funcs.get_func_qty() if items is None else len(items)
    if offset and offset >= total:
        raise IDAError(f"offset={offset} is outside the {total} requested functions. Restart at offset=0.")
    end = min(total, offset + count)
    findings, errors = [], []
    digests, unstable, changed_ctrees = {}, [], []
    warning_trace = []

    def native_warnings(inspection):
        # Copy scalar values before another decompilation can replace the ctree.
        cf = getattr(inspection, "cf", None)
        return [[hex(w.ea), int(w.id)] for w in cf.get_warnings()] if cf else None
    changed_findings, page_keys, updates = [], [], {}
    observed, rejected = {}, set()
    selector_key = [sorted(selected), sorted(visible_remnants)]
    if include_local_ids:
        selector_key.append("local_ids")
    selection = fingerprint(selector_key)
    # Keep one full scan and the last custom selection per function.
    bucket = "all_rows" if selectors == {"all"} and not include_remnants else "custom_rows"
    counts = Counter()
    seen = 0
    library_locals = Counter()
    deadline = time.monotonic() + timeout_sec * .90
    timed_out = False
    skipped = 0
    exclusions = {}
    for previous in skip_failed or ():
        if not isinstance(previous, dict) or not previous.get("addr") or not previous.get("error"):
            raise IDAError("Expected previous errors with addr and error")
        exclusions[parse_address(previous["addr"])] = str(previous["error"])
    page_key = (selection, tuple(items or ()), offset, count, total, include_reviewed,
                strict_legacy, use_cache, verify_stability, stabilize, deduplicate_globals,
                tuple(sorted(exclusions.items())), trace_warnings)

    def reviewed_page_key():
        # _records compares the complete stored bytes on each request. A
        # cached snapshot has a unique lifetime token, including after writes.
        indexes = getattr(reviews, "_indexes", {})
        if "page_identity" in indexes:
            return (*page_key, indexes["page_identity"])
        # Oversize stores are read without a cache. Keep only the digest in
        # the page key. A legacy merge has no authoritative single blob.
        if "page_fingerprint" not in indexes:
            blob = indexes.get("review_blob")
            indexes["page_fingerprint"] = (hashlib.sha256(blob).digest()
                                           if isinstance(blob, bytes) else fingerprint(reviews.records))
        return (*page_key, indexes["page_fingerprint"])

    if finding_offset:
        cached = _read_scan_page(reviewed_page_key(), finding_offset, limit, expected_page_digest)
        if cached is not None:
            return present(cached)
    _warm_state.pop("page", None)
    primed = None
    restarted = False
    if stabilize is not False and not use_cache and selectors == {"all"} and offset < end:
        if items and stabilize is None:
            primed, ready = _prime_selection(items if len(items) <= 100 else items[offset:end], deadline, exclusions)
        else:
            primed, population, ready = _prime_whole(deadline, exclusions)
            restarted = _warm_state.get("whole", {}).get("restarted", False)
            if items is None and population != total:
                if offset:
                    raise IDAError("Function list changed during priming. Restart at offset=0.")
                total = population
                end = min(total, count)
                page_key = (*page_key[:4], total, *page_key[5:])
        if not ready:
            timed_out, end = True, offset
    baseline, scope, compared, history_note = {}, None, 0, {}
    if not use_cache and offset < end:
        try:
            from ..scan_history import database_key, exchange
            scope = database_key(selection, _rules_version())
            addresses = []
            for index in range(offset, end):
                try:
                    if items and hasattr(ida_funcs, "get_func_start"):
                        start = ida_funcs.get_func_start(parse_address(items[index]))
                    elif not items and hasattr(ida_funcs, "get_func_ea_by_num"):
                        start = ida_funcs.get_func_ea_by_num(index)
                    else:
                        candidate = (ida_funcs.get_func(parse_address(items[index])) if items
                                     else ida_funcs.getn_func(index))
                        if not candidate:
                            continue
                        start = candidate.start_ea
                    if start != BAD:
                        addresses.append(hex(start))
                except (CancelledError, IDASyncError):
                    raise
                except Exception:
                    continue  # Report invalid selectors in the scan below.
            baseline = exchange(scope, addresses)
        except (CancelledError, IDASyncError):
            raise
        except Exception as exc:
            scope = None
            history_note["history_warning"] = "Could not read persistent scan history: " + type(exc).__name__
    for i in range(offset, end):
        if time.monotonic() >= deadline:
            timed_out = True
            end = i
            break
        addr = items[i] if items else None
        try:
            func = (
                ida_funcs.get_func(parse_address(addr))
                if items
                else ida_funcs.getn_func(i)
            )
            if not func:
                raise ValueError("No function at this address")
            addr = hex(func.start_ea)
            if func.start_ea in exclusions:
                skipped += 1
                errors.append({"addr": addr, "error": exclusions[func.start_ea]})
                continue
            operation_progress(addr, offset=i, total=total, phase="inspect", pass_number=1)
            scan = Inspection(func, selected, visible_remnants)
            if include_local_ids:
                scan.include_local_ids = True
            failure = scan.inspect(use_cache=use_cache)
            if trace_warnings:
                passes = [native_warnings(scan)]
            digest = None
            changed = inconsistent = row_change = False
            raw = fingerprint(list(scan.rows.values()))
            if getattr(scan, "cf", None):
                digest = _ctree_digest(scan.cf)
            # Findings based on names or IDB metadata need no ctree.
            history = _warm_state.get("digests", {})
            changed = not use_cache and digest is not None and history.get(addr, digest) != digest
            prior = _warm_state.get(bucket, {}).get(addr)
            row_change = bool(not use_cache and prior and prior[0] == selection and prior[1] != raw)
            if addr in baseline:
                prior_tree, prior_raw = baseline[addr]
                changed |= digest is not None and prior_tree is not None and prior_tree != digest
                row_change |= prior_raw != raw
            first_view = addr not in baseline and (not prior or prior[0] != selection)
            if verify_stability or changed or row_change or (
                    not use_cache and verify_stability is None and (first_view or failure)):
                if time.monotonic() >= deadline:
                    timed_out, end = True, i
                    break
                operation_progress(addr, phase="inspect", pass_number=2)
                repeat = Inspection(func, selected, visible_remnants)
                if include_local_ids:
                    repeat.include_local_ids = True
                repeated_failure = repeat.inspect(use_cache=False)
                if trace_warnings:
                    passes.append(native_warnings(repeat))
                second = _ctree_digest(repeat.cf) if getattr(repeat, "cf", None) else None
                second_raw = fingerprint(list(repeat.rows.values()))
                inconsistent = second != digest or second_raw != raw or failure != repeated_failure
                if failure and repeated_failure and failure != repeated_failure:
                    failure = f"First inspection: {failure}. Repeat: {repeated_failure}"
                else:
                    failure = failure or repeated_failure
                digest, scan, raw = second, repeat, second_raw
            if getattr(scan, "cf", None) and reviews.records:
                from .api_reviews import _bind_ctree
                _bind_ctree(reviews.cache, func.start_ea, scan.cf)
            # A timeout resumes at this function. Do not publish a prefix of
            # its rows, ctree or review counts that would be counted twice.
            pending = []
            omitted = reviews.omitted
            legacy = getattr(reviews, "legacy_reopened", 0)
            unverified = getattr(reviews, "legacy_unverified", 0)
            unreviewed = getattr(reviews, "unreviewed_by_rule", {}).copy()
            try:
                for row in scan.rows.values():
                    if deduplicate_globals and row["rule"] == "global_name":
                        obj = int(row["global_ea"], 0)
                        if _data_segment(ida_segment.getseg(obj)) and ida_bytes.is_data(ida_bytes.get_flags(obj)):
                            continue
                    if reviews.visible(row):
                        pending.append(row)
            except Exception:
                reviews.omitted, reviews.legacy_reopened, reviews.unreviewed_by_rule = omitted, legacy, unreviewed
                reviews.legacy_unverified = unverified
                raise
            finally:
                reviews.cache.pop(("cf", func.start_ea), None)
            if failure:
                errors.append({"addr": addr, "error": failure})
            if changed:
                changed_ctrees.append(addr)
            if row_change:
                changed_findings.append(addr)
            compared += int(addr in baseline)
            if trace_warnings:
                warning_trace.append({"addr": addr, "passes": passes})
            page_keys.append([addr, digest, raw, fingerprint(pending)])
            if observed.setdefault(addr, (digest, raw)) != (digest, raw):
                inconsistent = True
            if inconsistent and addr not in unstable:
                unstable.append(addr)
            if digest is not None:
                digests[addr] = digest
            if failure or inconsistent:
                rejected.add(addr)
                updates.pop(addr, None)
            if not use_cache and addr not in rejected:
                updates[addr] = (selection, raw)
            for row in pending:
                if row["rule"] == "local_name" and getattr(func, "flags", 0) & ida_funcs.FUNC_LIB:
                    library_locals[addr] += 1
                counts[row["rule"]] += 1
                findings.append(row)
                seen += 1
        except CancelledError:
            raise
        except IDASyncError as exc:
            timed_out = True
            end = i
            errors.append({"addr": addr, "error": str(exc)})
            break
        except Exception as exc:
            errors.append({"addr": addr, "error": str(exc)})
    errors.extend(review_errors())
    page_data = [selection, offset, end, total, page_keys, errors, unstable, library_locals]
    if trace_warnings:
        page_data.append(warning_trace)
    page_digest = fingerprint(page_data)
    if expected_page_digest and page_digest != expected_page_digest:
        raise IDAError("Function page changed. Restart this page at finding_offset=0.")
    if not (errors or unstable or timed_out):
        _check_finding_offset(finding_offset, seen)
    if updates:
        _warm_state.setdefault("digests", {}).update({ea: digests[ea] for ea in updates if ea in digests})
        _warm_state.setdefault(bucket, {}).update(updates)
        if scope is not None:
            try:
                exchange(scope, (), {ea: (digests.get(ea), raw) for ea, (_, raw) in updates.items()})
            except (CancelledError, IDASyncError):
                raise
            except Exception as exc:
                history_note["history_warning"] = "Could not persist scan history: " + type(exc).__name__
    result = {
        **history_note,
        "history_compared": compared,
        "page_digest": page_digest,
        "changed_findings": changed_findings,
        "reviewed_omitted": reviews.omitted,
        "legacy_reopened": getattr(reviews, "legacy_reopened", 0),
        "legacy_unverified": getattr(reviews, "legacy_unverified", 0),
        "rules_version": _rules_version(),
        "partial": bool(end < total or finding_offset + limit < seen or errors or unstable),
        **_continuation(finding_offset + limit, seen, end if end < total else None, "offset"),
        "ctree_digests": digests,
        "unstable_functions": unstable,
        **({"warning_trace": warning_trace} if trace_warnings else {}),
        "changed_ctrees": changed_ctrees,
        **({"primed_functions": primed} if primed is not None else {}),
        **({"priming_restarted": True} if restarted else {}),
        "unreviewed_by_rule": getattr(reviews, "unreviewed_by_rule", {}),
        "timed_out": timed_out,
        "cache_mode": "allowed" if use_cache else "fresh",
        "functions_total": total,
        "functions_scanned": max(0, end - offset - skipped),
        "functions_skipped": skipped,
        **({"library_local_names": dict(library_locals)} if library_locals else {}),
        "errors": errors,
        "counts": dict(counts),
        "findings": findings[finding_offset:finding_offset + limit],
        "findings_total": seen,
        "next_finding_offset": finding_offset + limit if finding_offset + limit < seen else None,
        "next_offset": end if end < total else None,
    }
    if seen > finding_offset + limit:
        _save_scan_page(reviewed_page_key(), result, findings)
    return present(result)


def _data_audit_rows(ea, rules):
    flags = ida_bytes.get_flags(ea)
    if ida_bytes.is_align(flags) and "alignment_content" in rules:
        from .api_coverage import alignment_evidence
        evidence = alignment_evidence(ea)
        if evidence:
            yield Finding(rule="alignment_content",status="review",function=None,ea=hex(ea),global_ea=hex(ea),evidence=evidence)
        return
    if not ida_bytes.is_data(flags) or ida_bytes.is_align(flags):
        return
    name = ida_name.get_ea_name(ea)
    addr = hex(ea)
    if "item_size_mismatch" in rules:
        tif = _declared_type(ea)
        actual = ida_bytes.get_item_size(ea)
        size = tif.get_size()
        if 0 < size < BAD and actual != size and not tif.empty():
            yield Finding(rule="item_size_mismatch", status="review", function=None, ea=addr, global_ea=addr,
                          evidence=f"{tif} occupies {size} bytes, item spans {actual}. Check split data and xrefs.")
    if ("global_auto_name" in rules and name and (AUTO_DATA.fullmatch(name) or ida_bytes.has_dummy_name(flags))
            and not enclosing_named_aggregate(ea)):
        ref = next(iter(idautils.DataRefsTo(ea)), None)
        if ref is not None:
            kind = "literal" if ida_bytes.is_strlit(flags) else "object"
            yield Finding(rule="global_auto_name", status="review", function=None, ea=addr, global_ea=addr,
                          subject=name, evidence=f"Generated {kind} name {name}, referenced from {hex(ref)}")


def _hidden_windows(start):
    seg = ida_segment.getseg(start) or ida_segment.get_next_seg(start)
    while seg:
        if seg.perm & ida_segment.SEGPERM_EXEC or (not seg.perm and seg.type == ida_segment.SEG_CODE):
            for ea in range(max(start, seg.start_ea), seg.end_ea, 1024):
                yield ea, min(ea + 1024, seg.end_ea)
        seg = ida_segment.get_next_seg(seg.start_ea)


def _runtime_end_padding(ea, flags, *, minimum=3):
    """Distinguish a PE runtime record's exclusive end from an entry xref."""
    if (ida_ida.inf_get_procname() != "metapc" or not ida_ida.inf_is_64bit()
            or ida_ida.inf_get_filetype() != ida_ida.f_PE
            or not (ida_bytes.is_align(flags) or ida_bytes.is_data(flags))
            or ida_bytes.has_user_name(flags) or ida_nalt.has_ti(ea)):
        return False
    size = ida_bytes.get_item_size(ea)
    if not minimum <= size <= 64:
        return False
    raw = ida_bytes.get_bytes(ea, size)
    if not raw or len(raw) != size:
        return False
    tail = raw.lstrip(bytes([0xCC]))
    if tail and (not ida_bytes.is_align(flags) or len(tail) == size
                 or tail != bytes.fromhex("66 66 0f 1f 84 00 00 00 00 00")):
        return False
    refs = iter(idautils.XrefsTo(ea, 0))
    ref = next(refs, None)
    if (ref is None or ref.type != ida_xref.dr_O or ref.user
            or next(refs, None) is not None):
        return False
    src = ref.frm
    seg = ida_segment.getseg(src)
    if (not seg or ida_segment.get_segm_name(seg) != ".pdata"
            or ida_bytes.get_item_head(src) != src or ida_bytes.get_item_size(src) != 12
            or ida_bytes.is_code(ida_bytes.get_flags(src))):
        return False
    base = ida_nalt.get_imagebase()
    begin, stop, unwind = (ida_bytes.get_dword(src + off) for off in (0, 4, 8))
    if (not 0 < begin < stop or base + stop != ea or not unwind or unwind % 4
            or not ida_bytes.is_loaded(base + unwind)
            or not ida_bytes.is_code(ida_bytes.get_flags(base + begin))):
        return False
    func = ida_funcs.get_func(base + begin)
    return bool(func and func.end_ea == ea and not any(
        ida_bytes.has_xref(ida_bytes.get_flags(pos)) for pos in range(ea + 1, ea + size)
    ))


def _hidden_rows(start, end):
    # Decode only as evidence. Never call create_insn or mutate item boundaries.
    candidates = set()
    if ida_ida.inf_get_procname() == "metapc":
        buf = ida_bytes.get_bytes(start, min(end + 12, ida_segment.getseg(start).end_ea) - start)
        if buf:
            patterns = [rb"\x55(?:\x48)?(?:\x8b\xec|\x89\xe5)"]
            if ida_ida.inf_is_64bit():
                # Small leaf routines can omit the frame entirely. Require an
                # adjacent pointer store after a RIP-relative address load.
                patterns.append(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d].{4}[\x48-\x4f]\x89")
            for match in re.finditer(b"|".join(patterns), buf, re.DOTALL):
                if start + match.start() < end:
                    candidates.add(start + match.start())
    for ea in idautils.Heads(start, end):
        flags = ida_bytes.get_flags(ea)
        if (not ida_bytes.is_code(flags) and ida_bytes.has_xref(flags)
                and ea not in candidates and not _runtime_end_padding(ea, flags)):
            candidates.add(ea)
    from .api_coverage import leaf_entries
    for ea,stop in leaf_entries(start,end):
        if ea not in candidates:
            yield Finding(rule="hidden_function",status="review",function=None,ea=hex(ea),end_ea=hex(stop),
                          evidence="Unowned executable bytes at a candidate entry decode to a bounded return")
    for ea in sorted(candidates):
        if ida_funcs.get_fchunk(ea) or ida_bytes.is_code(ida_bytes.get_flags(ea)):
            continue
        pos = ea
        for _ in range(3):
            length = ida_ua.decode_insn(ida_ua.insn_t(), pos)
            if not length or ida_funcs.get_fchunk(pos):
                break
            pos += length
        else:
            yield Finding(rule="hidden_function", status="review", function=None, ea=hex(ea),
                          end_ea=hex(pos), evidence="Executable data or unknown bytes with an entry pattern or xref and three decodable instructions")


def _switch_table_status(ea, name):
    """Check IDA's jpt_<site> against RVA storage and distinct switch targets."""
    if not re.fullmatch(r"jpt_[0-9A-Fa-f]{1,16}", name):
        return None
    site = int(name[4:], 16)
    if (site >= BAD or ida_ida.inf_get_filetype() != ida_ida.f_PE
            or not ida_bytes.is_code(ida_bytes.get_flags(site))):
        return "unverified"
    info = ida_nalt.get_switch_info(site)
    if not info or info.jumps != ea:
        return "unverified"
    unsupported = (ida_nalt.SWI_CUSTOM | ida_nalt.SWI_SIGNED | ida_nalt.SWI_SUBTRACT
                   | ida_nalt.SWI_SELFREL | ida_nalt.SWI_JMPINSN | ida_nalt.SWI_DEF_IN_TBL)
    if (not info.flags & ida_nalt.SWI_ELBASE or info.flags & unsupported
            or info.get_shift() or info.get_jtable_element_size() != 4
            or info.elbase != ida_nalt.get_imagebase()):
        return "unverified"
    n = info.get_jtable_size()
    if not 1 <= n <= 4096 or ida_bytes.get_item_size(ea) != 4 * n:
        return "unverified"
    owner = ida_funcs.get_func(site)
    sources = set(idautils.DataRefsTo(ea))
    if not owner or not sources or any(
            not (func := ida_funcs.get_func(src)) or func.start_ea != owner.start_ea
            for src in sources):
        return "unverified"
    raw = ida_bytes.get_bytes(ea, 4 * n)
    if (not raw or len(raw) != 4 * n
            or not all(ida_bytes.is_loaded(p) for p in range(ea, ea + len(raw)))):
        return "unverified"
    targets = {info.elbase + int.from_bytes(raw[i:i+4], "little") for i in range(0, len(raw), 4)}
    refs = set(idautils.CodeRefsFrom(site, False))
    if targets != refs or not all(ida_bytes.is_code(ida_bytes.get_flags(p)) for p in refs):
        return "xref_mismatch"
    cases = ida_xref.calc_switch_cases(site, info)
    mapped = set(cases.targets) if cases else set()
    if not mapped or not mapped <= refs:
        return "case_mismatch"
    # A default branch may occur in the range check before the dispatch.
    extra = refs - mapped - {info.defjump}
    if info.flags & ida_nalt.SWI_INDIRECT:
        return "indirect_extra_targets" if extra else "indirect"
    return "case_mismatch" if extra else "direct"


def _audit_page(start, count, offset, limit, reviews, rules, deduplicate_globals=False):
    hidden = rules == {"hidden_function"}
    windows = (_hidden_windows(start) if hidden else
               ((ea, ea + 1) for ea in idautils.Heads(start, ida_ida.inf_get_max_ea())))
    raw = rules == {"raw_code_pointer"}
    if raw:
        from .recovery_extended import pointer_windows, interior_pointers
        windows = pointer_windows(start)
    rows = []
    scanned = 0
    for ea, end in islice(windows, count):
        operation_progress(ea)
        scanned += 1
        found = interior_pointers(ea,end) if raw else _hidden_rows(ea, end) if hidden else _data_audit_rows(ea, rules)
        for row in found:
            if (deduplicate_globals and row["rule"] == "global_auto_name"
                    and _data_segment(ida_segment.getseg(ea))
                    and any(item["global_ea"] == hex(ea) for item in _global_rows_from_data_item(ea))):
                continue
            if reviews.visible(row):
                if row["rule"] == "global_auto_name":
                    status = _switch_table_status(ea, row["subject"])
                    if status:
                        row["switch_table"] = status
                rows.append(row)
    following = next(windows, None)
    cursor = hex(following[0]) if following else None
    coverage = (dict(code_spans_scanned=scanned, next_code_start=cursor) if hidden
                else dict(data_items_scanned=scanned, next_global_start=cursor))
    if raw:
        coverage = dict(code_spans_scanned=scanned,next_global_start=cursor)
    tables = Counter(row["switch_table"] for row in rows if "switch_table" in row)
    if tables:
        coverage["switch_table_counts"] = dict(tables)
    _check_finding_offset(offset, len(rows))
    return ScanPage(functions_total=0, functions_scanned=0, errors=[], next_offset=None,
                    rules_version=_rules_version(), partial=following is not None or offset + limit < len(rows),
                    findings=rows[offset:offset + limit], counts=dict(Counter(r["rule"] for r in rows)),
                    findings_total=len(rows), reviewed_omitted=reviews.omitted, legacy_reopened=reviews.legacy_reopened,
                    next_finding_offset=offset + limit if offset + limit < len(rows) else None, **coverage,
                    **_continuation(offset + limit, len(rows), cursor, "code_start" if hidden else "global_start"))


@tool
@idasync
@tool_timeout(120.0)
def recovery_stats(
    kinds: Annotated[str | list[str], KIND_HELP] = "all",
    addrs: Annotated[str | list[str], "Optional functions"] = "",
    offset: int = 0, count: int = 100, global_start: str = "", code_start: str = "",
    timeout_sec: Annotated[int, "IDA execution budget in seconds (1..900)"] = 120, use_cache: bool = False,
    whole: Annotated[bool, "Accumulate pages until completion or timeout. With all, include globals and unowned code. Set extended=false to omit the extra audit passes."] = False,
    extended: Annotated[bool, "Include audit, data_audit, hidden_function and raw_code_pointer in a whole database summary"] = True,
    resume: Annotated[dict | None, "Pass the entire previous resume object unchanged on the same IDB path and rules version. Cursor and totals are checked together."] = None,
    max_pages: Annotated[int, "Stop a whole scan after this many additional pages. Zero uses the time budget only."] = 0,
    skip_failed: Annotated[list[dict] | None, "Explicit previous errors with addr and error to skip. Skipped functions remain incomplete."] = None,
    examples: Annotated[int, "Maximum distinct evidence addresses per rule (0..100)"] = 0,
    strict_legacy: Annotated[bool,"Reopen legacy name reviews with unverified global dependencies. Keep this setting across continuations."] = True,
) -> dict:
    """Summarize recovery coverage. Unstable functions prevent completion and remain in resumed results. Default is one page. whole=true reports per-scope totals, examples and a continuation when incomplete. Function pages separate legacy_reopened from unreviewed_by_rule for expanded warning, call_signature and type_conflict checks. These are current counts, not a historical diff. Do not count reviewed findings as open defects."""
    if not 0 <= examples <= 100:
        raise IDAError("Expected examples in 0..100")
    if max_pages < 0 or (max_pages and not whole) or not 1 <= timeout_sec <= 900:
        raise IDAError("Expected timeout_sec 1..900 and nonnegative max_pages for whole scans")
    if whole:
        from .api_reviews import ReviewFilter
        with ReviewFilter.read_snapshot():
            return _whole_stats(kinds, addrs, count, timeout_sec, use_cache, examples, resume, offset, global_start, code_start, extended, max_pages, skip_failed, strict_legacy)
    if resume is not None:
        raise IDAError("Use resume with whole=true")
    result = decomp_scan.__wrapped__(kinds=kinds, addrs=addrs, offset=offset, count=count, limit=500 if examples else 1,
                                     global_start=global_start, code_start=code_start, timeout_sec=timeout_sec,
                                     use_cache=use_cache, skip_failed=skip_failed, strict_legacy=strict_legacy)
    if examples:
        collected = {}
        _collect_examples(collected, result, examples)
        result["examples"] = collected
    del result["findings"], result["next_finding_offset"]
    result.pop("ctree_digests", None)
    result.pop("coverage_warning", None)
    incomplete = bool(result["errors"] or result.get("timed_out") or result.get("unstable_functions"))
    result["partial"] = bool(incomplete or any(result.get(key) is not None
                             for key in ("next_offset", "next_code_start", "next_global_start")))
    result["categories"] = {name: sum(result["counts"].get(rule, 0) for rule in group)
                            for name, group in GROUPS.items() if set(group).intersection(result["counts"])}
    result["page_complete"] = not incomplete
    return result


def _collect_examples(dest, page, cap):
    for row in page["findings"]:
        addresses = dest.setdefault(row["rule"], [])
        addr = row.get("global_ea") or row.get("function") or row["ea"]
        if addr not in addresses and len(addresses) < cap:
            addresses.append(addr)


def _whole_stats(kinds, addrs, count, timeout, use_cache, cap, resume, offset, global_start, code_start, extended=True, max_pages=0, skip_failed=None, strict_legacy=True):
    import hashlib
    import json
    from ..scan_history import database_key
    if offset or global_start or code_start:
        raise IDAError("Use resume for a whole scan")
    scopes = [kinds]
    if kinds == "all" and not addrs:
        scopes.extend(["globals", "unowned_code"])
        if extended:
            scopes.extend(["audit", "data_audit", "hidden_function", "raw_code_pointer"])
    stamp = database_key([ida_funcs.get_func_qty(), scopes, addrs, use_cache, cap, strict_legacy],
                         _rules_version())

    def checksum(state):
        # Catch stale or mixed cursors, counts and exclusions before reading
        # another page. This is a consistency check on a client-held object.
        return hashlib.sha256(json.dumps(state, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    state = json.loads(json.dumps(resume or {}))
    if resume is not None:
        if not isinstance(state, dict) or state.get("selection") != stamp:
            raise IDAError("Selection or database changed. Restart the summary.")
        previous = state.pop("checksum", None)
        if previous != checksum(state):
            raise IDAError("Invalid continuation. Pass the entire resume object unchanged or restart the summary.")
    stage, cursor = state.get("stage", 0), state.get("cursor", {})
    coverage = state.get("coverage", [])
    pages = state.get("pages", 0)
    errors = state.get("errors", [])
    if (not isinstance(stage, int) or not isinstance(pages, int) or pages < 0 or not isinstance(errors,list)
            or not isinstance(coverage, list) or len(coverage) not in (stage,stage+1)
            or any(not isinstance(r,dict) or r.get("kinds") != scopes[i] or not isinstance(r.get("counts"),dict)
                   for i,r in enumerate(coverage) if i<len(scopes))):
        raise IDAError("Invalid accumulated summary")
    if not 0 <= stage < len(scopes) or not isinstance(cursor, dict) or set(cursor) - {"offset","global_start","code_start"}:
        raise IDAError("Invalid continuation")
    deadline = time.monotonic() + timeout * .88
    start_pages = pages
    excluded = state.get("skip_failed", [])
    for item in skip_failed or []:
        if item not in excluded:
            excluded.append(item)
    budget_hit = False
    while stage < len(scopes):
        scope = scopes[stage]
        record = {"kinds": scope, "counts": Counter(), "examples": {}, "reviewed_omitted": 0}
        if stage == len(coverage):
            coverage.append(record)
        else:
            record = coverage[stage]
            record["counts"] = Counter(record["counts"])
        while True:
            remaining = deadline - time.monotonic()
            if max_pages and pages - start_pages >= max_pages:
                budget_hit = True
                break
            if remaining <= 0:
                break
            try:
                page = decomp_scan.__wrapped__(kinds=scope, addrs=addrs, count=count, limit=500 if cap else 1,
                                               use_cache=use_cache, timeout_sec=remaining, skip_failed=excluded,
                                               deduplicate_globals=len(scopes)>1, strict_legacy=strict_legacy, **cursor)
            except IDASyncError as exc:
                errors.append({"cursor": cursor, "error": str(exc)})
                break
            pages += 1
            if cap:
                _collect_examples(record["examples"], page, cap)
            record["counts"].update(page["counts"])
            if page.get("history_warning"):
                record["history_warning"] = page["history_warning"]
            if "history_compared" in page:
                record["history_compared"] = record.get("history_compared", 0) + page["history_compared"]
            for key in ("changed_ctrees", "changed_findings", "unstable_functions"):
                if page.get(key):
                    record[key] = list(dict.fromkeys(record.get(key, []) + page[key]))
            if "rules_version" in page:
                record["rules_version"] = page["rules_version"]
                affected = record.setdefault("unreviewed_by_rule", {})
                for rule, n in page.get("unreviewed_by_rule", {}).items():
                    affected[rule] = affected.get(rule, 0) + n
            if page.get("switch_table_counts"):
                tables = record.setdefault("switch_table_counts", {})
                for status, n in page["switch_table_counts"].items():
                    tables[status] = tables.get(status, 0) + n
            record["reviewed_omitted"] += page.get("reviewed_omitted", 0)
            record["legacy_reopened"] = record.get("legacy_reopened", 0) + page.get("legacy_reopened", 0)
            for key in ("functions_scanned", "functions_skipped", "code_spans_scanned", "data_items_scanned", "legacy_unverified"):
                if key in page:
                    record[key] = record.get(key, 0) + page[key]
            if "data_items_scanned" not in page and "code_spans_scanned" not in page:
                record["functions_total"] = page["functions_total"]
            for error in page["errors"]:
                if error not in errors:
                    errors.append(error)
            following = {key: page["next_" + key] for key in ("offset", "global_start", "code_start")
                         if page.get("next_" + key) is not None}
            if not following:
                stage += 1
                cursor = {}
                break
            cursor = following
            if page.get("timed_out"):
                break
        if stage == scopes.index(scope) or time.monotonic() >= deadline:
            break
    continuation = dict(stage=stage, cursor=cursor, selection=stamp, coverage=coverage, pages=pages,
                        errors=errors, skip_failed=excluded) if stage < len(scopes) else None
    if continuation is not None:
        continuation["checksum"] = checksum(continuation)
    unstable = [ea for scope in coverage for ea in scope.get("unstable_functions", [])]
    changes = [ea for scope in coverage for ea in scope.get("changed_ctrees", [])]
    warnings = list(dict.fromkeys(r["history_warning"] for r in coverage if r.get("history_warning")))
    return dict(coverage=coverage, pages=pages, errors=errors, resume=continuation,
                history_compared=sum(r.get("history_compared", 0) for r in coverage),
                legacy_unverified=sum(r.get("legacy_unverified", 0) for r in coverage),
                **({"history_warning": " ".join(warnings)} if warnings else {}),
                unstable_functions=unstable, changed_ctrees=changes,
                changed_findings=[ea for scope in coverage for ea in scope.get("changed_findings", [])],
                complete=not errors and not unstable and continuation is None, timed_out=continuation is not None and not budget_hit, page_limit=budget_hit)
