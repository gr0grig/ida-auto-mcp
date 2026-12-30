"""Persist and verify instruction-level Hex-Rays annotations."""
from collections import Counter
from contextlib import contextmanager
from difflib import unified_diff
import hashlib
import json
import re
from typing import Annotated

import ida_bytes
import ida_funcs
import ida_ida
import ida_idaapi
import ida_hexrays as hx
import ida_typeinf
import ida_lines
import ida_ua

from . import compat
from .rpc import tool
from .sync import IDAError, idasync
from .utils import iter_function_entries, parse_address


def _instruction(addr):
    ea = parse_address(addr)
    if hasattr(ida_funcs, "get_func_start"):
        entry = ida_funcs.get_func_start(ea)
    else:
        func = ida_funcs.get_func(ea)
        entry = func.start_ea if func else ida_idaapi.BADADDR
    insn = ida_ua.insn_t()
    if entry == ida_idaapi.BADADDR or not ida_bytes.is_code(ida_bytes.get_flags(ea)) or not ida_ua.decode_insn(insn, ea):
        raise IDAError("Select the start of an instruction inside a function")
    return ea, entry, insn.get_canon_mnem()


def _fresh(entry):
    hx.mark_cfunc_dirty(entry)
    cf = hx.decompile(entry, None, hx.DECOMP_NO_CACHE)
    if not cf:
        raise IDAError("Could not decompile the containing function")
    cf.get_pseudocode()
    return cf


def _changes(before, after):
    lines = list(unified_diff(before.splitlines(), after.splitlines(), n=2, lineterm=""))
    return {"diff": "\n".join(lines[:100]), "diff_truncated": len(lines) > 100}


@contextmanager
def _user_calls(entry):
    calls = hx.udcall_map_new()
    try:
        hx.restore_user_defined_calls(calls, entry)
        yield calls
    finally:
        hx.udcall_map_free(calls)


def _undefined_reads(cf):
    from .api_decomp_scan import Inspection

    scan = Inspection(ida_funcs.get_func(cf.entry_ea), {"uninitialized_local"}, set())
    failure = scan.inspect(cf)
    if failure:
        raise IDAError(failure)
    return {(row["ea"], row["evidence"]): row for row in scan.rows.values()}


def _ymm_overlaps(cf):
    if ida_ida.inf_get_procname() != "metapc":
        return {}
    from .api_decomp_scan import _address

    locals_ = cf.get_lvars()
    offsets = {}
    for item in cf.treeitems:
        if item.op != hx.cot_ptr:
            continue
        expr = item.cexpr
        if expr.type.get_size() != 32 or expr.x.op != hx.cot_cast:
            continue
        location = _address(expr.x)
        if not location or location[0][0] != "local":
            continue
        (_, index), offset, by_ref = location
        var = locals_[index]
        if not var.is_reg_var():
            continue
        if var.width >= 48 and var.type().is_array() and var.type().get_array_element().get_size() == 1:
            offsets.setdefault(index, set()).add(offset)
        elif by_ref and var.is_overlapped_var and 0 < var.width < 32:
            # Early Hex-Rays can anchor both 32-byte loads at a scalar in
            # xmm1. Require both views, with offsets scaled by _address().
            offsets.setdefault(index, set()).add(offset)
        elif by_ref and var.width == 32 and var.is_overlapped_var and abs(offset) == 16:
            # Hex-Rays can anchor the same overlap at the upper vector,
            # rendering the lower one as *(__m256i *)((char *)&v - 16).
            offsets.setdefault(index, set()).update((0, offset))
    overlaps = {}
    for index, views in offsets.items():
        var = locals_[index]
        origin = min(0, min(views))
        if var.get_reg1() + origin < 0:
            continue
        reg = hx.get_mreg_name(var.get_reg1() + origin, 16)
        if not reg or not reg.startswith("xmm"):
            continue
        for offset in sorted(views):
            if offset + 16 in views:
                start = offset - origin
                overlaps[reg, start] = {
                    "local": var.name, "register": reg, "width": 32,
                    "byte_offsets": [start, start + 16],
                }
    return overlaps


def _intrinsic_at(calls, ea):
    it = hx.udcall_map_find(calls, ea)
    if it == hx.udcall_map_end(calls):
        return None
    call = hx.udcall_map_second(it)
    return {"name": call.name, "type": str(call.tif)}


def _helper_calls(cf, name):
    return [item for item in cf.treeitems if item.op == hx.cot_call
            and item.cexpr.x.op == hx.cot_helper and item.cexpr.x.helper == name]


def _rendered_intrinsic(cf, ea, name):
    calls = _helper_calls(cf, name)
    for item in calls:
        if item.ea == ea:
            return item
    # A branch can absorb the helper into its condition. Require a unique
    # call and an IDA mapping from the annotated site to its statement.
    if len(calls) != 1:
        return None
    address_map = cf.get_eamap()
    if ea not in address_map.keys():
        return None
    item = calls[0]
    while item and item.is_expr():
        item = cf.body.find_parent_of(item)
    if item and any(stmt.index == item.index for stmt in address_map[ea]):
        return calls[0]
    return None


@tool
@idasync
def set_instruction_intrinsic(
    addr: Annotated[str, "Exact instruction address"],
    declaration: Annotated[str, "Hex-Rays call declaration with a name, input and result register locations"] = "",
    action: Annotated[str, "inspect, preview, apply or clear"] = "inspect",
    function_addr: Annotated[str, "Optional function entry whose pseudocode contains the instruction"] = "",
    compact: Annotated[bool, "Skip the pseudocode diff only. Keep call expressions, mapping verification and all preview diagnostics."] = False,
) -> dict:
    """Model one machine instruction as a user-defined call in pseudocode. For example, use unsigned __int64 __usercall __spoils<> _xgetbv@<edx:eax>(unsigned index@<ecx>);. A scattered return can describe CPUID's four output registers. For x86 FXAM use unsigned short __usercall __spoils<> x87_examine_status@<fpstat>(long double value@<st0>); the pseudocode register comment spells fpstat as fps. Edits return call_before and call_after for the helper expressions present at the selected site, including when the diff is truncated. Preview returns a pseudocode diff, reports introduced_reads and resolved_reads when uninitialized_local findings change, and restores the prior annotation. Preview also reports introduced_ymm_overlaps and resolved_ymm_overlaps for 32-byte views spaced 16 bytes apart in one x86 register-backed local. For a unique helper folded into a mapped statement, pseudocode_ea gives its rendered address. Editing the existing helper can reuse its verified rendered address. For a shared tail, shared_owners lists the function entries and default_owner identifies IDA's default. Use function_addr to inspect or edit one owner's mapping. Apply and clear verify the saved mapping and fresh decompilation. Use idb_save to persist edits to disk."""
    ea, default_entry, mnemonic = _instruction(addr)
    entry = default_entry
    if function_addr:
        entry = parse_address(function_addr)
        func = ida_funcs.get_func(entry)
        if not func or func.start_ea != entry:
            raise IDAError("function_addr must identify a function entry")
        if not compat.function_contains(func, ea) and ea not in _fresh(entry).get_eamap().keys():
            raise IDAError("Instruction is outside this function and its decompiled address map")
    if action not in ("inspect", "preview", "apply", "clear"):
        raise IDAError("Expected inspect, preview, apply or clear")
    result = {"addr": hex(ea), "function": hex(entry), "instruction": mnemonic}
    owners = sorted(iter_function_entries(ea))
    if len(owners) > 1:
        result["shared_owners"] = [hex(owner) for owner in owners]
        result["default_owner"] = hex(default_entry)
    with _user_calls(entry) as original:
        previous = _intrinsic_at(original, ea)
        result["previous"] = previous
        if action == "inspect":
            return dict(result, current=previous)
        replacement = None
        expected = None
        if action != "clear":
            replacement = hx.udcall_t()
            if not declaration.strip() or not hx.parse_user_call(replacement, declaration, True):
                raise IDAError("Invalid Hex-Rays intrinsic declaration")
            expected = {"name": replacement.name, "type": str(replacement.tif)}
        if previous == expected:
            return dict(result, current=previous, changed=False,
                        **({} if compact else dict(diff="", diff_truncated=False)))
        prior = _fresh(entry)
        before = None if compact else str(prior)
        previously_visible = bool(expected and _helper_calls(prior, expected["name"]))
        prior_call = _rendered_intrinsic(prior, ea, previous["name"]) if previous else None
        prior_site = None
        if prior_call:
            result["call_before"] = compat.pseudocode_text(prior_call.cexpr.print1(prior))
            if expected and previous["name"] == expected["name"]:
                prior_site = prior_call.ea
        if action == "preview":
            previous_reads = _undefined_reads(prior)
            prior_overlaps = _ymm_overlaps(prior)
        keep = False
        with _user_calls(entry) as edited:
            it = hx.udcall_map_find(edited, ea)
            if it != hx.udcall_map_end(edited):
                hx.udcall_map_erase(edited, it)
            if replacement is not None:
                hx.udcall_map_insert(edited, ea, replacement)
            try:
                hx.save_user_defined_calls(entry, edited)
                after = _fresh(entry)
                with _user_calls(entry) as verified:
                    if _intrinsic_at(verified, ea) != expected:
                        raise IDAError("Hex-Rays did not save the requested mapping")
                if expected:
                    rendered_call = _rendered_intrinsic(after, ea, expected["name"])
                    rendered_ea = rendered_call.ea if rendered_call else None
                    if rendered_ea is None or (rendered_ea != ea and previously_visible and rendered_ea != prior_site):
                        raise IDAError("The intrinsic call is absent from fresh pseudocode at this instruction")
                    if rendered_ea != ea:
                        result["pseudocode_ea"] = hex(rendered_ea)
                    result["call_after"] = compat.pseudocode_text(rendered_call.cexpr.print1(after))
                if not compact:
                    result.update(_changes(before, str(after)))
                if action == "preview":
                    reads = _undefined_reads(after)
                    overlaps = _ymm_overlaps(after)
                    for label, current, other in (
                        ("introduced_reads", reads, previous_reads),
                        ("resolved_reads", previous_reads, reads),
                        ("introduced_ymm_overlaps", overlaps, prior_overlaps),
                        ("resolved_ymm_overlaps", prior_overlaps, overlaps),
                    ):
                        delta = [row for key, row in current.items() if key not in other]
                        if delta:
                            result[label] = delta
                keep = action != "preview"
                return dict(result, current=expected if keep else previous, proposed=expected, changed=keep)
            finally:
                if not keep:
                    hx.save_user_defined_calls(entry, original)
                    hx.mark_cfunc_dirty(entry)


def _switch_cases(switch, enum_type=None, member_values=None):
    rows = []
    number = hx.cnumber_t()
    number.nf = switch.mvnf.nf
    # Hex-Rays stores signed case constants in 64-bit slots, even for
    # unsigned 32-bit selectors. Preserve the raw case key for matching.
    width = switch.expr.type.get_size()
    mask = (1 << (width * 8)) - 1 if width in (1, 2, 4, 8) else -1
    if member_values is None:
        member_values = {}
    for case in switch.cases:
        target = hex(case.ea) if case.ea != ida_idaapi.BADADDR else None
        if not len(case.values):
            rows.append({"label": "default", "target": target})
        for value in case.values:
            number._value = value
            label = ida_lines.tag_remove(number._print(switch.expr.type))
            row = {"value": hex(value), "label": label, "target": target}
            if enum_type is not None:
                residual = value & mask
                for part in label.split("|"):
                    name = part.strip().split("::")[-1]
                    if name.isidentifier():
                        if name not in member_values:
                            idx, member = compat.SDK.enum_member(enum_type, name)
                            member_values[name] = member.value if idx >= 0 else None
                        bits = member_values[name]
                        if bits is not None:
                            residual &= ~bits
                row["residual_bits"] = hex(residual)
            rows.append(row)
    return rows


@tool
@idasync
def preview_switch_enum(
    addr: Annotated[str, "Exact switch instruction address. Omit with items."] = "",
    enum_name: Annotated[str, "Named IDB enum. Omit with items."] = "",
    compact: Annotated[bool, "Return columns and rows sharing verified case values and targets"] = False,
    items: Annotated[list[dict] | None, "1..64 distinct {addr, enum_name} switches in one function. Returns results in input order."] = None,
    changes_only: Annotated[bool, "With compact=true omit unchanged numeric-case labels after verification. Keep explicit defaults and report omitted_unchanged."] = False,
    timeout_sec: Annotated[int, "IDA execution budget in seconds (1..900)."] = 120,
    include_digest: Annotated[bool, "Return preview_digest covering all ordered switches, original and proposed labels, values, targets and residual bits."] = False,
) -> dict:
    """Preview switch labels and targets including defaults. selector_range identifies byte indices outside the recorded jump table. residual_bits are the value bits not accounted for by displayed enum members. Restore all original number formats before returning. Use items to share two fresh decompilations across switches in one function."""
    return _switch_enum(addr, enum_name, False, compact, items, changes_only, include_digest=include_digest)


@tool
@idasync
def apply_switch_enum(
    addr: Annotated[str, "Exact switch instruction address. Omit with items."] = "",
    enum_name: Annotated[str, "Named IDB enum. Omit with items."] = "",
    compact: Annotated[bool, "Return columns and rows sharing verified case values and targets"] = False,
    items: Annotated[list[dict] | None, "1..64 distinct {addr, enum_name} switches in one function. Returns results in input order."] = None,
    changes_only: Annotated[bool, "With compact=true omit unchanged numeric-case labels after verification. Keep explicit defaults and report omitted_unchanged."] = False,
    timeout_sec: Annotated[int, "IDA execution budget in seconds (1..900)."] = 120,
    expected_digest: Annotated[str | None, "Use preview_digest from preview_switch_enum. Restore original formats on a mismatch. On success return verified counts instead of repeated cases."] = None,
    require_exact: Annotated[bool, "Require a single matching enum member per non-default case at selector width. Reject composites, numeric labels, aliased keys and indexed selector range conflicts. Restore the whole batch on failure."] = False,
) -> dict:
    """Apply reviewed enum formats at exact switch addresses. Verify every case value and target. Use items for one atomic function edit with two fresh decompilations. Restore all original formats on failure."""
    return _switch_enum(addr, enum_name, True, compact, items, changes_only, expected_digest=expected_digest, require_exact=require_exact)


def _switches(cf, addresses):
    found = {}
    available = {}
    for item in cf.treeitems:
        if item.op != hx.cit_switch:
            continue
        ea = item.ea
        if ea in addresses:
            if ea in found:
                raise IDAError(f"Multiple switch statements share {ea:#x}. Select a unique switch address.")
            found[ea] = item.cinsn.cswitch
        elif ea != ida_idaapi.BADADDR:
            available[ea] = ea not in available
    if len(found) != len(addresses):
        missing = [ea for ea in addresses if ea not in found]
        choices = [ea for ea, unique in available.items() if unique]
        def display(values):
            return ", ".join(map(hex, values[:8])) + (", ..." if len(values) > 8 else "")
        raise IDAError(f"No pseudocode switch at {display(missing)}. "
                       f"Other unique switch addresses in this function: {display(choices) or 'none'}")
    return found


def _switch_enum(addr, enum_name, apply, compact=False, items=None, changes_only=False, *,
                 include_digest=False, expected_digest=None, require_exact=False):
    if expected_digest is not None and (
        not isinstance(expected_digest, str) or not re.fullmatch("[0-9a-f]{64}", expected_digest)
    ):
        raise IDAError("Expected a lowercase SHA-256 preview_digest")
    if changes_only and not compact:
        raise IDAError("changes_only requires compact=true")
    if items is None:
        requests = [{"addr": addr, "enum_name": enum_name}]
    elif addr or enum_name or not isinstance(items, list) or not 1 <= len(items) <= 64:
        raise IDAError("Use items alone with 1..64 switch entries")
    else:
        requests = items
    entry = None
    plan = {}
    enums = {}
    for i, request in enumerate(requests):
        if (not isinstance(request, dict) or set(request) != {"addr", "enum_name"}
                or not all(isinstance(v, str) and v.strip() for v in request.values())):
            raise IDAError(f"Expected addr and enum_name strings in item {i}")
        ea, owner, _ = _instruction(request["addr"])
        if ea in plan:
            raise IDAError(f"Duplicate switch at {ea:#x} in item {i}")
        if entry is not None and owner != entry:
            raise IDAError(f"All switches must belong to one function. Item {i} at {ea:#x} belongs to {owner:#x}, expected {entry:#x}")
        entry = owner
        name = request["enum_name"]
        if name not in enums:
            enum_type = ida_typeinf.tinfo_t()
            if not enum_type.get_named_type(name) or not enum_type.is_enum():
                raise IDAError(f"Unknown enum in item {i} at {ea:#x}")
            # Only unmasked member bits are shared. Each selector has its own width.
            enums[name] = (enum_type, {})
        plan[ea] = name

    cf = _fresh(entry)
    switches = _switches(cf, plan)
    before = {ea: _switch_cases(sw) for ea, sw in switches.items()}
    # A complete enum can name invalid jump slots. Check the original tree
    # before even staging formats, including later switches in the batch.
    from .api_decomp_scan import _bare, _indexed_switch_gap
    gaps = {}
    for ea, sw in switches.items():
        selector = _bare(sw.expr)
        if selector.op != hx.cot_idx:
            continue
        values = sorted({int(row["value"], 16) for row in before[ea] if "value" in row})
        gap = _indexed_switch_gap(ea, selector, values)
        if gap:
            if require_exact:
                raise IDAError(f"Switch at {ea:#x}: {gap}")
            gaps[ea] = gap
    original = hx.restore_user_numforms(entry) or hx.user_numforms_t()
    keep = False
    try:
        for ea, name in plan.items():
            op = ord(switches[ea].mvnf.nf.opnum)
            key = hx.operand_locator_t(ea, op)
            nf = hx.number_format_t(op)
            nf.flags, nf.props = ida_bytes.enum_flag(), chr(hx.NF_FIXED | hx.NF_VALID)
            nf.type_name = name
            if key in cf.numforms:
                del cf.numforms[key]
            cf.numforms[key] = nf
        cf.save_user_numforms()
        after = _fresh(entry)
        proposed = _switches(after, plan)
        results = []
        verified = []
        for ea, name in plan.items():
            if proposed[ea].mvnf.nf.type_name != name:
                raise IDAError(f"Hex-Rays did not display the requested switch enum at {ea:#x}")
            cases = _switch_cases(proposed[ea], *enums[name])
            results.append(_switch_result(ea, name, before[ea], cases, compact,
                                          width=proposed[ea].expr.type.get_size(),
                                          summary_only=bool(expected_digest), changes_only=changes_only))
            if ea in gaps:
                results[-1]["selector_range"] = gaps[ea]
            if require_exact:
                _require_exact_cases(ea, cases, proposed[ea].expr.type.get_size(), enums[name][1],
                                     results[-1].get("case_aliases"))
            if include_digest or expected_digest:
                verified.append((ea, name, before[ea], cases))
        if verified:
            # Hash the complete plan before any presentation-only filtering.
            digest = hashlib.sha256(json.dumps(verified, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            if expected_digest:
                if digest != expected_digest:
                    raise IDAError("Switch preview changed. Preview again before applying.")
                summary = dict(applied=True, preview_digest=digest, switches=len(verified),
                               cases=sum(len(new) for _, _, _, new in verified),
                               changed=sum(a["label"] != b["label"] for _, _, old, new in verified
                                           for a, b in zip(old, new)))
                warnings = {row["addr"]: row["case_aliases"] for row in results if "case_aliases" in row}
                if warnings:
                    summary["case_aliases"] = warnings
                if gaps:
                    summary["selector_range"] = {hex(site): message for site, message in gaps.items()}
                keep = apply
                return summary
        result = results[0] if items is None else {"results": results}
        if include_digest:
            result["preview_digest"] = digest
        keep = apply
        return result
    finally:
        if not keep:
            hx.save_user_numforms(entry, original)
            hx.mark_cfunc_dirty(entry)


def _require_exact_cases(ea, cases, width, members, aliases):
    if width not in (1, 2, 4, 8) or aliases:
        raise IDAError(f"Unknown selector width or aliased case keys at {ea:#x}")
    mask = (1 << (width * 8)) - 1
    bad = []
    for row in cases:
        if "value" not in row:
            continue
        parts = row["label"].strip().split("::")
        member = members.get(parts[-1])
        if (not all(part.isidentifier() for part in parts) or member is None
                or member & mask != int(row["value"], 16) & mask):
            bad.append(row["value"])
    if bad:
        raise IDAError(f"Expected exact enum labels at {ea:#x}. Unmatched cases ({len(bad)}): "
                       + ", ".join(bad[:16]) + (" ..." if len(bad) > 16 else ""))


def _switch_result(ea, enum_name, before, cases, compact, *, width=None, summary_only=False,
                   changes_only=False):
    if len(cases) != len(before):
        raise IDAError("Switch case destinations changed")
    result = {"addr": hex(ea), "enum_name": enum_name}
    # Validate raw labels before filtering, including default and targetless
    # entries. Signed extensions can collapse to one selector-width value.
    digits = width * 2 + 2 if width in (1, 2, 4) else 0
    check_aliases = False
    for old, new in zip(before, cases):
        value = new.get("value")
        if value != old.get("value") or old["target"] != new["target"]:
            raise IDAError("Switch case destinations changed")
        if digits and value and (len(value) > digits or value.startswith("-")):
            check_aliases = True
    if check_aliases:
        from .api_decomp_scan import _switch_values
        raw = sorted({int(row["value"], 16) for row in cases if "value" in row})
        _, warning = _switch_values(raw, width)
        if warning:
            result["case_aliases"] = warning
    if summary_only:
        return result
    # A combination of unrelated members can cover all bits. Report
    # rendered expressions separately from the numerical residual, even
    # for zero and when changes_only will hide unchanged numeric labels.
    expressions = sum(1 for row in cases if "value" in row and "|" in row["label"])
    numeric = sum(1 for row in cases if "value" in row and "|" not in row["label"]
                  and not row["label"].strip().split("::")[-1].isidentifier())
    if expressions or numeric:
        result["label_counts"] = dict(composite=expressions, numeric_or_other=numeric)
    if compact:
        result["columns"] = ["value", "target", "before", "label", "residual_bits"]
        result["rows"] = [
            [new.get("value"), new["target"], old["label"], new["label"], new.get("residual_bits")]
            for old, new in zip(before, cases)
            if not changes_only or new.get("value") is None or old["label"] != new["label"]
        ]
        if changes_only:
            result["omitted_unchanged"] = len(cases) - len(result["rows"])
    else:
        result.update(before=before, cases=cases)
    return result


def _literals(cf, ea, operand):
    return _literal_sites(cf, [ea], operand)[ea]


def _literal_sites(cf, sites, operand):
    indices = {ea: [] for ea in sites}
    for item in cf.treeitems:
        if item.op == hx.cot_num and item.ea in indices:
            indices[item.ea].append(item.index)
    return {ea: _render_literals(cf, positions, operand) for ea, positions in indices.items()}


def _render_literals(cf, positions, operand):
    result = []
    items = []
    for index in positions:
        expr = cf.treeitems[index].cexpr
        number = expr.n
        op = ord(number.nf.opnum)
        if operand < 0 or operand == op:
            items.append(index)
            result.append({"operand": op, "value": hex(expr.numval()),
                           "label": ida_lines.tag_remove(number._print(expr.type))})
    uses = Counter(row["operand"] for row in result)
    for row, index in zip(result, items):
        parent = cf.body.find_parent_of(cf.treeitems[index])
        rendered = None
        while parent is not None and parent.op == hx.cot_cast:
            rendered = cf.treeitems[parent.index].cexpr
            parent = cf.body.find_parent_of(parent)
        if rendered is not None:
            text = compat.pseudocode_text(rendered.print1(cf))
            if text != row["label"]:
                row["rendered_expression"] = text
        if uses[row["operand"]] < 2:
            continue
        child_index = rendered.index if rendered is not None else index
        while parent is not None:
            if parent.op >= hx.cit_empty:
                if parent.ea != ida_idaapi.BADADDR:
                    row["statement_addr"] = hex(parent.ea)
                break
            if parent.op == hx.cot_call and "call_argument_index" not in row:
                call = cf.treeitems[parent.index].cexpr
                for position, argument in enumerate(call.a):
                    if argument.index == child_index:
                        row["call_argument_index"] = position
                        if call.ea != ida_idaapi.BADADDR:
                            row["call_addr"] = hex(call.ea)
                        break
            if hx.cot_eq <= parent.op <= hx.cot_ult and "comparison" not in row:
                expr = cf.treeitems[parent.index].cexpr
                row["comparison"] = compat.pseudocode_text(expr.print1(cf))
            child_index = parent.index
            parent = cf.body.find_parent_of(parent)
    return result


def _saved_number_format(formats, key):
    if not formats or key not in formats:
        return None
    fmt = formats[key]
    return fmt.flags, fmt.props, fmt.serial, fmt.org_nbytes, fmt.type_name


def _shared_literal_labels(tif, member, values):
    names = [name.strip() for name in member.split(",")]
    if (tif.is_bitmask_enum() or not 2 <= len(names) <= 128 or len(names) != len(values)
            or not all(names) or len(set(names)) != len(names)):
        raise IDAError("Supply one distinct plain enum member per shared value")
    labels = {}
    for name in names:
        idx, edm = compat.SDK.enum_member(tif, name)
        if idx < 0 or not edm or edm.value not in values or edm.value in labels:
            raise IDAError("Shared enum members must cover all observed values exactly")
        if tif.get_edm_by_value(edm.value, ida_typeinf.DEFMASK64, 0)[0] != idx:
            raise IDAError("Shared operands require primary enum members")
        labels[edm.value] = name
    return labels


@tool
@idasync
def set_pseudocode_constant(
    addr: Annotated[str | list[str], "One instruction address. For inspect only, pass 1..128 distinct addresses in one function for a single fresh decompilation. Returns function and ordered results with addr and literals."],
    operand: Annotated[int, "Hex-Rays operand number; inspect lists available operands"] = -1,
    enum_name: Annotated[str, "Name of the IDB enum"] = "",
    member: Annotated[str, "Exact enum member, | separated bitmask, or comma-separated primary members covering all distinct literals of one shared operand"] = "",
    character: Annotated[bool, "Display a printable single-byte character instead of an enum"] = False,
    action: Annotated[str, "inspect, preview, apply or clear"] = "inspect",
) -> dict:
    """Name one pseudocode constant without changing its disassembly operand. Inspect returns values and labels at the instruction and rendered_expression when a surrounding cast prints differently. A hidden enum label fails verification. For multiple uses of one operand, including equal values, inspect reports the enclosing comparison, statement_addr, call_addr and zero-based call_argument_index where available. One number format applies to every use. Pass statement_addr to set_comments to annotate a comparison. Apply checks the enum value and the label in fresh pseudocode. Clear removes the saved pseudocode format. The changed flag reports changes to the saved format even when the displayed text stays the same. Preview shows the diff and restores the previous format."""
    if isinstance(addr, list):
        if action != "inspect" or not 1 <= len(addr) <= 128:
            raise IDAError("Address lists require inspect and 1..128 instructions")
        if any(not isinstance(value, str) or not value.strip() for value in addr):
            raise IDAError("Expected instruction address strings")
        sites = {}
        entry = None
        for index, value in enumerate(addr):
            ea, owner, _ = _instruction(value)
            if entry is None:
                entry = owner
            if owner != entry:
                raise IDAError(f"addr[{index}] {ea:#x} belongs to {owner:#x}, expected {entry:#x}. "
                               "Group addresses by function and inspect one function per request")
            if ea in sites:
                raise IDAError(f"addr[{index}] duplicates addr[{sites[ea]}] at {ea:#x}")
            sites[ea] = index
        rows = _literal_sites(_fresh(entry), sites, operand)
        return {"function": hex(entry), "results": [
            {"addr": hex(ea), "literals": rows[ea]} for ea in sites
        ]}
    ea, entry, _ = _instruction(addr)
    cf = _fresh(entry)
    before = _literals(cf, ea, operand)
    if action == "inspect":
        return {"addr": hex(ea), "function": hex(entry), "literals": before}
    if action not in ("preview", "apply", "clear") or operand < 0 or not before:
        raise IDAError("Select an existing operand and preview, apply or clear")
    original = hx.restore_user_numforms(entry) or hx.user_numforms_t()
    key = hx.operand_locator_t(ea, operand)
    shared = None
    if action == "clear":
        if key not in cf.numforms:
            return {"changed": False, "literals": before}
        del cf.numforms[key]
    elif character:
        values = {int(r["value"], 16) for r in before}
        if len(values) != 1 or not 32 <= next(iter(values)) <= 126 or member or enum_name:
            raise IDAError("Select one printable ASCII literal without enum fields")
        nf = hx.number_format_t(operand)
        nf.flags, nf.props = ida_bytes.char_flag(), chr(hx.NF_FIXED | hx.NF_VALID)
        if key in cf.numforms:
            del cf.numforms[key]
        cf.numforms[key] = nf
    else:
        tif = ida_typeinf.tinfo_t()
        if not tif.get_named_type(enum_name) or not tif.is_enum():
            raise IDAError("Unknown enum")
        if "," in member:
            shared = _shared_literal_labels(tif, member, {int(r["value"], 16) for r in before})
            serial = 0
        else:
            labels = [x.strip() for x in member.split("|")]
            if len(labels) > 1 and not tif.is_bitmask_enum():
                raise IDAError("Expected a bitmask enum")
            member_value = 0
            for label in labels:
                idx, edm = compat.SDK.enum_member(tif, label)
                if idx < 0 or not edm:
                    raise IDAError("Unknown enum member")
                member_value |= edm.value
            values = {int(row["value"], 16) for row in before}
            if len(values) > 1:
                labels = ", ".join(hex(v) for v in sorted(values))
                raise IDAError(
                    f"Hex-Rays shares operand {operand} at {ea:#x} across literals {labels}; "
                    "a saved number format would affect all of them. Inspect the enclosing statements for comment locations"
                )
            # IDA sign-extends negative enum members to 64 bits, even for a DWORD enum.
            widths = {
                item.cexpr.type.get_size()
                for item in cf.treeitems
                if item.op == hx.cot_num and item.ea == ea and ord(item.cexpr.n.nf.opnum) == operand
            }
            if widths == {tif.get_size()} and 0 < tif.get_size() < 8:
                mask = (1 << (8 * tif.get_size())) - 1
                member_value &= mask
                values = {value & mask for value in values}
            if member_value not in values:
                raise IDAError("The enum member value differs from the pseudocode literal")
            serial = (
                0
                if tif.is_bitmask_enum()
                else next(
                    (
                        i
                        for i in range(256)
                        if tif.get_edm_by_value(edm.value, ida_typeinf.DEFMASK64, i)[0] == idx
                    ),
                    None,
                )
            )
            if serial is None:
                raise IDAError("Could not resolve the enum member serial")
        nf = hx.number_format_t(operand)

        def inversion(item):
            parent = cf.body.find_parent_of(item)
            while parent and parent.op == hx.cot_cast:
                parent = cf.body.find_parent_of(parent)
            return (
                hx.NF_BITNOT
                if parent and parent.op == hx.cot_bnot
                else ord(item.cexpr.n.nf.props) & hx.NF_BITNOT
            )

        props = {
            inversion(item)
            for item in cf.treeitems
            if item.op == hx.cot_num and item.ea == ea and ord(item.cexpr.n.nf.opnum) == operand
        }
        if len(props) != 1:
            raise IDAError("Inconsistent inversion of shared operand")
        nf.flags, nf.props = ida_bytes.enum_flag(), chr(hx.NF_FIXED | hx.NF_VALID | props.pop())
        nf.type_name, nf.serial = enum_name, serial
        # IDAPython inserts into this map without replacing an existing entry.
        if key in cf.numforms:
            del cf.numforms[key]
        cf.numforms[key] = nf
    expected = _saved_number_format(cf.numforms, key)
    previous = _saved_number_format(original, key)
    listing = str(cf)
    keep = False
    try:
        cf.save_user_numforms()
        if _saved_number_format(hx.restore_user_numforms(entry), key) != expected:
            raise IDAError("Hex-Rays did not save the requested pseudocode number format")
        after = _fresh(entry)
        rows = _literals(after, ea, operand)
        if character and action != "clear" and (not rows or any("'" not in r["label"] for r in rows)):
            raise IDAError("Hex-Rays did not display the character")
        if action != "clear" and not character:
            if not rows or (shared and Counter(int(r["value"], 16) for r in rows) !=
                            Counter(int(r["value"], 16) for r in before)):
                raise IDAError("Pseudocode literal coverage changed")
            for row in rows:
                wanted = {shared[int(row["value"], 16)]} if shared else set(labels)
                if {x.strip().split("::")[-1] for x in row["label"].split("|")} != wanted:
                    raise IDAError("Requested label was not displayed at this operand")
                rendered = row.get("rendered_expression")
                if rendered is not None and not all(re.search(rf"(?<!\w){re.escape(x)}(?!\w)", rendered) for x in wanted):
                    raise IDAError(f"Hex-Rays renders {rendered!r} in the enclosing cast at {ea:#x}; "
                                   f"the requested label {member!r} is hidden")
        if action == "clear" and key in after.numforms:
            raise IDAError("Pseudocode format was not cleared")
        diff = _changes(listing, str(after))
        keep = action != "preview"
        return dict(diff, changed=keep and previous != expected, before=before, literals=rows)
    finally:
        if not keep:
            hx.save_user_numforms(entry, original)
            hx.mark_cfunc_dirty(entry)
