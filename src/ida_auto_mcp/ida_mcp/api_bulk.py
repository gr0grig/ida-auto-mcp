"""Read-only, paged evidence for recovery workflows."""

from collections import defaultdict
import hashlib
import json
import re
from typing import Annotated

import ida_auto
import ida_bytes
import ida_frame
import ida_funcs
import ida_ua
import ida_ida
import ida_nalt
import ida_segment
import ida_idaapi
import ida_typeinf as ti
import idautils
import idc
import ida_hexrays as hx
import ida_lines

from . import api_pseudocode, compat
from .api_decomp_scan import _children, _local_name_issue, _unnamed_global, _page_revision, _warm_state
from .rpc import tool
from .sync import CancelledError, IDAError, IDASyncError, idasync, operation_progress, scan_loop
from .utils import iter_function_entries, local_id, parse_address


def _digest(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _page(total, offset, count, maximum=100):
    if offset < 0 or (offset and offset >= total) or not 1 <= count <= maximum:
        raise IDAError(f"Expected valid offset and count 1..{maximum}")
    end = min(offset + count, total)
    return range(offset, end), end if end < total else None


def _entries(addrs):
    entries = [addrs] if isinstance(addrs, str) else list(addrs)
    if not entries or not all(entries):
        raise IDAError("Supply function entries")
    return entries


def _paired(entries, offset, count, project):
    indices, following = _page(len(entries), offset, count)
    rows, errors, changed, seen = {}, [], {}, set()
    if not ida_auto.auto_is_ok():
        raise IDAError("Call analysis_wait before reading evidence")
    for i in indices:
        address = entries[i]
        try:
            ea = parse_address(address, function_names=True)
            if getattr(ida_funcs.get_func(ea), "start_ea", None) != ea:
                raise IDAError("Expected a function entry")
            address = hex(ea)
            if address in seen:
                raise IDAError("Duplicate entry")
            seen.add(address)
            operation_progress(address, offset=i, total=len(entries))
            first = api_pseudocode._read(ea, project)
            second = api_pseudocode._read(ea, project)
            if first != second:
                changed[address] = [first, second]
            if "error" in first or "error" in second:
                failure = first if "error" in first else second
                errors.append(dict(addr=address, index=i, **failure))
            elif address not in changed:
                rows[address] = second
        except (CancelledError, IDASyncError):
            raise
        except Exception as exc:
            errors.append(dict(addr=address, index=i, error=str(exc)))
    if not ida_auto.auto_is_ok():
        raise IDAError("Analysis pending. Call analysis_wait and retry the page.")
    return dict(checked=len(rows), errors=errors, unstable_functions=changed, next_offset=following,
                partial=bool(errors or changed or following is not None)), rows


def _local_rows(check, cf, plain, all_locals, context_lines, include_placeholders=False):
    variables = {}
    protected = []
    by_name = defaultdict(list)
    for i, v in enumerate(cf.get_lvars()):
        check()
        placeholder = include_placeholders and _local_name_issue(v)
        if placeholder and (v.has_user_name or v.is_arg_var):
            protected.append(local_id(cf.entry_ea, v))
        if not all_locals and not placeholder and (v.has_user_name or v.is_arg_var or
                               not re.fullmatch(r"v\d+(?:_\d+)?|[ijk]|result|var_\w+|", v.name)):
            continue
        variables[i] = [local_id(cf.entry_ea, v), v.name, str(v.type()), [], [], [], []]
        if v.name:
            by_name[v.name].append(i)

    def render(expr):
        return ida_lines.tag_remove(expr.print1(cf))

    def references(root):
        todo = [root]
        found = set()
        while todo:
            check()
            node = todo.pop()
            if node.op == hx.cot_var:
                if node.v.idx in variables:
                    found.add(node.v.idx)
            elif node.op != hx.cot_call:
                todo.extend(_children(node))
        return found

    updates = (hx.cot_preinc, hx.cot_predec, hx.cot_postinc, hx.cot_postdec)
    for item in cf.treeitems:
        check()
        if not item.is_expr():
            continue
        expr = item.cexpr
        if (hx.cot_asg <= item.op <= hx.cot_asgumod or item.op in updates) and expr.x.op == hx.cot_var:
            row = variables.get(expr.x.v.idx)
            if row:
                row[3].append(render(expr.y if item.op == hx.cot_asg else expr))
        elif item.op == hx.cot_call:
            target = None
            for pos, arg in enumerate(expr.a):
                for i in references(arg):
                    if target is None:
                        target = render(expr.x)
                    variables[i][4].append([target, pos])
        elif item.op in (hx.cot_memptr, hx.cot_memref):
            refs = references(expr.x)
            if refs:
                text = render(expr)
                for i in refs:
                    variables[i][5].append([expr.m, text])
    lines = {}
    if context_lines:
        # Hex-Rays counts prototype and local declarations in hdrlines.
        # Spend a small context budget on actual uses, falling back to the
        # declaration only when a variable has no rendered body reference.
        header = min(len(plain), max(0, getattr(cf, "hdrlines", 0)))
        fallback = {}
        for n, line in enumerate(plain, 1):
            check()
            for word in set(re.findall(r"[\w$]+", line)):
                for idx in by_name.get(word, ()):
                    if n <= header:
                        fallback.setdefault(idx, n)
                        continue
                    slots = variables[idx][6]
                    if len(slots) < context_lines:
                        slots.append(n)
                        lines[str(n)] = line
        for idx, n in fallback.items():
            if not variables[idx][6]:
                variables[idx][6].append(n)
                lines[str(n)] = plain[n - 1]
    return dict(rows=list(variables.values()), lines=lines, **({"protected_ids": protected} if include_placeholders else {}))


def _prototype_name_audit(check, cf):
    """Check declared parameter names independently of lvar overrides."""
    ea = cf.entry_ea
    declared, args = ti.tinfo_t(), ti.func_type_data_t()
    result = dict(checked=0, mismatches=0, conflicts=[])
    if not ida_nalt.get_tinfo(declared, ea):
        return dict(result, status="absent")
    if not declared.is_func() or not declared.get_func_details(args):
        return dict(result, status="unreadable")
    positions = list(cf.argidx)
    variables = cf.get_lvars()
    if (len(positions) != len(args) or len(set(positions)) != len(positions)
            or any(not 0 <= i < len(variables) or not variables[i].is_arg_var for i in positions)):
        return dict(result, status="unbound", declared=len(args), visible=len(positions))
    for index, (arg, pos) in enumerate(zip(args, positions)):
        check()
        if not arg.name:
            continue
        result["checked"] += 1
        var = variables[pos]
        if var.name != arg.name:
            result["conflicts"].append(dict(index=index, local_id=local_id(ea, var),
                                            saved_name=arg.name, current_name=var.name))
    result["mismatches"] = len(result["conflicts"])
    return dict(result, status="checked")


def _saved_name_audit(check, cf):
    """Compare saved locators and visible names without assuming drift is an error."""
    ea = cf.entry_ea
    settings = hx.lvar_uservec_t()
    hx.restore_user_lvar_settings(settings, ea)
    by_id, by_name = defaultdict(list), defaultdict(list)
    for var in cf.get_lvars():
        check()
        key = local_id(ea, var)
        by_id[key].append(var.name)
        if var.name:
            by_name[var.name].append(key)
    checked, conflicts = 0, []
    for item in settings.lvvec:
        check()
        name = item.name
        if not name:
            continue
        checked += 1
        loc = item.ll
        if loc.is_stk_var() or loc.is_reg1() or loc.is_reg2():
            key = local_id(ea, loc)
        else:
            key = f"{ea:x}:{loc.defea:x}:{hx.print_vdloc(loc.location, max(1, item.size))}"
        current = by_id.get(key, [])
        owners = by_name.get(name, [])
        if current == [name] and owners == [key]:
            continue
        conflicts.append(dict(local_id=key, saved_name=name, current_names=current, visible_ids=owners))
    return dict(checked=checked, mismatches=len(conflicts), conflicts=conflicts)


@tool
@idasync
def local_evidence(
    addrs: Annotated[list[str] | str, "Entries or function names"],
    all_locals: Annotated[bool, "Include arguments and named locals. Default selects generated non-arguments."] = False,
    context_lines: Annotated[int, "First 0..10 body lines mentioning each name. Falls back to a header line for names without a body match. Text matches can be ambiguous."] = 2,
    offset: int = 0, count: int = 10, timeout_sec: int = 120,
    include_placeholders: Annotated[bool, "Include unnamed, aN/vN and bracketed names plus matching x86 register arguments like rcx0. protected_ids lists saved or argument placeholders for manual review."] = False,
    detail: Annotated[str, {"enum": ["full", "assignments", "bindings"]}, "For stable functions, full returns all columns, assignments returns the first four and bindings returns local_id, name and type. Short forms omit context lines."] = "full",
    include_code: Annotated[bool, "Return stable untagged pseudocode (LF), text_sha256 and tree_digest in each successful function."] = False,
    names: Annotated[list[str] | None, "1..128 distinct exact local names across selected functions. Includes named locals and arguments. Returns all matches and missing_names per stable function after both full passes."] = None,
    audit_saved_names: Annotated[bool, "Check saved_names (Hex-Rays locals) and prototype_names (declared arguments) separately on both passes, regardless of row filters. Inspect conflicts and prototype_names.status before using the counts."] = False,
) -> dict:
    """Collect assignment RHS, compound writes, calls [target,zero-based argument], fields [byte offset,expression]
    and one-based line references for local naming. Function warnings and colored spans are unfiltered.
    Two fresh passes compare all evidence. Inspect errors and unstable_functions. Follow next_offset."""
    if detail not in ("full", "assignments", "bindings"):
        raise IDAError("Expected detail full, assignments or bindings")
    if not 0 <= context_lines <= 10:
        raise IDAError("context_lines must be 0..10")
    selected = None
    if names is not None:
        if (not isinstance(names, list) or not 1 <= len(names) <= 128
                or any(not isinstance(n, str) or not n.strip() for n in names)
                or len(set(names)) != len(names)):
            raise IDAError("Expected 1..128 distinct nonempty local names")
        selected = set(names)

    def project(check, cf, plain):
        fields = _local_rows(check, cf, plain, all_locals or selected is not None, context_lines, include_placeholders)
        if audit_saved_names:
            fields["saved_names"] = _saved_name_audit(check, cf)
            fields["prototype_names"] = _prototype_name_audit(check, cf)
        if include_code:
            fields["code"] = "\n".join(plain)
        return fields
    page, observations = _paired(_entries(addrs), offset, count, project)
    functions = {}
    columns = ["local_id", "name", "type", "assignments", "calls", "fields", "lines"]
    if detail != "full":
        columns = columns[:3 if detail == "bindings" else 4]
    for address, obs in observations.items():
        fields = obs.pop("projection")
        if include_code:
            fields.update(text_sha256=obs["text"], tree_digest=obs["tree"])
        # Compare complete observations before reducing the wire response.
        if selected is not None:
            rows = fields["rows"] = [row for row in fields["rows"] if row[1] in selected]
            found = {row[1] for row in rows}
            fields["missing_names"] = [n for n in names if n not in found]
            if include_placeholders:
                ids = {row[0] for row in rows}
                fields["protected_ids"] = [key for key in fields["protected_ids"] if key in ids]
            if detail == "full":
                used = {str(line) for row in rows for line in row[6]}
                fields["lines"] = {k: v for k, v in fields["lines"].items() if k in used}
        if detail != "full":
            fields["rows"] = [row[:len(columns)] for row in fields["rows"]]
            fields.pop("lines")
        functions[address] = dict(fields, **{k: v for k, v in obs.items() if k not in ("text", "tree")})
    return dict(page, functions=functions, columns=columns)


def _stable_walk(walk, *args):
    if not ida_auto.auto_is_ok():
        raise IDAError("Call analysis_wait before reading the database")
    generation = ida_ida.inf_get_database_change_count()
    result = scan_loop(walk, *args)
    if generation != ida_ida.inf_get_database_change_count() or not ida_auto.auto_is_ok():
        raise IDAError("Database changed during inspection. Retry after analysis_wait.")
    return result


def _declaration(t, name):
    return ti.print_tinfo("", 0, 0, ti.PRTYPE_MULTI | ti.PRTYPE_TYPE | ti.PRTYPE_DEF,
                          t, name or "", "") or str(t)


def _records(check):
    rows = {}
    for ea, name in idautils.Names():
        check()
        rows["name", ea] = [name, ida_bytes.has_user_name(ida_bytes.get_flags(ea))]
    # A name or comment can live at an undefined byte, outside Heads().
    # Search mapped segments only, including the first byte in each segment.
    for start in idautils.Segments():
        stop = ida_segment.getseg(start).end_ea
        ea = start
        while ea != ida_idaapi.BADADDR and ea < stop:
            check()
            if ida_bytes.has_cmt(ida_bytes.get_flags(ea)):
                rows["comment", ea] = [idc.get_cmt(ea, 0), idc.get_cmt(ea, 1)]
            ea = ida_bytes.next_that(ea, stop, ida_bytes.has_cmt)
    for ea in idautils.Heads():
        check()
        flags = ida_bytes.get_flags(ea)
        if ida_bytes.has_any_name(flags) and ("name", ea) not in rows:
            rows["name", ea] = [idc.get_name(ea), ida_bytes.has_user_name(flags)]
        typ = ti.tinfo_t()
        if ida_nalt.get_tinfo(typ, ea):
            rows["type", ea] = [str(typ), ida_nalt.is_userti(ea)]
    for i in range(ida_funcs.get_func_qty()):
        check()
        fn = ida_funcs.getn_func(i)
        ea = fn.start_ea
        rows["function", ea] = [fn.flags, fn.frsize, fn.frregs, fn.argsize,
                                idc.get_func_cmt(ea, 0), idc.get_func_cmt(ea, 1)]
        stored = hx.lvar_uservec_t()
        if hx.restore_user_lvar_settings(stored, ea):
            locals_ = []
            for item in stored.lvvec:
                check()
                ll = item.ll
                loc = (local_id(ea, ll) if ll.is_reg1() or ll.is_reg2() or ll.is_stk_var()
                       else [ll.defea, hx.print_vdloc(ll.location, max(1, item.size))])
                locals_.append([loc, item.name, str(item.type), item.cmt, item.flags])
            if locals_:
                rows["locals", ea] = locals_
    for ordinal in range(1, compat.get_ordinal_limit()):
        check()
        t = ti.tinfo_t()
        if not t.get_numbered_type(None, ordinal):
            continue
        name = ti.get_numbered_type_name(None, ordinal)
        members = ti.udt_type_data_t()
        layout = []
        if t.is_udt() and t.get_udt_details(members):
            for m in members:
                check()
                layout.append([m.name, m.offset, m.size, str(m.type), m.cmt])
        rows["definition", ordinal] = [name, _declaration(t, name), t.get_size(), t.get_alignment(), layout]
    return rows


@tool
@idasync
def metadata_snapshot(
    action: Annotated[str, "capture replaces this context's baseline, compare shows changed keys, details adds old/new values"],
    context_id: Annotated[str, "ID from py_context(create). Reset or delete to release."],
    offset: int = 0, count: int = 50, expected_digest: str = "", timeout_sec: int = 120,
) -> dict:
    """Compare stored IDB names, types, comments, function flags, frames, saved locals and numbered types.
    Each call reads the whole IDB without decompilation. Use analysis_snapshot for rendered functions.
    For pagination pass digest as expected_digest. Capture only after analysis_wait."""
    from .api_python import _get_python_context
    if action not in ("capture", "compare", "details") or (action == "capture" and (offset or expected_digest)):
        raise IDAError("Expected capture without cursor, compare or details")
    if offset < 0 or not 1 <= count <= 500:
        raise IDAError("Expected offset >= 0 and count 1..500")
    context = _get_python_context(context_id)
    base = context.get("metadata_snapshot")
    if action != "capture" and base is None:
        raise IDAError("Capture a metadata baseline in this context first")
    current = _stable_walk(_records)
    if action == "capture":
        result = dict(captured=True, checked=len(current))
        context["metadata_snapshot"] = current
        return result
    changes = []
    for key in sorted(base.keys() | current.keys()):
        old, new = base.get(key), current.get(key)
        if old != new:
            section, where = key
            changes.append([section, where if section == "definition" else hex(where),
                            "added" if old is None else "removed" if new is None else "modified",
                            old, new])
    digest = _digest(changes)
    if expected_digest and expected_digest != digest:
        raise IDAError("Metadata changes differ. Restart at offset=0.")
    indices, following = _page(len(changes), offset, count, 500)
    return dict(checked=len(current), total=len(changes), next_offset=following, digest=digest,
                changes=[changes[i] if action == "details" else changes[i][:3] for i in indices])


def _scope(check, addrs, details):
    entries, missing, rows = set(), [], []
    for address in addrs:
        check()
        ea = parse_address(address)
        owners = sorted(iter_function_entries(ea))
        if not owners:
            missing.append(hex(ea))
            continue
        entries.update(owners)
        if details:
            chunk = ida_funcs.get_fchunk(ea)
            kind = "tail" if chunk.flags & ida_funcs.FUNC_TAIL else "entry" if ea == chunk.start_ea else "body"
            rows.append([hex(ea), kind, hex(chunk.start_ea), hex(chunk.end_ea), list(map(hex, owners))])
    return dict(entries=list(map(hex, sorted(entries))), unowned=missing,
                **({"chunks": rows} if details else {}))


@tool
@idasync
def function_scope(
    addrs: Annotated[list[str] | str, "Addresses, including interiors or shared tail addresses"],
    details: Annotated[bool, "Add [address,entry/body/tail,start,exclusive end,all owners] for owned inputs"] = False,
    timeout_sec: int = 120,
) -> dict:
    """Resolve the union of owning function entries using IDA's live chunk index. Unowned addresses stay explicit."""
    return _stable_walk(_scope, _entries(addrs), details)


_DUMMY_REF = re.compile(r"(?:unk|off|byte|word|dword|qword|xmmword|stru)_[0-9A-F]+")


def _globals(check):
    targets, objects = set(), {}
    total = generated = 0
    for i in range(ida_funcs.get_func_qty()):
        check()
        ea = ida_funcs.getn_func(i).start_ea
        total += 1
        generated += ida_funcs.get_func_name(ea).startswith("sub_")
        for site in idautils.FuncItems(ea):
            check()
            for target in idautils.DataRefsFrom(site):
                if target not in targets and not ida_funcs.get_func(target):
                    targets.add(target)
    dummy = 0
    for ea in sorted(targets):
        check()
        dummy += bool(_DUMMY_REF.fullmatch(idc.get_name(ea)))
        obj = _unnamed_global(ea)
        if obj:
            objects[obj[0]] = obj[1]
    patched = 0

    def visit(*args):
        nonlocal patched
        patched += 1
        return 0

    if ida_bytes.visit_patched_bytes(0, ida_idaapi.BADADDR, visit):
        raise IDAError("Patched byte enumeration interrupted")
    return (dict(functions=total, sub_prefix=generated, referenced=len(targets),
                 generated_refs=dummy, unnamed=len(objects), patched_bytes=patched),
            sorted(objects.items()))


@tool
@idasync
def global_audit(
    offset: int = 0, count: Annotated[int, "0 for totals, 1..500 unnamed global objects"] = 0,
    fresh: Annotated[bool, "Force an index rebuild for independent validation"] = False,
    timeout_sec: int = 120,
) -> dict:
    """Count functions, sub_ names, referenced non-function targets, generated target names and patched bytes.
    Unnamed objects follow decomp_scan global ownership rules. Rows are [head,name]. Reuse only within a monitored IDB generation."""
    if offset < 0 or not 0 <= count <= 500 or (not count and offset):
        raise IDAError("Expected count=0 for totals or count=1..500 with offset >= 0")
    revision = _page_revision()
    cached = _warm_state.get("global_audit")
    reuse = bool(not fresh and revision is not None and cached and cached[0] == revision)
    if not ida_auto.auto_is_ok():
        raise IDAError("Call analysis_wait before reading the database")
    if reuse:
        totals, rows = cached[1]
    else:
        totals, rows = _stable_walk(_globals)
        if revision is not None and revision == _page_revision():
            _warm_state["global_audit"] = revision, (totals, rows)
    result = dict(totals, reused=reuse)
    if count:
        indices, following = _page(len(rows), offset, count, 500)
        result.update(rows=[[hex(rows[i][0]), rows[i][1]] for i in indices], next_offset=following)
    return result


def _numbered(check, names, *, name_filter="", missing=None):
    pending = set(names)
    for ordinal in range(1, compat.get_ordinal_limit()):
        check()
        name = ti.get_numbered_type_name(None, ordinal) or ""
        if names and name not in pending:
            continue
        if not names and name_filter and name_filter not in name.casefold():
            continue
        t = ti.tinfo_t()
        if t.get_numbered_type(None, ordinal):
            pending.discard(name)
            yield ordinal, name, t
            if names and not pending:
                return
        elif name:
            raise IDAError(f"Cannot load type {ordinal} ({name})")
    if pending:
        if missing is None:
            raise IDAError(f"Missing numbered types: {sorted(pending)}")
        missing.extend(sorted(pending))


def _members(t):
    members = ti.udt_type_data_t()
    if not t.get_udt_details(members):
        raise IDAError(f"Cannot read members of {t}")
    return members


def _covering(check, t, bit, path, found, depth=0):
    # Operand addresses identify bytes. Keep every overlapping bitfield and union arm.
    check()
    if depth > 64:
        raise IDAError("Excessive nesting in stack frame")
    if t.is_array():
        elem = t.get_array_element()
        size = elem.get_size()
        if size in (0, ida_idaapi.BADADDR, ti.BADSIZE):
            raise IDAError(f"Unknown element size for {t}")
        index, relative = divmod(bit, size * 8)
        _covering(check, elem, relative, f"{path}[{index}]", found, depth + 1)
    elif t.is_udt():
        for i, member in enumerate(_members(t)):
            check()
            if member.offset < bit + 8 and member.offset + member.size > bit:
                field = f"{path}.{member.name}" if path else member.name
                found[t.get_udm_tid(i)] = field
                _covering(check, member.type, bit - member.offset, field, found, depth + 1)


def _stack_refs(check, names, matches):
    frames, sites, layouts = {}, {}, {}
    seen, rows, errors = set(), [], []
    checked = mismatches = 0
    for _, name, t in _numbered(check, names):
        if not t.is_udt():
            if names:
                raise IDAError(f"Expected a structure or union: {name}")
            continue
        for index, m in enumerate(_members(t)):
            check()
            tid = t.get_udm_tid(index)
            if tid == ida_idaapi.BADADDR:
                raise IDAError(f"Missing member id: {name}.{m.name}")
            for ref in idautils.XrefsTo(tid):
                check()
                site = ref.frm
                if (site, tid) in seen:
                    continue
                seen.add((site, tid))
                flags = ida_bytes.get_flags(site)
                if not ida_bytes.is_code(flags):
                    continue
                if site not in sites:
                    insn = ida_ua.insn_t()
                    if not ida_ua.decode_insn(insn, site):
                        raise IDAError(f"Cannot decode {hex(site)}")
                    operands = [op.n for op in insn.ops if op.type != ida_ua.o_void
                                and ida_bytes.is_stkvar(flags, op.n)]
                    sites[site] = insn, operands
                insn, operands = sites[site]
                if not operands:
                    continue
                entries = list(iter_function_entries(site))
                if not entries or len(operands) != 1:
                    errors.append([hex(site), name, m.name, "No unique stack operand or no owner"])
                    continue
                for entry in entries:
                    check()
                    op = operands[0]
                    fn = ida_funcs.get_func(entry)
                    offset = ida_frame.calc_stkvar_struc_offset(fn, insn, op)
                    if entry not in frames:
                        frame = ti.tinfo_t()
                        frames[entry] = frame if ida_frame.get_func_frame(frame, fn) else None
                    frame = frames[entry]
                    if frame is None or offset is None or not 0 <= offset < frame.get_size():
                        errors.append([hex(site), name, m.name, hex(entry), "Unresolved stack location"])
                        continue
                    key = entry, offset
                    if key not in layouts:
                        layouts[key] = {}
                        _covering(check, frame, offset * 8, "", layouts[key])
                    fields = layouts[key]
                    ok = tid in fields
                    checked += 1
                    mismatches += int(not ok)
                    if matches or not ok:
                        rows.append([hex(site), hex(entry), op, offset, name, m.name, ok, list(fields.values())])
    return checked, mismatches, errors, rows


@tool
@idasync
def stack_field_audit(
    types: Annotated[list[str] | str, "Numbered record names. Omit for all."] = "",
    include_matches: Annotated[bool, "Also show consistent references"] = False,
    offset: int = 0, count: int = 50, timeout_sec: int = 120,
) -> dict:
    """Compare member xrefs from stack instructions with actual frame bytes. Follow nested records,
    arrays and all overlapping union/bitfield alternatives. Excludes non-stack references.
    Check errors for ambiguous or unresolved sites. Rows default to mismatches."""
    names = ([types] if types else []) if isinstance(types, str) else types
    checked, mismatches, errors, rows = _stable_walk(_stack_refs, names, include_matches)
    indices, following = _page(len(rows), offset, count, 500)
    return dict(checked=checked, mismatches=mismatches, errors=errors,
                partial=bool(errors or following is not None), next_offset=following,
                columns=["site", "entry", "operand", "frame_byte", "record", "member", "match", "paths"],
                rows=[rows[i] for i in indices])


def _refs(check, tid):
    if tid == ida_idaapi.BADADDR:
        return None
    refs = []
    for ref in idautils.XrefsTo(tid):
        check()
        refs.append(hex(ref.frm))
    return sorted(set(refs))


def _catalog(check, names, contains, kinds, xrefs, declarations, index_only=False, missing=None):
    rows = {}
    needle = contains.casefold()
    # Full scans still diagnose unreadable ordinals. Exact names must
    # resolve before applying the substring filter, even in the index.
    prefilter = needle if index_only and not names else ""
    for ordinal, name, t in _numbered(check, names, name_filter=prefilter, missing=missing):
        if not prefilter and needle and needle not in name.casefold():
            continue
        kind = ("union" if t.is_union() else "struct" if t.is_udt() else
                "enum" if t.is_enum() else "other")
        if kinds and kind not in kinds:
            continue
        fields = []
        size = t.get_size()
        forward = t.is_forward_decl()
        if index_only:
            rows[str(ordinal)] = [ordinal, name, kind, size if 0 <= size < ti.BADSIZE else None,
                                  t.get_alignment(), forward]
            continue
        if t.is_udt() and not forward:
            for i, member in enumerate(_members(t)):
                check()
                field = [member.name, member.offset, member.size, str(member.type), member.cmt]
                if xrefs:
                    field.append(_refs(check, t.get_udm_tid(i)))
                fields.append(field)
        elif t.is_enum() and not forward:
            values = ti.enum_type_data_t()
            if not t.get_enum_details(values):
                raise IDAError(f"Cannot read enum {name}")
            for i, member in enumerate(values):
                check()
                field = [member.name, member.value, member.cmt]
                if xrefs:
                    field.append(_refs(check, t.get_edm_tid(i)))
                fields.append(field)
        row = [ordinal, name, kind, size if 0 <= size < ti.BADSIZE else None,
               t.get_alignment(), forward, fields]
        if xrefs:
            row.append(_refs(check, t.get_tid()))
        # Include the full definition in change detection even on compact pages.
        declaration = _declaration(t, name)
        fingerprint = _digest([row, declaration])
        if declarations:
            row.append(declaration)
        rows[str(ordinal)] = row, fingerprint
    return rows


@tool
@idasync
def type_catalog(
    names: Annotated[list[str] | str, "Exact numbered type names. Omit for all."] = "",
    contains: Annotated[str, "Case-insensitive substring in type name"] = "",
    kinds: Annotated[list[str] | None, "Select struct, union, enum, other"] = None,
    xrefs: Annotated[bool, "Append sorted referring addresses to each type and member. Null means no TID."] = False,
    declarations: Annotated[bool, "Append rendered type declarations"] = False,
    if_digest: Annotated[str, "Suppress all rows on an exact match of the entire selection"] = "",
    known: Annotated[dict[str, str] | None, "Pass {} to collect per-ordinal digests or a complete previous map to list changes"] = None,
    offset: int = 0, count: int = 50, timeout_sec: int = 120,
    index_only: Annotated[bool, "List type headers without members or digests. Omit xrefs, declarations, if_digest and known."] = False,
    allow_missing: Annotated[bool, "With exact names, return sorted missing_names before kind and substring filters. Unreadable types still fail."] = False,
) -> dict:
    """Read numbered IDB types without addresses. Sizes and alignment in bytes, field positions and widths in bits.
    Members are [name,bit,width,type,comment] or [name,raw enum value,comment], optionally followed by xrefs.
    Merge page digests for the same selection and IDB before passing known. Check removed ordinals and next_offset."""
    if kinds is not None and (not kinds or set(kinds) - {"struct", "union", "enum", "other"}):
        raise IDAError("Expected struct, union, enum or other")
    if if_digest and (known is not None or offset):
        raise IDAError("Use if_digest on the first page without known")
    if known is not None and any(not re.fullmatch("[1-9][0-9]*", k) or not re.fullmatch("[0-9a-f]{64}", v)
                                 for k, v in known.items()):
        raise IDAError("Expected ordinal to SHA-256 mapping")
    selected = ([names] if names else []) if isinstance(names, str) else names
    if allow_missing and not selected:
        raise IDAError("allow_missing requires exact names")
    missing = [] if allow_missing else None
    extra = {"missing_names": missing} if allow_missing else {}
    columns = ["ordinal", "name", "kind", "size", "alignment", "forward"]
    if index_only:
        if xrefs or declarations or if_digest or known is not None:
            raise IDAError("Use index_only without xrefs, declarations, if_digest or known")
        headers = _stable_walk(_catalog, selected, contains, kinds, False, False, True, missing)
        indices, following = _page(len(headers), offset, count, 500)
        rows = list(headers.values())
        return dict(checked=len(rows), total=len(rows), next_offset=following,
                    columns=columns, rows=[rows[i] for i in indices], **extra)
    rows = _stable_walk(_catalog, selected, contains, kinds, xrefs, declarations, False, missing)
    hashes = {k: v[1] for k, v in rows.items()}
    # A formerly absent type can resolve but be filtered out. Report that change too.
    digest = _digest([hashes, xrefs, declarations, missing] if allow_missing else [hashes, xrefs, declarations])
    changed = [key for key, value in hashes.items() if (known or {}).get(key) != value]
    indices, following = _page(len(changed), offset, count, 500)
    if if_digest == digest:
        return dict(checked=len(rows), unchanged=True, digest=digest, next_offset=None, **extra)
    columns.append("members")
    if xrefs:
        columns.append("xrefs")
    if declarations:
        columns.append("declaration")
    result = dict(checked=len(rows), total=len(changed), digest=digest, next_offset=following,
                  columns=columns, rows=[rows[changed[i]][0] for i in indices], **extra)
    if known is not None:
        result.update(digests={changed[i]: hashes[changed[i]] for i in indices},
                      removed=sorted(known.keys() - hashes.keys(), key=int))
    return result


def selected_pseudocode(addrs, match, line_numbers, context_lines, known, offset, count):
    if line_numbers is not None and (not line_numbers or any(n < 1 for n in line_numbers)):
        raise IDAError("Expected one-based line numbers")
    if not 0 <= context_lines <= 20 or (context_lines and not (match or line_numbers)):
        raise IDAError("Expected context_lines=0..20 with a selector")
    if known is not None and any(not re.fullmatch("0x[0-9a-f]+", k) or not re.fullmatch("[0-9a-f]{64}", v)
                                 for k, v in known.items()):
        raise IDAError("Use the returned entry to SHA-256 map")
    requested = set(line_numbers or ())

    def project(check, cf, plain):
        selected = []
        end = 0
        for n, line in enumerate(plain, 1):
            check()
            if (not match and not requested) or n in requested or (match and match in line):
                start = max(end, n - 1 - context_lines)
                end = min(len(plain), n + context_lines)
                selected.extend([i + 1, plain[i]] for i in range(start, end))
        return selected

    page, observations = _paired(_entries(addrs), offset, count, project)
    functions, digests = {}, {}
    for address, obs in observations.items():
        lines = obs.pop("projection")
        # Always compare the entire paired observation, including unselected lines.
        digest = _digest([address, match, sorted(requested), context_lines, obs])
        if (known or {}).get(address) == digest:
            continue
        digests[address] = digest
        functions[address] = dict(lines=lines, **{k: v for k, v in obs.items() if k not in ("text", "tree")})
    return dict(page, functions=functions, digests=digests, unchanged=len(observations) - len(functions))


@tool
@idasync
def function_observation(addr: str, timeout_sec: int = 120) -> dict:
    """Ordinary single-pass view with lines, locals, assignments, calls, fields and diagnostics.
    Use cache_read for projections. Never use as a stability check. Use pseudocode_check for verification."""
    ea = parse_address(addr,function_names=True)
    if getattr(ida_funcs.get_func(ea),"start_ea",None)!=ea:
        raise IDAError("Expected a function entry")
    def project(check, cf, plain):
        return dict(lines=plain,locals=_local_rows(check,cf,plain,True,0)["rows"])
    result = _stable_walk(api_pseudocode._inspect,ea,project)
    return dict(result.pop("projection"),**result,addr=hex(ea),passes=1,
                columns=["local_id","name","type","assignments","calls","fields","line_numbers"])
