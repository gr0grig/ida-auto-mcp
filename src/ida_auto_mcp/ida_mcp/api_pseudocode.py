"""Fresh, paired Hex-Rays diagnostics for a bounded function page."""

import hashlib
import json
import re
import time
from typing import Annotated

import ida_auto
import ida_funcs
import ida_hexrays as hx
import ida_ida
import ida_idaapi
import ida_lines
import ida_nalt

from ..identity import read_input_digest
from ..snapshot_sample import ctree_digest
from .rpc import tool
from .sync import CancelledError, IDAError, IDASyncError, idasync, operation_progress, scan_loop
from .utils import decompile_checked, local_id, parse_address


def _spans(line, colors, check):
    """Use the installed SDK to step over hidden addresses and semantic headers."""
    pos = 0
    active = []
    hits = []
    while pos < len(line):
        check()
        match = _CONTROL.search(line, pos)
        if not match:
            break
        pos = match.start()
        if line[pos] == ida_lines.SCOLOR_ESC:
            pos += 2
            continue
        width = ida_lines.tag_skipcode(line[pos:])
        if width < 2:
            raise ValueError("Malformed pseudocode color tag")
        tag = line[pos + 1]
        if tag in colors:
            if line[pos] == ida_lines.SCOLOR_ON:
                active.append((tag, pos + width))
            elif active and active[-1][0] == tag:
                _, start = active.pop()
                hits.append((start, colors[tag], ida_lines.tag_remove(line[start:pos])))
            else:
                raise ValueError("Unmatched pseudocode color tag")
        pos += width
    if active:
        raise ValueError("Unclosed pseudocode color tag")
    return sorted(hits)


_CONTROL = re.compile("[" + re.escape(ida_lines.SCOLOR_ON + ida_lines.SCOLOR_OFF + ida_lines.SCOLOR_ESC) + "]")


def _inspect(check, ea, project=None):
    cf = decompile_checked(ea, fresh=True)
    if cf.entry_ea != ea:
        raise IDAError("Decompiler returned a different entry")
    operation_progress(ea, phase="render")
    lines = cf.get_pseudocode()  # Materialize late warnings and final local names.
    colors = {ida_lines.SCOLOR_VOIDOP: "voidop", ida_lines.SCOLOR_ERROR: "error"}
    markers = tuple(ida_lines.SCOLOR_ON + tag for tag in colors)
    plain, red, overlap, names = [], [], [], {}
    for number, item in enumerate(lines, 1):
        check()
        line = item.line
        plain.append(ida_lines.tag_remove(line))
        if any(marker in line for marker in markers):
            for _, kind, token in _spans(line, colors, check):
                red.append([number, kind, token])
    tokens = {r[2] for r in red}
    for var in cf.get_lvars():
        check()
        if var.is_overlapped_var:
            overlap.append([local_id(ea, var), var.name])
        if var.name and var.name in tokens:
            names.setdefault(var.name, []).append(local_id(ea, var))
    warnings = []
    for warning in cf.get_warnings():
        check()
        where = None if warning.ea == ida_idaapi.BADADDR else hex(warning.ea)
        warnings.append([warning.id, where, warning.text])
    issues = {k: v for k, v in (("warnings", warnings), ("red", red),
                               ("local_ids", names), ("overlaps", overlap)) if v}
    if project is not None:
        issues["projection"] = project(check, cf, plain)
    operation_progress(ea, phase="digest")
    return dict(text=hashlib.sha256("\n".join(plain).encode("utf-8")).hexdigest(),
                tree=ctree_digest(cf, hx, checkpoint=check), **issues)


def _read(ea, project=None):
    try:
        if project is None:
            return scan_loop(_inspect, ea)
        return scan_loop(_inspect, ea, project)
    except (CancelledError, IDASyncError):
        raise
    except Exception as exc:
        return {"error": str(exc) or type(exc).__name__, **getattr(exc, "details", {})}


@tool
@idasync
def pseudocode_check(
    addrs: Annotated[list[str] | str, "Function entries or names. Omit for function-list order."] = "",
    offset: Annotated[int, "Index in addrs or the function list. Resume at next_offset."] = 0,
    count: Annotated[int | None, "Functions per call (1..100). Defaults to 100 for explicit entries or 10 in IDB order."] = None,
    include_digests: Annotated[bool, "Return [entry, SHA-256 of exact untagged lines joined with LF, ctree digest] for each stable success."] = False,
    expected_sha256: Annotated[str, "Optional input SHA-256 from the IDB loader."] = "",
    expected_bits: Annotated[int, "Optional 16, 32 or 64 bit input guard."] = 0,
    expected_imagebase: Annotated[str, "Optional expected image base, e.g. 0x400000."] = "",
    timeout_sec: Annotated[int, "Page budget in seconds (1..900)."] = 120,
) -> dict:
    """Check pseudocode twice per function without cache. Prefer to Python loops for Hex-Rays diagnostics.
    issues by entry include warnings [id,ea,text], red [1-based line,voidop/error,token], exact-name
    local_ids and overlaps [local_id,name]. Red spans need not be locals. Check errors, unstable_functions,
    partial and next_offset. page_clean covers this page only. Compare page_digest on the same stable scope.
    Use decomp_scan for broader checks. Read truncated results from cache_id at offset 0.
    Stable entries without issues collect review-only IMPRINT hints even on mixed pages. Incomplete or unstable reads publish nothing. Check imprint.errors. conflict_groups contains zero-based indexes into imprint.conflicts and differing fact paths, with omitted counts. Use knowledge_control(action='pause') to opt out."""
    items = ([addrs] if addrs else None) if isinstance(addrs, str) else addrs
    by_index = items is None
    if count is None:
        count = 10 if by_index else 100
    total = ida_funcs.get_func_qty() if by_index else len(items)
    if items == [] or offset < 0 or (offset and offset >= total) or not 1 <= count <= 100:
        raise IDAError("Use nonempty addrs or omit it, a valid offset and count 1..100")
    if expected_sha256 and read_input_digest("sha256") != expected_sha256.lower():
        raise IDAError("Input SHA-256 unavailable or mismatched")
    bits = 64 if ida_ida.inf_is_64bit() else 32 if ida_ida.inf_is_32bit_exactly() else 16
    if expected_bits and expected_bits != bits:
        raise IDAError("Input bitness mismatch")
    if expected_imagebase:
        try:
            base = int(expected_imagebase, 0)
        except ValueError:
            raise IDAError("Expected image base as decimal or 0x-prefixed address")
        if ida_nalt.get_imagebase() != base:
            raise IDAError("Image base mismatch")

    analysis_started = not ida_auto.auto_is_ok()
    deadline = time.monotonic() + timeout_sec * .9
    from .api_knowledge import LearningPage
    learning = LearningPage()
    end = min(offset + count, total)
    entries, errors, digests = [], [], []
    issues, unstable = {}, {}
    seen = set()
    digest = hashlib.sha256()
    timed_out = False
    for i in range(offset, end):
        addr = None if by_index else items[i]
        try:
            if time.monotonic() >= deadline:
                timed_out, end = True, i
                break
            if by_index:
                func = ida_funcs.getn_func(i)
                if not func:
                    raise IDAError("Missing function index")
                ea = func.start_ea
            else:
                ea = parse_address(addr, function_names=True)
                func = ida_funcs.get_func(ea)
                if not func or func.start_ea != ea:
                    raise IDAError("Expected a function entry")
            addr = hex(ea)
            if ea in seen:
                raise IDAError("Duplicate function entry on this page")
            seen.add(ea)
            operation_progress(addr, offset=i, total=total, pass_number=1, phase="decompile")
            first = _read(ea)
            if time.monotonic() >= deadline:
                timed_out, end = True, i
                break
            operation_progress(addr, pass_number=2, phase="decompile")
            if learning.policy and "error" not in first:
                # The projection is a temporary reference only. Keep both diagnostics
                # and the page digest identical to the non-learning path.
                second = _read(ea, lambda check, cf, plain: cf)
                observed = second.pop("projection", None)
            else:
                second = _read(ea)
                observed = None
        except CancelledError:
            raise
        except IDASyncError:
            timed_out, end = True, i
            break
        except Exception as exc:
            errors.append(dict(index=i, addr=addr, error=str(exc)))
            continue
        entries.append((i, ea))
        if first != second:
            unstable[addr] = [first, second]
        if "error" in first or "error" in second:
            failure = first if "error" in first else second
            errors.append(dict(index=i, addr=addr, **failure))
            continue
        if first != second:
            continue
        evidence = {k: v for k, v in second.items() if k not in ("text", "tree")}
        if evidence:
            issues[addr] = evidence
        elif observed is not None:
            operation_progress(addr, phase="imprint")
            learning.collect(ea, observed)
        observed = None
        digests.append([addr, second["text"], second["tree"]])
        digest.update(json.dumps([addr, second], sort_keys=True, separators=(",", ":")).encode())

    if by_index and (total != ida_funcs.get_func_qty() or any(
            getattr(ida_funcs.getn_func(i), "start_ea", None) != ea for i, ea in entries)):
        raise IDAError("Function list changed. Wait for analysis and restart at offset=0.")
    pending = analysis_started or not ida_auto.auto_is_ok()
    complete_page = not (timed_out or errors or unstable or pending)
    partial = not complete_page or end < total
    result = dict(total=total, checked=len(digests), partial=partial, timed_out=timed_out,
                  next_offset=end if end < total else None, issues=issues, errors=errors,
                  unstable_functions=unstable, page_clean=complete_page and not issues and bool(digests))
    if pending:
        result["coverage_warning"] = "Analysis was pending. Call analysis_wait and retry this page."
    if complete_page:
        result["page_digest"] = digest.hexdigest()
    if include_digests:
        result["digests"] = digests
    operation_progress(phase="publish", pass_number=None)
    learning.finish(result)
    return result
