"""Read-only, paged evidence for recovery workflows."""

from collections import defaultdict
import hashlib
import json
import re
from typing import Annotated

import ida_auto
import ida_funcs
import ida_hexrays as hx
import ida_lines

from . import api_pseudocode
from .api_decomp_scan import _children
from .rpc import tool
from .sync import CancelledError, IDAError, IDASyncError, idasync, operation_progress, scan_loop
from .utils import local_id, parse_address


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
    rows, errors, changed = {}, [], {}
    if not ida_auto.auto_is_ok():
        raise IDAError("Call analysis_wait before reading evidence")
    for i in indices:
        address = entries[i]
        try:
            ea = parse_address(address, function_names=True)
            if getattr(ida_funcs.get_func(ea), "start_ea", None) != ea:
                raise IDAError("Expected a function entry")
            address = hex(ea)
            if address in rows or address in changed:
                raise IDAError("Duplicate entry")
            operation_progress(ea, offset=i, total=len(entries))
            first = scan_loop(api_pseudocode._inspect, ea, project)
            second = scan_loop(api_pseudocode._inspect, ea, project)
            if first != second:
                changed[address] = [first, second]
                continue
            rows[address] = second
        except (CancelledError, IDASyncError):
            raise
        except Exception as exc:
            errors.append(dict(addr=address, index=i, error=str(exc)))
    if not ida_auto.auto_is_ok():
        raise IDAError("Analysis pending. Call analysis_wait and retry the page.")
    return dict(checked=len(rows), errors=errors, unstable_functions=changed, next_offset=following,
                partial=bool(errors or changed or following is not None)), rows


def _local_rows(check, cf, plain, all_locals, context_lines):
    variables = {}
    by_name = defaultdict(list)
    for i, v in enumerate(cf.get_lvars()):
        check()
        if not all_locals and (v.has_user_name or v.is_arg_var or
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

    for item in cf.treeitems:
        check()
        if not item.is_expr():
            continue
        expr = item.cexpr
        if hx.cot_asg <= item.op <= hx.cot_asgumod and expr.x.op == hx.cot_var:
            row = variables.get(expr.x.v.idx)
            if row:
                row[3].append(render(expr.y if item.op == hx.cot_asg else expr))
        elif item.op == hx.cot_call:
            for pos, arg in enumerate(expr.a):
                for i in references(arg):
                    variables[i][4].append([render(expr.x), pos])
        elif item.op in (hx.cot_memptr, hx.cot_memref):
            for i in references(expr.x):
                variables[i][5].append([expr.m, render(expr)])
    lines = {}
    if context_lines:
        for n, line in enumerate(plain, 1):
            check()
            for word in set(re.findall(r"[\w$]+", line)):
                for idx in by_name.get(word, ()):
                    slots = variables[idx][6]
                    if len(slots) < context_lines:
                        slots.append(n)
                        lines[str(n)] = line
    return dict(rows=list(variables.values()), lines=lines)


@tool
@idasync
def local_evidence(
    addrs: Annotated[list[str] | str, "Entries or function names"],
    all_locals: Annotated[bool, "Include arguments and named locals. Default selects generated non-arguments."] = False,
    context_lines: Annotated[int, "First 0..10 pseudocode lines mentioning each name. Text matches can be ambiguous."] = 2,
    offset: int = 0, count: int = 10, timeout_sec: int = 120,
) -> dict:
    """Collect assignment RHS, compound writes, calls [target,zero-based argument], fields [byte offset,expression]
    and one-based line references for local naming. Function warnings and colored spans are unfiltered.
    Two fresh passes compare all evidence. Inspect errors and unstable_functions. Follow next_offset."""
    if not 0 <= context_lines <= 10:
        raise IDAError("context_lines must be 0..10")
    def project(check, cf, plain):
        return _local_rows(check, cf, plain, all_locals, context_lines)
    page, observations = _paired(_entries(addrs), offset, count, project)
    functions = {}
    for address, obs in observations.items():
        fields = obs.pop("projection")
        functions[address] = dict(fields, **{k: v for k, v in obs.items() if k not in ("text", "tree")})
    return dict(page, functions=functions, columns=["local_id", "name", "type", "assignments",
                                                   "calls", "fields", "lines"])
