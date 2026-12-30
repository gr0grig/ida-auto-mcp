"""Identify the source of a displayed name independently of Hex-Rays flags."""
import re

import ida_hexrays as h
import ida_nalt
import ida_typeinf as ti

from .utils import local_id


def name_info(cf, settings=None, *, positions=None):
    """Resolve exact locators in requested position order, or all locals by default."""
    if positions is not None and not positions:
        return []
    ea = cf.entry_ea
    if settings is None:
        settings = h.lvar_uservec_t()
        h.restore_user_lvar_settings(settings, ea)
    # A saved lvar_locator_t has no width, unlike a live lvar_t.
    # Bucket by definition and use the SDK comparator for the exact location.
    saved = {}
    for entry in settings.lvvec:
        if entry.name:
            saved.setdefault(entry.ll.defea, []).append(entry)
    prototype = {}
    tif, args = ti.tinfo_t(), ti.func_type_data_t()
    if (ida_nalt.is_userti(ea) and ida_nalt.get_tinfo(tif, ea)
            and tif.get_func_details(args) and len(args) == len(cf.argidx)):
        prototype = {idx: arg.name for idx, arg in zip(cf.argidx, args)
                     if arg.name and not re.fullmatch(r"a\d+", arg.name)}
    results = []
    variables = cf.get_lvars()
    selected = enumerate(variables) if positions is None else ((i, variables[i]) for i in positions)
    for pos, var in selected:
        name = var.name
        entries = [item.name for item in saved.get(var.defea, ()) if item.ll.compare(var) == 0]
        if entries:
            storage = "lvar"
        elif var.is_arg_var and pos in prototype:
            storage = "prototype"
            entries = [prototype[pos]]
        else:
            storage = None
        if entries and name in entries:
            source = "user"
        elif not name or (not var.has_user_name and re.fullmatch(r"[av]\d+(?:_\d+)?", name)):
            source = "default"
        else:
            # Frame and callee hints may both set has_user_name.
            source = "derived"
        row = dict(name_source=source)
        if storage:
            row["name_storage"] = storage
            if len(entries) != 1 or entries[0] != name:
                row["stored_names"] = entries
        results.append(row)
    return results


def positional_key(old, variables, info, ea):
    pos = old.get("position")
    if (set(old) != {"position", "expected_type"} or type(pos) is not int
            or not 0 <= pos < len(variables) or not isinstance(old["expected_type"], str)):
        raise ValueError("Expected a valid zero-based position and exact expected_type from list_locals")
    var = variables[pos]
    if var.is_arg_var or info[pos].get("name_storage"):
        raise ValueError("Position selects an argument or a stored name. Inspect list_locals and use local_id.")
    if str(var.type()) != old["expected_type"]:
        raise ValueError(f"Local type changed at position {pos}. Current type is {var.type()}")
    return local_id(ea, var)


def candidates(old, variables, info, ea):
    # A stale vN is a hint, never permission to write position N.
    match = re.fullmatch(r"v(\d{1,8})", old) if isinstance(old, str) else None
    hint = int(match[1]) if match else old.get("position") if isinstance(old, dict) else None
    first = [hint] if type(hint) is int and 0 <= hint < len(variables) else []
    rows = []
    from itertools import chain
    for i in chain(first, (i for i in range(len(variables)) if i not in first)):
        var = variables[i]
        if var.name or i in first:
            rows.append(dict(position=i, name=var.name, local_id=local_id(ea, var),
                             type=str(var.type()), argument=var.is_arg_var, **info[i]))
            if len(rows) == 12:
                break
    return rows
