"""Exact annotation comparisons in the isolated idat process."""


def compare(sample):
    import ida_bytes
    import ida_funcs
    import ida_name
    import ida_nalt
    import ida_typeinf

    differences = []
    for row in sample:
        ea = int(row["addr"], 0)
        if not ida_bytes.is_mapped(ea) or len(row) < 2:
            raise ValueError("Sample requires a mapped address and expected fields")
        typ = ida_typeinf.tinfo_t()
        fn = ida_funcs.get_func(ea)
        actual = dict(
            name=ida_name.get_ea_name(ea),
            comment=ida_bytes.get_cmt(ea, False) or "",
            repeatable_comment=ida_bytes.get_cmt(ea, True) or "",
            function_comment=(ida_funcs.get_func_cmt(fn, False) or "") if fn else None,
            prototype=str(typ) if ida_nalt.get_tinfo(typ, ea) else "",
        )

        def check(key, expected, observed):
            if expected != observed:
                differences.append(dict(addr=hex(ea), field=key, expected=expected, actual=observed))

        for key in row.keys() - {"addr", "locals"}:
            if key not in actual:
                raise ValueError("Unsupported sample field " + key)
            check(key, row[key], actual[key])
        if "locals" in row:
            import ida_hexrays as h
            from ida_auto_mcp.ida_mcp.utils import local_id

            if (
                not fn
                or fn.start_ea != ea
                or not 1 <= len(row["locals"]) <= 100
                or not h.init_hexrays_plugin()
            ):
                raise ValueError("Expected 1..100 local bindings at a decompilable entry")
            cf = h.decompile(ea, None, h.DECOMP_NO_CACHE)
            cf.get_pseudocode()
            bindings = {}
            for var in cf.get_lvars():
                bindings.setdefault(local_id(ea, var), []).append(dict(name=var.name, type=str(var.type())))
            for item in row["locals"]:
                idx = item["local_id"]
                if item.keys() - {"local_id", "name", "type"}:
                    raise ValueError("Unknown local field")
                matches = bindings.get(idx, [])
                if len(matches) != 1:
                    check("locals." + idx, item, matches)
                    continue
                for key in item.keys() - {"local_id"}:
                    check("locals." + idx + "." + key, item[key], matches[0][key])
    return dict(checked=len(sample), mismatches=differences)


def ctree_digest(cf, hx, *, checkpoint=None):
    import hashlib
    digest = hashlib.sha256()
    # GUI and idat render typed null and Boolean literals symbolically.
    # Preserve literals, comments, identifiers and all actual local types.
    import re
    text = str(cf)
    substitutions = {"nullptr": "0", "false": "0", "true": "1", "0LL": "0", "0i64": "0"}
    # Compare token boundaries and the underlying tree. Hex-Rays can add
    # braces around one long statement or wrap after an opening parenthesis.
    # A C++ vftable apostrophe must not start a multiline character literal.
    tokens = re.findall(r""""(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|//[^\n]*|/\*[\s\S]*?\*/|\w+|[^\s{}]""", text)
    digest.update(repr([substitutions.get(t, t) for t in tokens]).encode("utf-8"))
    for item in getattr(cf, "treeitems", ()):
        if checkpoint:
            checkpoint()
        # A printed 0/1 can use int in IDALib but the contextual pointer
        # or bool type in idat. Preserve the value and the enclosing types.
        op = item.op
        detail = None
        if item.is_expr():
            expr = item.cexpr
            detail = expr.numval() if op == hx.cot_num else str(expr.type)
        digest.update(repr((op, item.ea, detail)).encode("utf-8"))
    for v in cf.get_lvars():
        if checkpoint:
            checkpoint()
        digest.update(repr((v.defea, hx.print_vdloc(v.location, v.width), v.name, str(v.type()))).encode("utf-8"))
    for w in cf.get_warnings():
        if checkpoint:
            checkpoint()
        digest.update(repr((w.ea, w.id, w.text)).encode("utf-8"))
    return digest.hexdigest()[:24]


class SourceUnavailable(ValueError):
    """A strict snapshot cannot be made from an incomplete source."""

    def __init__(self, total, addr=None):
        self.total, self.addr = total, addr
        super().__init__("Full comparison requires an available Hex-Rays decompiler" if addr is None
                         else f"Full comparison requires source decompilation at {addr}")


def decompilation_snapshot(mode, deadline=None, *, source=False, progress=None):
    """Fingerprint fresh decompilations in IDB order, without storing source text."""
    import time
    import ida_funcs
    import ida_hexrays as h

    if mode not in ("sample", "all"):
        raise ValueError("Expected sample or all for decompilation comparison")
    import ida_auto
    if not ida_auto.auto_wait():
        raise ValueError("Snapshot preparation interrupted")
    total = ida_funcs.get_func_qty()
    if not h.init_hexrays_plugin():
        if mode == "all":
            raise SourceUnavailable(total)
        return dict(mode="unavailable", total=total, entries={})
    indices = range(total) if mode == "all" or total <= 8 else [i * (total - 1) // 7 for i in range(8)]
    # First visits can teach Hex-Rays about a shared callee or global.
    # Materialize the same scope in the same order on both sides.
    flags = h.DECOMP_NO_CACHE | h.DECOMP_NO_WAIT | h.DECOMP_GXREFS_NOUPD
    entry_at = getattr(ida_funcs, "get_func_ea_by_num", None)
    if entry_at is None:
        def entry_at(i):
            return ida_funcs.getn_func(i).start_ea
    addresses = [entry_at(i) for i in indices]
    def fresh(ea):
        try:
            cf = h.decompile(ea, None, flags)
            if cf:
                cf.get_pseudocode()
                return cf
        except h.DecompilationFailure:
            pass
        return None

    def settle():
        if not ida_auto.auto_wait():
            raise ValueError("Snapshot analysis interrupted")
        if total != ida_funcs.get_func_qty() or any(
                entry_at(i) != ea for i, ea in zip(indices, addresses)):
            raise ValueError("Function set changed during snapshot preparation. Retry after analysis.")

    # IDA can queue type propagation as a side effect of decompilation.
    # Drain it before collecting the reference, not on the first reopen.
    for index, ea in enumerate(addresses):
        if deadline and time.monotonic() >= deadline:
            raise TimeoutError("Snapshot preparation deadline expired")
        if progress and (index % 32 == 0 or index + 1 == len(addresses)):
            progress(ea, phase="snapshot_prepare", completed=index, total=len(addresses))
        # A first-pass failure may disappear after analyzing its callees.
        # Only the complete second traversal supplies comparison evidence.
        fresh(ea)
    settle()
    entries = {}
    for index, ea in enumerate(addresses):
        if deadline and time.monotonic() >= deadline:
            raise TimeoutError("Snapshot decompilation deadline expired")
        if progress and (index % 32 == 0 or index + 1 == len(addresses)):
            progress(ea, phase="snapshot_compare", completed=index, total=len(addresses))
        cf = fresh(ea)
        if cf is None and source and mode == "all":
            raise SourceUnavailable(total, hex(ea))
        entries[hex(ea)] = ctree_digest(cf, h) if cf else None
    settle()
    return dict(mode=mode, total=total, entries=entries)


def compare_decompilations(expected, observed):
    left, right = expected["entries"], observed["entries"]
    changed = [addr for addr in sorted(left.keys() | right.keys())
               if addr not in left or addr not in right or left[addr] != right[addr]]
    missing = [addr for addr in left if left[addr] is None or right.get(addr) is None]
    mode = expected["mode"]
    ok = (expected["total"] == observed["total"] and mode == observed["mode"]
          and not changed and (mode != "all" or (not missing and len(left) == expected["total"])))
    compared = len(left) - len(missing)
    status = "mismatch" if not ok else "skipped" if not compared else "partial" if missing else "matched"
    return dict(ok=ok, mode=mode, status=status, total=expected["total"], compared=compared,
                unavailable=len(missing), mismatches=len(changed), examples=(changed or missing)[:20])
