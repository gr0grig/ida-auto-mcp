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
            from ida_multi_mcp.ida_mcp.utils import local_id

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
