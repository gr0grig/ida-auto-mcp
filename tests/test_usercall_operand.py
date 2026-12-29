from test_decomp_scan_gui import build as build, live_session, pytestmark as pytestmark


def test_usercall_operand_registers(build, tmp_path):
    with live_session(build("decomp_callsite", "x64")) as c:
        addr = c.exports["three_values"]
        site = c.python(f"""import idautils,idc
print(hex(next(x for x in idautils.FuncItems({addr}) if idc.print_insn_mnem(x)=='call')))""")
        inspect = f"""import ida_typeinf as t,ida_nalt
ptr=t.tinfo_t()
print(str(ptr) if ida_nalt.get_op_tinfo(ptr,{site},0) else '-')"""
        before = c.python(inspect)
        args = "(int *row@<rcx>, const unsigned char *source@<rdx>, void *context@<r9>)"
        edit = dict(kind="callsite", addr=site)
        decl = "__int64 (__usercall *@<rax>)" + args
        for ty in [decl, decl.replace("*@", "*slot@"), "void (__usercall *)" + args,
                   decl.replace("__usercall", "__userpurge"),
                   decl.replace("__int64", "int64_t").replace("unsigned char", "uint8_t")]:
            row, = c.call("set_type", edits=dict(edit, ty=ty, preview=True))
            assert row["ok"] and not row["applied"] and row["argument_count"] == 3, row
            assert all(f"@<{reg}>" in row["type"] for reg in ("rcx", "rdx", "r9"))
            assert ("@<rax>" in row["type"]) == (not ty.startswith("void"))
            assert c.python(inspect) == before
        for bad in [decl.replace("rax", "badreg"), decl.replace("rax>)", "rax>)@<rdx>"),
                    decl.replace("r9", "badreg")]:
            row, = c.call("set_type", edits=dict(edit, ty=bad, preview=True))
            assert not row["ok"] and not row.get("applied"), row
            assert c.python(inspect) == before
        row, = c.call("set_type", edits=dict(edit, ty=decl))
        assert row["ok"] and row["applied"], row
        stored = c.python(inspect)
        assert stored == row["type"]
        again, = c.call("set_type", edits=dict(edit, ty=stored, preview=True))
        assert again["ok"] and again["type"] == stored
        path = tmp_path / "registers.i64"
        assert c.call("idb_save", path=str(path))["verification"]["ok"]
    with live_session(path, load_exports=False) as c:
        assert c.python(inspect) == stored
