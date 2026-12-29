"""Function prototype changes must preserve saved Hex-Rays settings."""
import pytest
from test_decomp_scan_gui import build as build, live_session, pytestmark as pytestmark


@pytest.mark.parametrize("comments", [False, True])
def test_prototype_vector(build, tmp_path, comments):
    with live_session(build("decomp_callsite", "x64")) as c:
        addr = c.exports["three_values"]
        c.types(three_values="int __fastcall f(int first, int second, int third)")
        c.python(f"""import ida_hexrays as h
ea = {addr}
cf = h.decompile(ea)
cf.get_pseudocode()
u = h.lvar_uservec_t()
h.restore_user_lvar_settings(u, ea)
for i in cf.argidx:
    v = cf.get_lvars()[i]
    entry = h.lvar_saved_info_t()
    entry.ll = h.lvar_locator_t(v.location, v.defea)
    entry.type = v.type()
    if {comments}:
        entry.cmt = 'saved_' + v.name
    u.lvvec.push_back(entry)
h.save_user_lvar_settings(ea, u)
h.mark_cfunc_dirty(ea)
""")
        inspect = f"""import ida_hexrays as h
u = h.lvar_uservec_t()
h.restore_user_lvar_settings(u, {addr})
print([(x.cmt, str(x.type), x.name) for x in u.lvvec])
"""
        before = c.python(inspect)
        assert before.count("'int'") == 3, before
        assert before.count("saved_") == (3 if comments else 0)
        conflict, = c.call("set_type", edits=dict(kind="function", addr=addr, preserve_locals=True,
                           signature="int __fastcall f(unsigned first, int second, int third)"))
        assert not conflict["ok"] and "saved argument 0" in conflict["error"], conflict
        assert c.python(inspect) == before
        row, = c.call("set_type", edits=dict(kind="function", addr=addr, preserve_locals=True,
                      signature="unsigned __fastcall f(int first, int second, int third)"))
        assert row["ok"] and row["saved_locals"] == dict(verified=3, restored=True), row
        assert c.python(inspect) == before
        # A later incompatible edit must roll back the preceding one too.
        edits = [dict(kind="function", addr=addr, preserve_locals=True,
                      signature=f"int __fastcall f({ty} first, int second, int third)")
                 for ty in ("int", "unsigned")]
        rows = c.call("set_type", edits=edits)
        assert all(not r["ok"] and r.get("rolled_back_by") == 1 for r in rows), rows
        assert c.python(inspect) == before
        assert c.python(f"print(idc.get_type({addr}))").startswith("unsigned")
        path = tmp_path / "verified.i64"
        assert c.call("idb_save", path=str(path))["verification"]["ok"]
    with live_session(path, load_exports=False) as c:
        assert c.python(inspect) == before


def test_preserve_existing_argument_refinement(build, tmp_path):
    with live_session(build("decomp_callsite", "x64")) as c:
        addr = c.exports["three_values"]
        signature = "int __fastcall f(int first, void *second, int third)"
        c.types(three_values=signature)
        c.python(f"""import ida_typeinf as t, ida_hexrays as h, ida_nalt
ea = {addr}
ti = t.tinfo_t()
d = t.func_type_data_t()
assert ida_nalt.get_tinfo(ti, ea) and ti.get_func_details(d)
d[0].flags |= t.FAI_HIDDEN
assert ti.create_func(d) and t.apply_tinfo(ea, ti, t.TINFO_DEFINITE)
cf = h.decompile(ea, None, h.DECOMP_NO_CACHE)
cf.get_pseudocode()
arg = cf.get_lvars()[cf.argidx[1]]
entry = h.lvar_saved_info_t()
entry.ll = h.lvar_locator_t(arg.location, arg.defea)
ptr = t.tinfo_t()
assert t.parse_decl(ptr, None, 'int *p;', t.PT_SIL)
entry.type = ptr
entry.cmt = 'refined input'
u = h.lvar_uservec_t()
u.lvvec.push_back(entry)
h.save_user_lvar_settings(ea, u)
h.mark_cfunc_dirty(ea)
""")
        inspect = f"""import ida_typeinf as t, ida_hexrays as h, ida_nalt
ea = {addr}
ti = t.tinfo_t()
d = t.func_type_data_t()
assert ida_nalt.get_tinfo(ti, ea) and ti.get_func_details(d)
assert str(d[1].type) == 'void *'
u = h.lvar_uservec_t()
h.restore_user_lvar_settings(u, ea)
assert len(u.lvvec) == 1 and str(u.lvvec[0].type) == 'int *'
assert u.lvvec[0].cmt == 'refined input'
cf = h.decompile(ea, None, h.DECOMP_NO_CACHE)
cf.get_pseudocode()
arg = cf.get_lvars()[cf.argidx[1]]
assert arg.type().equals_to(u.lvvec[0].type)
assert not u.lvvec[0].ll.compare(h.lvar_locator_t(arg.location, arg.defea))
print(bool(d[0].flags & t.FAI_HIDDEN))
"""
        assert c.python(inspect) == "True"
        edit = dict(kind="function", addr=addr, preserve_locals=True, caller_limit=0)
        planned = dict(edit, signature=signature, verify_locals=True, preview=True)
        inferred = dict(planned)
        del inferred["kind"]
        conflict = dict(inferred, signature=signature.replace("void *", "char *"))
        rows = c.call("set_type", edits=[planned, inferred, conflict], max_output_chars=0)
        assert [x["ok"] for x in rows] == [True, True, False], rows
        assert all(x["preview"] and not x["applied"] and "undo_token" not in x for x in rows)
        assert rows[0]["saved_local_count"] == 1 and rows[0]["proposed_signature"] == rows[1]["proposed_signature"]
        assert "saved argument 1" in rows[2]["error"]
        mixed = c.call("set_type", edits=[planned, dict(edit, signature=signature)])
        assert all(not x["ok"] and not x["applied"] for x in mixed)
        assert c.python(inspect) == "True"
        row, = c.call("set_type", edits=dict(edit, signature=signature))
        assert row["ok"], row
        assert c.python(inspect) == "False"
        row, = c.call("set_type", edits=dict(edit, signature=signature.replace("void *", "char *")))
        assert not row["ok"] and "saved argument 1" in row["error"], row
        assert c.python(inspect) == "False"
        path = tmp_path / "refined.i64"
        assert c.call("idb_save", path=str(path))["verification"]["ok"]
    with live_session(path, load_exports=False) as c:
        assert c.python(inspect) == "False"
