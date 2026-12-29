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
