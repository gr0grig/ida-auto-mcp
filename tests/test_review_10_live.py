"""End-to-end regressions on throwaway databases only."""
import hashlib
from test_decomp_scan_gui import build as build, live_session, pytestmark as pytestmark

from ida_auto_mcp.filelock import FileLock


def test_context_cache_and_snapshot(build, tmp_path):
    with live_session(build("decomp_callsite")) as c:
        addr = c.exports["one_value"]
        ctx = c.call("py_context", action="create")["context_id"]
        script = """class V(ida_hexrays.ctree_visitor_t):
    def count(self):
        i = 0
        for n in range(3):
            i += n
        while i < 5:
            i += 1
        return i
x = V(0).count()
print(x, re.match("a", "ab") is not None, "count" in dir(V))
"""
        response = c.call("py_eval", code=script, context_id=ctx)
        assert response["stdout"].strip() == "5 True True", response["stderr"]
        with FileLock(c.server.registry.lock_path):
            c.server.registry._cached_data = None
            assert c.call("py_eval", code="print(x)", context_id=ctx)["stdout"].strip() == "5"
        assert c.call("py_eval", code="print(x)", context_id=ctx)["stdout"].strip() == "5"
        c.call("refresh_caches")
        assert not c.call("server_health")["metadata_caches"]["functions"]["cache_dirty"]
        c.python(f"assert idc.set_name({addr}, 'rechecked_function')")
        assert c.call("server_health")["metadata_caches"]["functions"]["cache_dirty"]
        assert "rechecked_function" in str(c.call("list_funcs", queries=[dict(count=100)]))
        g = c.exports["active_kernel"]
        c.declare("struct OversizedRecord { unsigned char bytes[32]; };")
        c.python(f"""t=ida_typeinf.tinfo_t()
assert t.get_named_type(None, 'OversizedRecord')
assert ida_nalt.set_tinfo({g}, t)
assert idc.get_item_size({g}) < 32""")
        path = tmp_path / "snapshot.i64"
        saved = c.call("idb_save", path=str(path))
        assert saved["size_bytes"] == path.stat().st_size
        assert saved["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
        audit = saved["data_integrity"]
        assert audit["complete"] and audit["mismatches"] >= 1, saved
        assert any(row["addr"] == g and row["declared"] == 32 for row in audit["examples"])


def test_signature_names_and_atomic_errors(build):
    with live_session(build("decomp_callsite", "x64")) as c:
        addr = c.exports["three_values"]
        c.types(three_values="int __fastcall f(int first, int second, int third)",
                one_value="int __fastcall f(int value)")
        edit = dict(kind="function", addr=addr, preserve_locals=True, verify_locals=True)
        for signature in ("int __fastcall f(unsigned a1, int a2, int a3)",
                          "int __fastcall(unsigned, int, int)",
                          "int __fastcall A::B::B(unsigned first, int second, int third)",
                          "int __fastcall A::B::~B(unsigned first, int second, int third)"):
            row, = c.call("set_type", edits=dict(edit, signature=signature))
            assert row["ok"] and not row["lost_names"], row
            for name in ("first", "second", "third"):
                assert name in row["stored_signature"]
        edits = [dict(edit, signature="int __fastcall f(int first, int second, int third)"),
                 dict(edit, addr=c.exports["one_value"], signature="int __fastcall f(int renamed)")]
        rows = c.call("set_type", edits=edits, max_output_chars=0)
        assert all(not r["ok"] and r.get("rolled_back_by") == 1 and "stored_signature" not in r
                   for r in rows), rows
        assert "allow_rename" in rows[0]["error"]
        assert "unsigned" in c.python(f"print(idc.get_type({addr}))")


def test_declaration_diagnostics_and_templates(build):
    with live_session(build("decomp_callsite", "x64")) as c:
        c.declare("struct Demo::Node { int x; };")
        row, = c.call("declare_type", decls="struct Demo::Node;\nstruct Demo::Table { void (__fastcall *fn)(Demo::Node *this); };",
                      expected_layouts=dict(name="Demo::Table", size=8))
        assert row["ok"] and row["skipped_forwards"] == ["Demo::Node"], row
        row, = c.call("declare_type", decls="struct Demo::Slot { Demo::Missing *value; };")
        assert not row["ok"] and "Demo::Missing" in row["error"], row
        name = "Demo::Tree<unsigned __int64, unsigned int>"
        c.declare("struct " + name + " { unsigned __int64 key; };")
        row, = c.call("declare_type", decls="struct Holder { " + name + " tree; };",
                      expected_layouts=dict(name="Holder", size=8))
        assert row["ok"], row
        addr = c.exports["one_value"]
        for proto in ("Demo::Node *__fastcall Demo::Node::Node(Demo::Node *this)",
                      "__int64 __fastcall Demo::Node::~Node(Demo::Node *this)",
                      "__int64 __fastcall(Demo::Node *)"):
            c.edit("set_type", edits=dict(kind="function", addr=addr, signature=proto))


def test_hidden_local_and_global_identity(build):
    with live_session(build("decomp_callsite", "x64")) as c:
        addr = c.exports["three_values"]
        c.types(three_values="int __fastcall f(int first, int second, int third)")
        variables = c.call("list_locals", addr=addr)["locals"]
        hidden = next(v for v in variables if not v["name"] and not v["visible"])
        ops = [dict(func_addr=addr, old=v, new=n) for v, n in
               [(hidden["local_id"], "hiddenName"), ("first", "index2"), ("v99", "absent")]]
        result = c.call("rename", batch=dict(local=ops))
        assert result["local_verified"] == 1, result
        rows = result["local"]
        assert "not visible" in rows[0]["error"] and rows[1]["name_after"] == "index2"
        assert "hiddenName" not in str(rows[2]["candidates"]) and "index2" in str(rows[2]["candidates"])
        assert "prototype_synced" in rows[1]
        local, = c.call("set_type", edits=dict(addr=addr, kind="local", variable="index2", ty="unsigned int"))
        assert local["ok"] and ("prototype_edit" in local or local["prototype_synced"]), local
        if not local["prototype_synced"]:
            c.edit("set_type", edits=local["prototype_edit"])
        actual = c.python(f"print(idc.get_type({addr}))")
        assert "unsigned int index2" in actual, (local, actual)
        glob = c.exports["active_kernel"]
        c.python(f"assert idc.set_name({glob}, 'keptGlobal')")
        c.declare("struct NamedGlobal { int a, b; };")
        row, = c.call("set_type", edits=dict(kind="global", addr=glob, ty="NamedGlobal"))
        assert row["ok"] and row["name"] == "keptGlobal", row
