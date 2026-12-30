"""Invalid request shapes seen in live logs, replayed against a disposable database."""

from test_decomp_scan_gui import build as build, live_session, pytestmark as pytestmark


def tool(c, name, /, **args):
    reply = c.server.server.registry.dispatch(
        dict(
            jsonrpc="2.0",
            id=71,
            method="tools/call",
            params=dict(name=name, arguments=dict(instance_id=c.instance, **args)),
        )
    )["result"]
    return reply


def test_bad_row_shapes(build):
    with live_session(build("decomp_extended", optimization="/Od")) as c:
        live = {
            row["name"]: row
            for row in c.server._discover_ida_tools(c.server.registry.get_instance(c.instance))
        }
        for name, field, required in [
            ("remove_unused_arguments", "items", {"addr", "indices"}),
            ("build_struct", "fields", {"name", "offset", "ty"}),
            ("audit_vtables", "tables", {"name"}),
        ]:
            schema = live[name]["inputSchema"]["properties"][field]["items"]
            assert set(schema["required"]) == required
        addr = c.exports["read_index"]
        c.types(read_index="int __cdecl read_index(unsigned int x);")
        cases = [
            ("remove_unused_arguments", dict(items=[dict(addr=addr, index=0)], preview=True), "indices"),
            ("remove_unused_arguments", dict(items=[dict(addr=addr, positions=[0])]), "indices"),
            ("remove_unused_arguments", dict(items=[dict(addr=addr, registers=["eax"])]), "indices"),
            ("remove_unused_arguments", dict(items=[dict(addr=addr, indices=[[0]])]), "indices"),
            ("audit_vtables", dict(tables=[dict(addr=addr, struct="Example")]), "name"),
            ("audit_vtables", dict(tables=[dict(addr=addr, type="Example")]), "name"),
            ("audit_vtables", dict(tables=[dict(name="Example", expected={"bad-offset": "M"})]), "expected"),
            (
                "build_struct",
                dict(name="TestStruct", fields=[dict(name="value", offset=0, type="int")]),
                "ty",
            ),
            ("build_struct", dict(name="TestStruct", fields=[dict(name="value", ty="int")]), "offset"),
        ]
        interior = hex(int(addr, 16) + 1)
        cases.extend(
            [
                (
                    "apply_constants",
                    dict(addrs=[interior], enum_name="Choice", members=["First"], preview=True),
                    "addrs[0]",
                ),
                ("apply_call_types", dict(addrs=[addr, interior], preview=True), "addrs[1]"),
                ("field_accesses", dict(addrs=[addr, interior], struct="Example", field="first"), "addrs[1]"),
            ]
        )
        for name, args, key in cases:
            result = tool(c, name, **args)
            assert result.get("isError"), result
            message = result["content"][0]["text"]
            assert key in message and "Internal Error" not in message, (name, message)
        row = c.call("build_struct", name="TestStruct", fields=[dict(name="value", offset=0, ty="int")])
        assert row["size"] == 4 and not row["applied"]


def test_no_write_on_preview(build):
    with live_session(build("decomp_extended", optimization="/Od")) as c:
        addr = c.exports["read_index"]

        def frame():
            return c.call("stack_frame", addrs=addr)[0]["vars"]

        before = frame()
        local = next(v for v in before if v["name"].startswith("var_") and int(v["size"], 0) == 4)
        args = dict(kind="stack", addr=addr, name=local["name"], ty="float", preview=True)

        def edit(**changes):
            return c.call("set_type", edits={**args, **changes})[0]

        row = edit()
        assert frame() == before, row
        assert row["ok"] and not row["applied"] and row["preview"]
        assert row["current_type"] == local["type"] and row["requested_type"] == "float"
        for changes in (dict(expected_type="double"), dict(expected_size=8), dict(name="", variable="wrong")):
            row = edit(**changes)
            assert not row["ok"] and not row["applied"] and row["error"]
        row = c.call(
            "set_type", edits=dict(kind="stack", addr=addr, variable=local["name"], ty="float", preview=True)
        )[0]
        assert "name" in row["error"] and not row["applied"]
        assert frame() == before
        for preview in (True, False):
            oversized = edit(ty="unsigned char[4096]", preview=preview)
            assert not oversized["ok"] and not oversized["applied"]
            assert oversized["available_size"] < 4096
            assert oversized["frame_limit"] == oversized["frame_offset"] + oversized["available_size"]
            assert frame() == before
        applied = edit(preview=False, expected_type=local["type"], expected_size=4)
        assert applied["ok"] and applied["applied"]
        assert applied["verified"] and applied["stored_type"] == "float" and applied["stored_size"] == 4
        assert next(v for v in frame() if v["name"] == local["name"])["type"] == "float"
        c.types(read_index="int __cdecl read_index(unsigned int x);")

        def signature():
            return c.python(f"print(idc.get_type({addr}))")

        old = signature()
        result = c.call(
            "set_type",
            edits=dict(
                kind="function", addr=addr, preview=True, signature="float __cdecl read_index(float x);"
            ),
        )[0]
        assert signature() == old and not result["applied"] and result["ok"]
        assert result["preview_mode"] == "preflight" and "float" in result["proposed_signature"]
        assert "stored_signature" not in result
        c.declare("struct ActualRecord { int count; };")
        result = c.call(
            "set_type",
            edits=dict(kind="field", struct="ActualRecord", field="count", ty="unsigned int", preview=True),
        )[0]
        assert not result["applied"] and "expected_type" in result["error"] and "int" in result["error"]


def test_sdk_hints_and_property_access(build):
    with live_session(build("decomp_extended", optimization="/Od")) as c:
        addr = c.exports["read_index"]
        c.types(read_index="int __cdecl read_index(unsigned int x);")
        ctx = c.call("py_context", action="create")["context_id"]

        def run(script):
            return c.call("py_eval", code=script, context_id=ctx)

        state = run(f"""
tif=ida_typeinf.tinfo_t()
assert ida_nalt.get_tinfo(tif, {addr})
details=ida_typeinf.func_type_data_t()
assert tif.get_func_details(details)
cf=ida_hexrays.decompile({addr})
local=cf.get_lvars()[0]
seen=0
""")
        assert not state["stderr"], state
        failed = run("d=ida_typeinf.udt_type_data_t()\nassert tif.get_udt_details(d)")
        assert "AssertionError" in failed["stderr"] and "tif.is_udt()" in failed["stderr"], failed
        assert "tif.is_udt()" not in run("assert False  # tif.get_udt_details(d)")["stderr"]
        assert "tif.is_udt()" not in run("assert tif.get_udt_details(d) or False")["stderr"]
        legacy = str(c.call("server_health")["ida_version"]).startswith(("9.0", "9.1"))
        cc, alternative = ("details.cc", "details.get_explicit_cc()") if legacy else ("details.get_explicit_cc()", "details.cc")
        assert "mcp_cc(details)" in run(alternative)["stderr"]
        expected = "details.cc & ida_typeinf.CM_CC_MASK" if legacy else cc
        assert not run(f"assert mcp_cc(details) == ({expected})")["stderr"]
        assert "mcp_cc expects" in run("mcp_cc(tif)")["stderr"]
        standalone = c.call("py_eval", code=f"""
t=ida_typeinf.tinfo_t()
assert ida_nalt.get_tinfo(t, {addr})
details=ida_typeinf.func_type_data_t()
assert t.get_func_details(details)
assert mcp_cc(details) == ({expected})
print(mcp_cc(details))
""")
        assert not standalone["stderr"] and standalone["stdout"].strip().isdigit(), standalone
        for line, hint in [
            (alternative, cc),
            ("ida_typeinf.reg_info_t()", "ida_idp.reg_info_t()"),
            ("ida_typeinf.get_tinfo(tif,0)", "ida_nalt.get_tinfo"),
            ("ida_bytes.has_user_type(0)", "ida_nalt.is_userti"),
            ("tif.get_final_type()", "get_realtype()"),
            ("ida_typeinf.argloc_t().get_scattered()", "loc.scattered()"),
            ("local.is_overlapped_var()", "without parentheses"),
            ("local.has_user_name()", "without parentheses"),
            ("local.has_user_type()", "without parentheses"),
            ("type(local)", "mcp_type_name"),
            ("from collections import Counter", "mcp_counts"),
        ]:
            reply = run("seen+=1\n" + line)
            assert hint in reply["stderr"] and "Traceback" in reply["stderr"], (line, reply)
        reply = run(f"""
import ida_typeinf as ti
seen+=1
assert ti.get_ordinal_qty(None)==ti.get_ordinal_limit(None)
seen+=1
assert tif.get_type_alignment()==tif.get_alignment()
assert seen==13
assert mcp_type_name(ida_idp.reg_info_t())=="reg_info_t"
assert mcp_type_name(local)=="lvar_t"
assert isinstance({cc},int)
assert ida_typeinf.get_ordinal_limit(None)>=0
assert ida_nalt.get_tinfo(tif,{addr})
assert ida_nalt.is_userti({addr})
assert tif.get_realtype() and tif.get_alignment()>=0
assert all(isinstance(x,bool) for x in (local.is_overlapped_var,local.has_user_type,local.has_user_name))
print(mcp_counts(mcp_type_name(v) for v in cf.get_lvars()))
""")
        assert not reply["stderr"] and "lvar_t" in reply["stdout"], reply


def test_union_references_audit_and_global_size_guard(build):
    with live_session(build("decomp_extended", optimization="/Od")) as c:
        c.declare("union FieldScratch { int scalar; char raw[4]; };",
                  "struct InputOps { void (*destroy)(void); };")
        refs = c.call("xrefs_to_field", queries=[dict(struct="FieldScratch", field=f)
                                                 for f in ("scalar", "raw", "missing")])
        assert len(refs) == 3 and all(not row.get("error") for row in refs[:2])
        assert "not found" in refs[2]["error"]
        tables = [dict(name="InputOps", expected={"0": "destroy"})]
        assert "findings" in c.call("audit_vtables", tables=tables, timeout_sec=120)
        assert tool(c, "audit_vtables", tables=tables, timeout_sec=0)["isError"]
        address = c.exports["blob"]
        edit = dict(kind="global", addr=address, ty="void (*)(void)", expected_size=1, allow_resize=True)
        before = c.python(f"print(idc.get_type({address}), idc.get_item_size({address}))")
        preview = c.call("set_type", edits=dict(edit, preview=True))[0]
        assert preview["ok"] and not preview["applied"] and not preview["size_matches"]
        assert not preview["can_apply"] and preview["requested_size"] == 4
        failure = c.call("set_type", edits=edit)[0]
        assert not failure["ok"] and "Expected 1 bytes" in failure["error"]
        assert before == c.python(f"print(idc.get_type({address}), idc.get_item_size({address}))")


def test_sdk_hints_operand_type_and_member_by_name(build):
    with live_session(build("decomp_extended", optimization="/Od")) as c:
        addr = c.exports["read_index"]
        c.declare("struct MemberLookupExample { int first; int second; };")
        setup = """
import ida_typeinf as ti, ida_nalt, ida_idaapi
tif = ti.tinfo_t()
assert tif.get_named_type(None, 'MemberLookupExample')
"""
        for line, hint in [
            (f"ti.get_op_tinfo(ti.tinfo_t(), {addr}, 0)", "ida_nalt.get_op_tinfo(tif, ea, opnum)"),
            ("tif.get_udm_by_name('first')", "index, member = tif.get_udm(name). Check member is not None and index >= 0"),
        ]:
            reply = c.call("py_eval", code=setup + line)
            assert "AttributeError" in reply["stderr"] and hint in reply["stderr"], reply
        c.python(setup + f"""
index, member = tif.get_udm('first')
assert index == 0 and member.name == 'first'
assert tif.get_udm_tid(index) != ida_idaapi.BADADDR
assert tif.get_udm('missing') == (-1, None)
assert isinstance(ida_nalt.get_op_tinfo(ti.tinfo_t(), {addr}, 0), bool)
""")
