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
        applied = edit(preview=False, expected_type=local["type"], expected_size=4)
        assert applied["ok"] and applied["applied"]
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
        assert signature() == old and not result["applied"] and "preview" in result["error"]
        c.declare("struct ActualRecord { int count; };")
        result = c.call(
            "set_type",
            edits=dict(kind="field", struct="ActualRecord", field="count", ty="unsigned int", preview=True),
        )[0]
        assert not result["applied"] and "expected_type" in result["error"] and "int" in result["error"]
