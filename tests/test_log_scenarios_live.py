"""Headless regressions from MCP traffic. Only disposable compiled inputs."""

from test_decomp_scan_gui import build as build, live_session, pytestmark as pytestmark


def test_exception_names_and_review_limit(build):
    with live_session(build("decomp_callsite")) as c:
        context = c.call("py_context", action="create")["context_id"]
        for options in ({}, {"context_id": context}):
            captured = c.call("py_eval", code="try: assert False\nexcept AssertionError: print(42)", **options)
            assert not captured["stderr"] and captured["stdout"].strip() == "42"
            failure = c.call("py_eval", code="assert False", **options)
            assert failure["stderr"].strip().endswith("AssertionError")
        assert "not allowed" in c.call("py_eval", code="import sys")["stderr"]
        bad = c.server.router.route_request("tools/call", {"name": "review_batch", "arguments": {
            "instance_id": c.instance, "reconfirm": ["abc"] * 335}})
        assert bad["isError"] and "335" in bad["content"][0]["text"] and "100" in bad["content"][0]["text"]


def test_inferred_calls_and_group_preflight(build):
    with live_session(build("decomp_workflow", optimization="/Od")) as c:
        c.declare("struct Table { int (__cdecl *callback)(int arg); };")
        c.types(indirect_use="int __cdecl indirect_use(Table *ops, int i)")
        ea = c.exports["indirect_use"]
        response = c.call("apply_call_types", addrs=[ea, ea], preview=True)
        assert len(response["evidence"]) == len(response["results"]) == 1
        assert response["results"][0]["ok"]
        edit = response["results"][0]["edit"]
        site = edit["addr"]

        def stored():
            return c.python(f"import ida_nalt,ida_typeinf\nprint(ida_nalt.get_op_tinfo(ida_typeinf.tinfo_t(), {site}, 0))")

        assert stored() == "False"
        active = dict(edit, preview=False)
        bad = c.call("set_type", edits=[active, dict(active, addr=ea)], atomic_calls=True)
        assert bad[0]["status"] == "skipped" and bad[0]["blocked_by"] == [1] and "error" not in bad[0]
        assert bad[1]["status"] == "invalid" and bad[1]["error"]
        assert stored() == "False"
        dup = c.call("set_type", edits=[active, active], atomic_calls=True)
        assert all("Duplicate call site" in row["error"] for row in dup)
        assert stored() == "False"
        assert c.call("apply_call_types", addrs=[ea, ea], preview=False)["results"][0]["applied"]
        assert stored() == "True"
