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


def test_compact_identity_and_repeated_python_output(build):
    import json
    from test_debug_logs import policy, rows
    with live_session(build("decomp_callsite")) as c:
        identity = c.call("server_health", identity_only=True)
        assert identity["module"] == "decomp_callsite.dll" and identity["bits"] == 32
        assert identity["input_fingerprint"]["digest"] == c.python("print(ida_nalt.retrieve_input_file_sha256().hex())")
        assert identity["function_count"] == int(c.python("print(ida_funcs.get_func_qty())"))
        assert identity["auto_analysis_ready"] and "metadata_caches" not in identity
        assert c.call("server_health")["status"] == "ok"

        policy(c.server, action="enable", level="full", instance_id=c.instance)
        code = "[{'error': 'ordinary data', 'name': ida_funcs.get_func_name(ida_funcs.getn_func(i).start_ea)} for i in range(10)]"
        request = dict(code=code, json_result=True)
        first = c.call("py_eval", if_digest="new", **request)
        assert len(first["result"]) == 10 and not first["unchanged"]
        repeat = c.call("py_eval", if_digest=first["digest"], **request)
        assert repeat == {"unchanged": True, "digest": first["digest"]}
        assert all(not e["failed"] for e in rows(c.server) if e["event"] == "response")
        cap = c.call("py_eval", code="['Ж'*20000]", json_result=True, if_digest="new", max_output_chars=0)
        assert cap["result"] == ["Ж"*20000]
        same = c.call("py_eval", code="['Ж'*20000]", json_result=True, if_digest=cap["digest"])
        assert same["unchanged"] and len(json.dumps(same)) < 128
        large = c.call("py_eval", code="{str(i): i for i in range(4000)}", json_result=True,
                       if_digest="new", max_output_chars=400)
        assert large["truncated"] and len(large["digest"]) == 64 and len(json.dumps(large)) < 400
        stored = c.server.server.registry.methods["tools/call"](
            name="get_cached_output", arguments=dict(cache_id=large["cache_id"], offset=0, size=0))
        data = json.loads(stored["structuredContent"]["chunk"])
        assert len(data["result"]) == 4000 and data["digest"] == large["digest"]
        c.call("py_eval", code="assert False", json_result=True, if_digest=cap["digest"])
        assert rows(c.server)[-1]["failed"]
