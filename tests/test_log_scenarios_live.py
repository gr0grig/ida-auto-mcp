"""Headless regressions from MCP traffic. Only disposable compiled inputs."""

import pytest

from test_decomp_scan_gui import build as build, live_session, pytestmark as pytestmark


def test_disasm_full_comments_are_page_local(build):
    with live_session(build("decomp_callsite", optimization="/Od")) as c:
        addr = c.exports["raw_value"]
        second = c.python(f"""
import idautils, ida_bytes
a, b = list(idautils.FuncItems({addr}))[:2]
assert ida_bytes.set_cmt(a, 'first\\nsecond  line', False)
assert ida_bytes.set_cmt(a, 'shared', True)
assert ida_bytes.set_cmt(b, 'next', False)
print(hex(b))
""").strip()
        opts = dict(addr=addr, max_instructions=1, include_total=True)
        plain = c.call("disasm", **opts)
        page = c.call("disasm", **opts, include_comments=True)
        assert page.pop("comments") == {addr: dict(line="first\nsecond  line", repeatable="shared")}
        assert plain == page
        more = c.call("disasm", **opts, offset=1, include_comments=True)
        assert more["comments"] == {second: dict(line="next")}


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
        response = c.call("apply_call_types", addrs=[ea, ea], preview=True, timeout_sec=600)
        assert len(response["evidence"]) == len(response["results"]) == 1
        assert response["results"][0]["ok"]
        edit = response["results"][0]["edit"]
        site = edit["addr"]

        def stored():
            return c.python(f"import ida_nalt,ida_typeinf\nprint(ida_nalt.get_op_tinfo(ida_typeinf.tinfo_t(), {site}, 0))")

        assert stored() == "False"
        for budget in (0, 901):
            invalid = c.server.router.route_request("tools/call", {"name": "apply_call_types", "arguments": {
                "instance_id": c.instance, "addrs": [ea], "preview": False, "timeout_sec": budget}})
            assert invalid["isError"] and "timeout_sec" in invalid["content"][0]["text"]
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


def test_callsite_rollback_reads_back_every_site(build):
    with live_session(build("decomp_callsite")) as c:
        c.declare("typedef unsigned (__cdecl *RollbackUnary)(int);")
        entry = c.exports["grouped_calls"]
        sites = c.python(f"import idautils,idc\nprint(' '.join(hex(e) for e in idautils.FuncItems({entry}) if idc.print_insn_mnem(e)=='call'))").split()
        assert len(sites) == 2
        edits = [dict(kind="callsite", addr=site, ty="RollbackUnary") for site in sites]
        for site in sites:
            target = c.python(f"import idautils\nprint(hex(next(idautils.CodeRefsFrom({site}, False))))")
            c.edit("set_type", edits=dict(kind="function", addr=target, signature="int __cdecl f(int x)"))

        def present():
            return c.python("import ida_nalt as n,ida_typeinf as t\nprint([n.get_op_tinfo(t.tinfo_t(),e,0) for e in "
                            + str([int(s, 16) for s in sites]) + "])")

        assert present() == "[False, False]"
        try:
            # Change the second site, then report a write failure. Both writes must roll back.
            c.python(f"""import ida_nalt as n
n._rc_set = n.set_op_tinfo
n._rc_del = n.del_op_tinfo
n.set_op_tinfo = lambda ea, op, ty: n._rc_set(ea, op, ty) and ea != {sites[1]}""")
            rows = c.call("set_type", edits=edits, atomic_calls=True)
            assert [r["status"] for r in rows] == ["aborted", "failed"]
            assert rows[0]["blocked_by"] == [1] and "rejected" in rows[0]["error"]
            assert present() == "[False, False]"
            # The SDK claims to delete the second type. Readback must catch the lie.
            c.python(f"""import ida_nalt as n
n.del_op_tinfo = lambda ea, op: True if ea == {sites[1]} else n._rc_del(ea, op)""")
            rows = c.call("set_type", edits=edits, atomic_calls=True)
            assert all(not r["ok"] and r["status"] == "rollback_failed" and not r["rollback_verified"] for r in rows)
            assert rows[0]["applied"] is False and rows[1]["applied"] is None
            assert list(rows[0]["rollback_errors"]) == [sites[1]]
            assert present() == "[False, True]"
        finally:
            c.python(f"""import ida_nalt as n
n.set_op_tinfo = n._rc_set
n.del_op_tinfo = n._rc_del
n.del_op_tinfo({sites[1]},0)
del n._rc_del, n._rc_set""")
        assert present() == "[False, False]"


def test_review_batch_retries_validate_without_rewriting(build):
    with live_session(build("decomp_callsite")) as c:
        addr = c.exports["one_value"]
        c.python(f"assert ida_name.set_name({addr}, 'unknown_libname_7')")
        row, = c.scan(addrs=addr, kinds="placeholder_name")["findings"]
        item = dict(row, note="Verified fixture name")
        key = c.call("review_batch", items=[item])["reviews"][0]["review_id"]
        def saved(**filters):
            return c.call("review_finding", action="list", **filters)
        assert saved(review_id=key)["reviews"][0]["note"] == item["note"]
        assert saved(review_id="absent")["total"] == 0
        assert saved(review_id=key, rule="return_cast")["total"] == 0
        assert saved(function=row["function"], addr=row["ea"], rule=row["rule"])["total"] == 1
        assert saved(addr=hex(int(row["ea"], 16) + 1))["total"] == 0
        assert saved(review_id=key, offset=1) == dict(reviews=[], total=1, next_offset=None)
        assert key in {r["review_id"] for r in saved()["reviews"]}
        c.python("""
import ida_netnode as nn
nn._original_write = nn.netnode.setblob
nn._writes = 0
def count_write(self, *args, module=nn):
    if len(args) >= 3 and args[2] == "R":
        module._writes += 1
    return module._original_write(self, *args)
nn.netnode.setblob = count_write
""")
        try:
            def writes():
                return int(c.python("import ida_netnode as nn; print(nn._writes)"))
            assert c.call("review_batch", reconfirm=[key])["saved"] == 1
            assert c.call("review_batch", items=[item], failures_only=True)["saved"] == 1
            assert writes() == 0
            stale = dict(item, evidence="stale")
            assert c.call("review_batch", items=[stale], partial=True)["skipped"] == 1
            assert writes() == 0
            changed = dict(item, note="Updated fixture note")
            assert c.call("review_batch", items=[changed])["saved"] == 1
            assert writes() == 1
            assert c.call("review_finding", action="reconfirm", review_id=key)["note"] == changed["note"]
            assert writes() == 1
            c.edit("set_type", edits={"kind": "function", "addr": addr, "signature": "int __cdecl sample(int test)"})
            assert c.scan(addrs=addr, kinds="placeholder_name")["findings"][0]["review_state"] == "reopened"
            assert c.call("review_batch", reconfirm=[key])["saved"] == 1
            assert writes() == 2
            c.python("""import ida_netnode as nn
node = nn.netnode("$ ida_auto_mcp.finding_reviews.v1")
node.altset(0, 0)
assert not node.altval(0)""")
            assert c.call("review_batch", reconfirm=[key])["saved"] == 1
            assert writes() == 3
            c.python('import ida_netnode as nn; assert nn.netnode("$ ida_auto_mcp.finding_reviews.v1").altval(0)')
        finally:
            c.python("""import ida_netnode as nn
nn.netnode.setblob = nn._original_write
del nn._writes, nn._original_write""")


def test_single_function_review_batch(build):
    with live_session(build("decomp_callsite")) as c:
        c.python("""
import ida_bytes, ida_funcs, ida_problems, ida_segment, ida_ua
start = 0x30000000
assert ida_segment.add_segm(0, start, start + 0x1000, "test_code", "CODE")
ida_bytes.put_bytes(start, b'\\x90' * 170 + b'\\xc3')
for i in range(171):
    assert ida_ua.create_insn(start + i) == 1
assert ida_funcs.add_func(start, start + 171)
for i in range(170):
    ida_problems.remember_problem(ida_problems.PR_ILLADDR, start + i, "fixture")
""")
        addr = "0x30000000"
        def scan():
            return c.call("decomp_scan", addrs=[addr], kinds=["ida_problem"],
                          limit=500, include_reviewed=True, max_output_chars=0)["findings"]

        items = [dict(row, note="Checked fixture boundary") for row in scan() if "fixture" in row["evidence"]]
        assert len(items) == 170
        def reject(**args):
            result = c.server.router.route_request("tools/call", {"name": "review_batch", "arguments": {
                "instance_id": c.instance, **args}})
            assert result["isError"], result

        reject(function_items=items + [dict(items[0], function="0x30000001")], partial=True)
        reject(function_items=items, items=items[:1])
        reject(function_items=items, reconfirm=["invalid"])
        reject(function_items=items * 3)
        reject(function_items=[dict(items[0], function="0x30000001")])
        for changes in (dict(evidence=False), dict(subject=[]), dict(related_addrs=""),
                        dict(related_addrs=[True]), dict(rule=[]), dict(function=False),
                        dict(ea=False), dict(addr="0x30000001")):
            invalid = [items[1], dict(items[0], **changes)]
            reject(items=invalid, partial=True)
            reject(function_items=invalid, partial=True)
        assert not any(row.get("review_state") == "reviewed" for row in scan())
        items[0].update(addr=int(addr, 16), related_addrs=[addr, int(addr, 16)])
        stale = items[:-1] + [dict(items[-1], evidence="stale")]
        def groups(source):
            return [dict(function=addr, rule="ida_problem", rows=[
                [x["ea"], x.get("subject", ""), x["evidence"], x["note"], x.get("related_addrs", [])]
                for x in part]) for part in (source[:100], source[100:])]

        packed = groups(items)
        shared = dict(function=addr, rule="ida_problem", match=packed[0]["rows"][0][1:3],
                      rows=[[x["ea"], x["note"], x.get("related_addrs", [])] for x in items])
        for bad in (dict(match=[]), dict(match=[None, "x"]), dict(match=["", " "]),
                    dict(match=["", "x", "y"]), dict(site=["x", "", "y"]),
                    dict(rows=[[addr]]), dict(rows=[[addr, " "]]),
                    dict(rows=[[addr, "x", False]]), dict(rows=[[addr, "x", [True]]])):
            reject(groups=[packed[0], dict(shared, **bad)], partial=True)
        reject(groups=[dict(shared, match=["", "stale"])])
        for prefix in (None, False, [], "  ", "x" * 1025):
            reject(groups=[packed[0], dict(packed[1], note_prefix=prefix)], partial=True)
        for suffix in (None, False, "", "  "):
            reject(groups=[packed[0], dict(packed[1], note_prefix="Checked ",
                                          rows=[[*packed[1]["rows"][0][:3], suffix]])], partial=True)
        reject(groups=[dict(packed[0], prefix="typo")])
        for option in (dict(items=items[:1]), dict(function_items=items), dict(reconfirm=["invalid"]),
                       dict(forget=["invalid"])):
            reject(groups=packed, **option)
        for invalid in ([], packed * 3, packed + packed[:1], groups(stale),
                        [dict(packed[0], function="0x30000001")], [dict(packed[0], rule="bad")]):
            reject(groups=invalid)
        for row in ([], [addr, "", "", "note"], [addr, "", "test", "note", False],
                    [addr, "", "test", "note", [False]], [addr, "", "test", "note", [], "extra"]):
            reject(groups=[packed[0], dict(packed[1], rows=[row])], partial=True)
        reject(function_items=stale)
        reject(function_items=items, verbose=True, failures_only=True)
        reject(function_items=stale, failures_only=True)
        reject(function_items=stale, summary_only=True)
        reject(function_items=items, summary_only=True, verbose=True)
        reject(function_items=items, summary_only=True, failures_only=True)
        reject(function_items=[items[0], dict(items[1], related_addrs=[1, True])],
               partial=True, summary_only=True)
        reject(function_items=items + items[:1])
        assert not any(row.get("review_state") == "reviewed" for row in scan())
        partial = c.call("review_batch", function_items=stale, partial=True, max_output_chars=0)
        assert partial["saved"] == 169 and partial["skipped"] == 1
        compact = c.call("review_batch", function_items=stale, partial=True, failures_only=True, max_output_chars=0)
        assert compact == dict(saved=169, skipped=1, total=170, reviews=[partial["reviews"][-1]])
        assert compact["reviews"][0]["index"] == 169
        brief = c.call("review_batch", groups=groups(stale), partial=True, summary_only=True)
        assert brief == dict(saved=169, skipped=1, total=170, skipped_indices={"stale": [169]})
        assert c.call("review_batch", groups=groups(stale), partial=True, failures_only=True) == compact
        ok = c.call("review_batch", function_items=items, failures_only=True)
        assert ok == dict(saved=170, skipped=0, total=170, reviews=[])
        assert sum(row.get("review_state") == "reviewed" for row in scan()) == 170
        result = c.call("review_batch", function_items=items, max_output_chars=0)
        assert result["saved"] == len({r["review_id"] for r in result["reviews"]}) == 170
        assert sum(row.get("review_state") == "reviewed" for row in scan()) == 170
        cached = c.call("review_batch", function_items=items, use_cache=True, max_output_chars=0)
        assert cached == result
        assert c.call("review_batch", groups=packed, max_output_chars=0) == result
        assert c.call("review_batch", groups=[shared], max_output_chars=0) == result
        short = dict(shared, rows=[[x["ea"], x["note"]] for x in items[1:]])
        assert c.call("review_batch", groups=[dict(shared, rows=shared["rows"][:1]), short],
                      max_output_chars=0) == result
        stale_match = dict(shared, match=["wrong subject", shared["match"][1]], rows=shared["rows"][:1])
        mismatch = c.call("review_batch", groups=[stale_match, short], partial=True, failures_only=True)
        assert mismatch["saved"] == 169 and mismatch["reviews"][0]["status"] == "stale"
        compressed = groups(items)
        for i, group in enumerate(compressed):
            group["note_prefix"] = f"Проверка {i} — "
            for row in group["rows"]:
                row[3] = row[0]
        assert c.call("review_batch", groups=compressed, failures_only=True) == ok
        expected = {r[0]: g["note_prefix"] + r[0] for g in compressed for r in g["rows"]}
        assert {x["ea"]: x["review_note"] for x in scan() if x.get("review_state") == "reviewed"} == expected
        ids = [row["review_id"] for row in cached["reviews"]]
        reuse = dict(function=addr, rule="ida_problem", review_ids=ids[:100])
        mixed = [reuse, packed[1]]
        for bad in (dict(function="0x30000001"), dict(rule="warning"), dict(note_prefix="x"),
                    dict(review_ids=[]), dict(review_ids=[None]), dict(review_ids=["missing"]),
                    dict(review_ids=ids[:1]*2), dict(review_ids=ids*3)):
            reject(groups=[packed[1], dict(reuse, **bad)], partial=True)
        reject(groups=[reuse, reuse], partial=True)
        reject(groups=[reuse, packed[0]])
        reject(groups=[reuse, groups(stale)[1]])
        assert {x["ea"]: x["review_note"] for x in scan() if x.get("review_state") == "reviewed"} == expected
        assert c.call("review_batch", groups=mixed, max_output_chars=0) == result
        current = [x for x in scan() if x.get("review_state") == "reviewed"]
        assert [x["review_note"] for x in current] == [
            expected[x["ea"]] if i < 100 else items[i]["note"] for i, x in enumerate(current)]
        assert len(current) == 170
        for invalid in ([], ids + ["missing"], ids + ids[:1], ids[:1] + [None], ids * 3):
            reject(forget=invalid)
        for other in (dict(items=items[:1]), dict(reconfirm=ids[:1]), dict(function_items=items),
                      dict(partial=True), dict(verbose=True), dict(failures_only=True), dict(use_cache=True)):
            reject(forget=ids, **other)
        assert sum(row.get("review_state") == "reviewed" for row in scan()) == 170
        removed = c.call("review_batch", forget=ids[:-1])
        assert removed["forgotten"] == 169
        assert [x["review_id"] for x in scan() if x.get("review_state") == "reviewed"] == ids[-1:]
        reject(forget=ids)
        assert c.call("review_batch", function_items=items, failures_only=True) == ok
        assert sum(row.get("review_state") == "reviewed" for row in scan()) == 170
        c.python("import ida_problems as p; p.forget_problem(p.PR_ILLADDR, 0x30000000)")
        reject(function_items=items, use_cache=True)
        reject(groups=[compressed[1], reuse])
        assert all(x["review_note"] == items[0]["note"] for x in scan() if x.get("review_state") == "reviewed")
        stale_ids = c.call("review_batch", groups=[compressed[1], reuse], partial=True, failures_only=True)
        assert stale_ids["saved"] == 169 and stale_ids["skipped"] == 1
        assert stale_ids["reviews"][0]["index"] == 70 and stale_ids["reviews"][0]["status"] == "stale"
        assert sum(row.get("review_state") == "reviewed" for row in scan()) == 169


def test_atomic_declaration_checks_and_rollback(build):
    with live_session(build("decomp_callsite")) as c:
        decls = ["struct BatchPoint { int x, y; };", "struct BatchLine { BatchPoint a, b; };"]
        layouts = [dict(name="BatchPoint", size=8), dict(name="BatchLine", size=16, offsets={"b": 8})]
        def present(name):
            return c.python(f"import ida_typeinf as ti\nprint(int(ti.tinfo_t().get_named_type(None, '{name}')))").strip()

        assert present("BatchPoint") == "0"
        for blocks, checks in [(decls, [layouts[0], dict(layouts[1], size=20)]),
                               ([decls[0], "struct Bad { int ; ; ??? };"], [layouts[0], {}])]:
            result = c.call("declare_type", decls=blocks, expected_layouts=checks, atomic=True)
            assert len(result) == 2 and all(not row["ok"] and row["rolled_back"] for row in result), result
            assert present("BatchPoint") == present("BatchLine") == "0"

        good = c.call("declare_type", decls=decls, expected_layouts=layouts, atomic=True)
        assert [row["block"] for row in good] == [0, 1]
        assert all(row["ok"] and not row["layout"]["mismatches"] for row in good)
        assert present("BatchPoint") == present("BatchLine") == "1"
        reverted = c.call("declare_type", decls=["struct BatchPoint { int x; };", decls[1]],
                          expected_layouts=layouts, atomic=True)
        assert all(not row["ok"] and row["rolled_back"] for row in reverted)
        assert c.python("import ida_typeinf as ti\nt=ti.tinfo_t()\nassert t.get_named_type(None,'BatchPoint')\nprint(t.get_size())").strip() == "8"


def test_manager_crash_worker_lifetime(build):
    import json
    import os
    import subprocess
    import sys
    import pytest
    if sys.platform != "win32":
        pytest.skip("Windows close notifications")
    import _winapi
    from ida_auto_mcp.idalib_win_close import OWNER_PID, request_close

    code = """
import json, os, sys
from ida_auto_mcp.idalib_manager import IdalibManager
from ida_auto_mcp.registry import InstanceRegistry
manager = IdalibManager(InstanceRegistry())
session = manager.spawn_session(sys.argv[1], unsafe=False, persistent=sys.argv[2] == 'True')
print(json.dumps([session['pid'], manager._close_namespace]), flush=True)
sys.stdin.readline()
os._exit(0)
"""
    for persistent in (False, True):
        sample = build("decomp_callsite")
        with subprocess.Popen(
            [sys.executable, "-B", "-c", code, str(sample), str(persistent)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
            env={**os.environ, OWNER_PID: "4294967294"},
            creationflags=subprocess.CREATE_NO_WINDOW,
        ) as manager:
            pid, namespace = json.loads(manager.stdout.readline())
            handle = _winapi.OpenProcess(0x00101000, False, pid)
            try:
                manager.communicate(input="\n", timeout=10)
                assert manager.returncode == 0
                wait = _winapi.WaitForSingleObject
                if persistent:
                    assert wait(handle, 1000) == _winapi.WAIT_TIMEOUT
                    assert request_close(namespace, pid)
                assert wait(handle, 20000) == 0
                assert _winapi.GetExitCodeProcess(handle) == 0
            finally:
                if _winapi.WaitForSingleObject(handle, 0) != 0:
                    request_close(namespace, pid)
                    _winapi.WaitForSingleObject(handle, 20000)
                _winapi.CloseHandle(handle)


def test_split_avx_register_definition(build):
    with live_session(build("decomp_callsite", architecture="x64")) as c:
        c.python("""
import idc, ida_bytes, ida_funcs, ida_segment, ida_ua, ida_auto
start = 0x30000000
assert ida_segment.add_segm(0, start, start + 0x1000, "test_avx", "CODE")
seg = ida_segment.getseg(start)
seg.bitness = 2
seg.update()
# vmovdqu ymm2,[rcx]; vmovdqu ymm3,[rdx]; logical op ymm1,ymm2,ymm3
# vptest ymm1,ymm3; sete al; ret
for k, op in enumerate((0xef,0xdb,0xdf,0xeb)):
    ea=start+32*k
    code=bytes.fromhex("c5 fe 6f 11 c5 fe 6f 1a c5 ed")+bytes([op,0xcb])+bytes.fromhex("c4 e2 7d 17 cb 0f 94 c0 c3")
    ida_bytes.put_bytes(ea,code)
    pos=ea
    while pos<ea+len(code):
        size=ida_ua.create_insn(pos)
        assert size>0
        pos+=size
    assert ida_funcs.add_func(ea,pos)
    assert idc.SetType(ea, "char __fastcall logical_test(const void *left, const void *right);")
ida_auto.auto_wait()
""")
        addrs = [hex(0x30000000 + 32*i) for i in range(4)]
        r = c.call("decomp_scan", addrs=addrs, kinds=["uninitialized_local"], verify_stability=True,
                   include_reviewed=True, max_output_chars=0)
        assert not r["errors"] and not r["unstable_functions"]
        by_addr = {row["function"]: row for row in r["findings"]}
        assert len(r["findings"]) == len(by_addr) == 4
        for a, op in zip(addrs, ("vpxor", "vpand", "vpandn", "vpor")):
            code = c.call("decompile", addr=a)["code"]
            row = by_addr[a]
            if "__asm" in code:
                # 9.2 leaves VPTEST in inline assembly. Its flag is a distinct finding.
                assert "vptest" in code and row["subject"] == "_ZF" and row["status"] == "review"
            else:
                assert row["status"] == "remnant" and row["ea"] == hex(int(a, 16) + 8)
                assert op + " defines all 32 bytes" in row["evidence"]


def test_signature_parameter_diagnostics_do_not_edit(build):
    with live_session(build("decomp_workflow", optimization="/Od")) as c:
        addr = c.exports["indirect_use"]
        ty = "int __cdecl indirect_use(int extra)"
        def read():
            return c.python(f"import idc; print(idc.get_type({addr}))")
        before = read()
        errors = c.call("set_type", edits=[
            dict(kind="function", addr=addr, ty=ty),
            dict(kind="function", addr=addr, signature="  "),
            dict(kind="function", signature=ty),
            dict(kind="bogus", addr=addr, ty=ty),
        ])
        assert len(errors) == 4
        for row, hint in zip(errors, ("signature", "signature", "addr", "Unknown kind")):
            assert row["ok"] is False and row["applied"] is False and hint in row["error"]
        assert read() == before


def test_local_conflict_owner_and_suffix(build):
    with live_session(build("decomp_workflow", optimization="/Od")) as c:
        addr = c.exports["writer"]
        c.types(writer="int __cdecl writer(void *objectPtr, int value)")
        def rename(old, new):
            return dict(func_addr=addr, old=old, new=new)
        rows = c.call("rename", batch=dict(local=[
            rename("objectPtr", "value"), rename("objectPtr", "groupEnd"),
            rename("value", "groupEnd")]))["local"]
        assert rows[1]["ok"], rows
        for index, source in ((0, "existing"), (2, "batch")):
            assert not rows[index]["ok"] and rows[index]["conflict_source"] == source
        assert rows[2]["conflict_local_id"] == rows[1]["local_id"]
        suffixed = c.call("rename", batch=dict(local=[rename("value", "groupEnd")]),
                          suffix_conflicts=True)["local"][0]
        assert suffixed["ok"] and suffixed["name_after"] == "groupEnd_2"
        assert suffixed["local_id"] == rows[0]["conflict_local_id"]


def test_many_call_previews_leave_operands_unchanged(build, tmp_path):
    src = tmp_path / "many_calls.c"
    src.write_text(
        "typedef struct Table { int (__cdecl *callback)(int arg); } Table;\n"
        "__declspec(dllexport) int __cdecl many(Table *ops, int i){\n"
        + "".join(f"i=ops->callback(i+{i});\n" for i in range(90))
        + "return i;}"
    )
    with live_session(build(str(src), optimization="/Od")) as c:
        c.declare("struct Table { int (__cdecl *callback)(int arg); };")
        c.types(many="int __cdecl many(Table *ops, int i)")
        a = c.exports["many"]
        x = c.call("apply_call_types", addrs=[a], preview=True, max_output_chars=0, timeout_sec=600)
        assert len(x["results"]) == 90 and all(v["ok"] for v in x["results"])
        packed = c.call("apply_call_types", addrs=[a], preview=True, compact=True, max_output_chars=0)
        assert len(packed["rows"]) == 90 and len(packed["prototypes"]) < 90
        for row, evidence, result in zip(packed["rows"], x["evidence"], x["results"]):
            site, index, expression, applied, count, *rendered = row
            assert dict(packed["prototypes"][index], site=site, expression=expression) == evidence
            assert site == result["addr"] and applied is False and count == result["argument_count"]
            assert (rendered[0] if rendered and rendered[0] is not None else expression) == result["expression"]
            extra = rendered[1] if len(rendered) > 1 else {}
            assert extra.get("type", evidence["type"]) == result["type"]
        edits = [e["edit"] for e in x["results"]]
        results = c.call("set_type", edits=edits, atomic_calls=True, max_output_chars=0, timeout_sec=600)
        assert results == x["results"]
        sites = [int(e["addr"], 16) for e in edits]
        assert len(set(sites)) == 90
        check = ("import ida_nalt, ida_typeinf\n"
                 f"print(sum(ida_nalt.get_op_tinfo(ida_typeinf.tinfo_t(), ea, 0) for ea in {sites}))")
        assert c.python(check).strip() == "0"
        applied = c.call("apply_call_types", addrs=[a], preview=False, max_output_chars=0, timeout_sec=600)
        assert len(applied["results"]) == 90
        assert all(r["ok"] and r["applied"] and r["argument_count"] == 1 for r in applied["results"])
        assert c.python(check).strip() == "90"
        stored = c.call("apply_call_types", addrs=[a], compact=True, max_output_chars=0)
        assert len(stored["rows"]) == 90 and all(r[3:5] == [None, None] for r in stored["rows"])
        again = c.call("apply_call_types", addrs=[a], preview=True, replace_override=True,
                       sites=[hex(site) for site in sites], max_output_chars=0)
        assert not again["results"] and len(again["evidence"]) == 90


def test_cpuid_x64_full_register_outputs(build):
    with live_session(build("decomp_callsite", architecture="x64")) as c:
        c.python("""
import idc, ida_bytes, ida_funcs, ida_segment, ida_ua, ida_auto
start = 0x30000000
assert ida_segment.add_segm(0, start, start + 0x1000, "test_cpuid", "CODE")
seg = ida_segment.getseg(start)
seg.bitness = 2
seg.update()
# Save RBX, copy leaf and output pointer, CPUID, store all four results.
code=bytes.fromhex("55 48 8d 2c 24 53 89 d0 49 89 c9 0f a2 41 89 01 41 89 59 04 41 89 49 08 41 89 51 0c 5b 5d c3")
ida_bytes.put_bytes(start,code)
pos=start
while pos<start+len(code):
    size=ida_ua.create_insn(pos)
    assert size>0
    pos+=size
assert ida_funcs.add_func(start,pos)
assert idc.SetType(start, "void __fastcall read_leaf(unsigned int *out, unsigned int leaf);")
ida_auto.auto_wait()
""")
        addr = "0x30000000"
        code = c.call("decompile", addr=addr)["code"].lower()
        assert "cpuid" in code and all("_r"+r+"x" in code for r in "abcd"), code
        r = c.call("decomp_scan", addrs=[addr], kinds=["uninitialized_local","inline_assembly"],
                   verify_stability=True, include_reviewed=True, max_output_chars=0)
        assert not r["errors"] and not r["unstable_functions"]
        assert [x["rule"] for x in r["findings"]] == ["inline_assembly"], r["findings"]


def test_grouped_local_clear_preserves_neighbor(build):
    with live_session(build("decomp_workflow", optimization="/Od")) as c:
        addr = c.exports["indexed"]
        def locals_now():
            output = c.python(f"""
import ida_hexrays as h
cf = h.decompile({addr})
cf.get_pseudocode()
for v in cf.get_lvars():
    if v.name and not v.is_arg_var:
        print(v.name)
""")
            return output.splitlines()
        names = locals_now()
        assert len(names) >= 2
        edits = [dict(func_addr=addr, old=old, new=new)
                 for old, new in zip(names, ["retainedLocal", "clearedLocal"])]
        edits.insert(1, dict(func_addr="0x0", old=names[0], new="invalidLocal"))
        rows = c.call("rename", batch=dict(local=edits))["local"]
        assert [x["ok"] for x in rows] == [True, False, True], rows
        assert {"retainedLocal", "clearedLocal"} <= set(locals_now())
        rows = c.call("rename", batch=dict(local=[
            dict(func_addr=addr, old=rows[2]["local_id"], new=""),
            dict(func_addr=addr, old=rows[0]["local_id"], new="neighborLocal")]))["local"]
        assert all(r["ok"] for r in rows), rows
        names = locals_now()
        assert "neighborLocal" in names and "clearedLocal" not in names and "invalidLocal" not in names


def test_local_inference_batch(build, tmp_path):
    src = tmp_path / "propagation.c"
    src.write_text("""
__declspec(dllexport) unsigned walk(char *base, unsigned count) {
    char *start=base+24;
    char *limit=start+24*count;
    char *cursor=start;
    while(cursor<limit) {
        *(unsigned *)cursor=0;
        cursor+=24;
    }
    return *(unsigned *)start;
}
""")
    with live_session(build(str(src), optimization="/Od", architecture="x64")) as c:
        addr = c.exports["walk"]
        c.declare("struct Entry24 { unsigned id; unsigned char remaining[20]; };")
        def state():
            return c.call("list_locals", addr=addr, count=50, max_output_chars=0)["locals"]
        original = state()
        base = next(x for x in original if x["argument"] and x["local_id"].endswith(":r24"))
        cursor = next(x for x in original if not x["argument"] and x["name"])
        edits = [dict(kind="local", addr=addr, local_id=x["local_id"],
                      expected_type=x["type"], ty="Entry24 *") for x in (base, cursor)]
        assert all(e["expected_type"] != "Entry24 *" for e in edits)
        # A change to the argument propagates to the loop cursor before edit 2.
        def apply(batch):
            return c.call("set_type", edits=batch, max_output_chars=0)

        trial = apply([dict(edits[0], preview=True)])
        assert trial[0]["rolled_back"] and state() == original
        wrong = apply([dict(edits[0], preview=True), dict(edits[1], preview=True, ty="char *")])
        assert all(x["rolled_back"] and not x["ok"] for x in wrong), wrong
        assert "expected_type" in wrong[1]["error"] and state() == original
        assert wrong[1]["local_id"] == cursor["local_id"]
        assert wrong[1]["observed_at"] == "apply" and wrong[1]["observed_type"] == "Entry24 *"
        result = apply(edits)
        assert all(r["ok"] for r in result), result
        observed = {x["local_id"]: x["type"] for x in state()}
        assert all(observed[e["local_id"]] == e["ty"] for e in edits)
        stale = apply(edits)
        assert all(not x["ok"] and "expected_type" in x["error"] for x in stale)
        for row, edit in zip(stale, edits, strict=True):
            assert row["observed_at"] == "preflight" and row["observed_type"] == "Entry24 *"
            assert row["local_id"] == edit["local_id"]
        single, = apply(edits[1:])
        assert not single["ok"] and single["observed_at"] == "apply"
        assert single["observed_type"] == "Entry24 *" and single["local_id"] == cursor["local_id"]

        original = state()
        cursor = next(x for x in original if x["local_id"] == edits[1]["local_id"])
        request = dict(edits[1], expected_type=cursor["type"], ty="char *")
        stale_name, = apply([dict(request, variable="staleGeneratedName")])
        assert not stale_name["ok"] and stale_name["observed_name"] == cursor["name"]
        assert stale_name["observed_type"] == cursor["type"] and stale_name["local_id"] == cursor["local_id"]
        assert state() == original
        wrong_slot, = apply([dict(request, variable="staleGeneratedName", position=9999)])
        assert not wrong_slot["ok"] and "observed_name" not in wrong_slot and state() == original


def test_union_call_owner(build):
    with live_session(build("decomp_callsite", architecture="x64")) as c:
        c.declare("union TestUnion { void *opaque; unsigned __int64 raw; };",
                  "struct TestObject { int kind; TestUnion value; };")
        c.python("""
import idc, ida_bytes, ida_funcs, ida_segment, ida_ua, ida_auto
start = 0x30000000
assert ida_segment.add_segm(0, start, start + 0x1000, "test_union", "CODE")
seg = ida_segment.getseg(start)
seg.bitness = 2
seg.update()
code=bytes.fromhex("48 83 ec 28 48 8b 49 08 48 8b 01 ba 01 00 00 00 ff 10 48 83 c4 28 c3")
ida_bytes.put_bytes(start,code)
pos=start
while pos<start+len(code):
    size=ida_ua.create_insn(pos)
    assert size>0
    pos+=size
assert ida_funcs.add_func(start,pos)
assert idc.SetType(start, "void __fastcall release_value(TestObject *object);")
ida_auto.auto_wait()
""")
        addr = "0x30000010"
        call = c.call("union_selection", addr=addr)
        assert call["related_addrs"] == ["0x30000004"]
        owner = call["related_addrs"][0]
        expr, = c.call("union_selection", addr=owner)["expressions"]
        assert expr["union"] == "TestUnion" and expr["selected"] == 0
        args = dict(expression_id=expr["expression_id"], member_index=1)
        assert "expression_id" in c.call_result("union_selection", addr=addr, **args)["error"]
        assert c.call("union_selection", addr=owner, **args)["changed"]
        assert c.call("union_selection", addr=owner)["expressions"][0]["selected"] == 1
        assert "related_addrs" not in c.call("union_selection", addr="0x30000000")


def test_union_line_owner_batch(build):
    with live_session(build("decomp_callsite", architecture="x64")) as c:
        c.declare("union TestUnion { void *opaque; unsigned __int64 raw; };")
        c.python("""
import idc, ida_bytes, ida_funcs, ida_segment, ida_ua, ida_auto
start = 0x30000000
assert ida_segment.add_segm(0, start, start + 0x1000, "test_union", "CODE")
seg = ida_segment.getseg(start)
seg.bitness = 2
seg.update()
code=bytes.fromhex("48 8b 42 08 48 89 01 48 8b 42 10 48 89 41 08 c3")
ida_bytes.put_bytes(start,code)
pos=start
while pos<start+len(code):
    size=ida_ua.create_insn(pos)
    assert size>0
    pos+=size
assert ida_funcs.add_func(start,pos)
assert idc.SetType(start, "void __fastcall store_values(TestUnion *out, TestUnion *base);")
ida_auto.auto_wait()
""")
        sites = ["0x30000004", "0x30000000", "0x3000000b", "0x30000007", "0x30000004"]
        singles = [c.call("union_selection", addr=a) for a in sites]
        assert singles[0]["related_addrs"] == [sites[1]]
        assert singles[2]["related_addrs"] == [sites[3]]
        params = dict(addr=sites[0], inspect_addrs=sites[1:], timeout_sec=600)
        assert c.call("union_selection", **params)["sites"] == singles
        packed = c.call("union_selection", compact=True, **params)
        assert len(packed["member_tables"]) == 1
        for site in packed["sites"]:
            for item in site["expressions"]:
                table = packed["member_tables"][item.pop("member_table")]
                item["members"] = [dict(index=i, name=n, type=t) for i, (n, t) in enumerate(table)]
        assert packed["sites"] == singles
        expr, = singles[1]["expressions"]
        edit = dict(expression_id=expr["expression_id"], member_index=1-expr["selected"])
        assert "expression_id" in c.call_result("union_selection", addr=sites[0], **edit)["error"]
        import pytest
        with pytest.raises(AssertionError, match="cannot edit"):
            c.call("union_selection", **params, **edit)
        with pytest.raises(AssertionError, match="same function"):
            c.call("union_selection", addr=sites[0], inspect_addrs=["0x30000020"])
        assert c.call("union_selection", **params)["sites"] == singles
        edits = []
        for i in [1, 3]:
            expr, = singles[i]["expressions"]
            edits.append(dict(addr=sites[i], expression_id=expr["expression_id"],
                              member_index=1 - expr["selected"]))
        with pytest.raises(AssertionError, match="read-only inspect_addrs"):
            c.call("union_selection", addr=sites[0], compact=True, edits=edits)
        assert c.call("union_selection", **params)["sites"] == singles
        for bad, msg in [(dict(edits[1], expression_id="old"), "expression_id"),
                         (dict(edits[1], member_index=99), "member_index"),
                         (edits[0], "distinct")]:
            with pytest.raises(AssertionError, match=msg):
                c.call("union_selection", addr=sites[0], edits=[edits[0], bad])
            assert c.call("union_selection", **params)["sites"] == singles
        applied = c.call("union_selection", addr=sites[0], edits=edits)
        assert applied == {"changed": 2, "verified": 2}
        current = c.call("union_selection", **params)["sites"]
        for i, edit in zip([1, 3], edits):
            expr, = current[i]["expressions"]
            assert expr["selected"] == edit["member_index"]
            edit["expression_id"] = expr["expression_id"]
        assert c.call("union_selection", addr=sites[0], edits=edits) == {"changed": 0, "verified": 2}


def test_store_through_narrow_record_member(build, tmp_path):
    source = tmp_path / "wide_store.c"
    source.write_text("""
typedef struct { unsigned a,b,c,d; } Pair;
__declspec(dllexport) unsigned assign(Pair *dst, const Pair *src) {
    *dst = *src;
    return dst->a;
}
""", encoding="ascii")
    with live_session(build(str(source))) as c:
        c.declare("struct Lane { unsigned value, mask; };",
                  "struct Pair { Lane key; Lane value; };")
        c.types(assign="unsigned assign(Lane *dst, const Pair *src)")
        addr = c.exports["assign"]
        code = c.call("decompile", addr=addr)["code"]
        assert "dst[1]" in code and "src->value" in code, code
        assert not c.scan(addrs=addr, kinds="type_conflict")["findings"]

    source64 = tmp_path / "wide_store64.c"
    source64.write_bytes(source.read_bytes())
    with live_session(build(str(source64), architecture="x64")) as c:
        c.declare("struct Lane { unsigned value, mask; };",
                  "struct Pair { unsigned __int64 key; unsigned __int64 value; };",
                  "struct Full { unsigned a,b,c,d; };")
        for typ in ("Lane", "Full", "Pair"):
            c.types(assign=f"unsigned assign({typ} *dst, const Pair *src)")
            addr = c.exports["assign"]
            code = c.call("decompile", addr=addr)["code"]
            rows = c.scan(addrs=addr, kinds="type_conflict", verify_stability=True)["findings"]
            folded = [r for r in rows if "folded copy" in r["evidence"]]
            if typ == "Lane":
                assert len(folded) == 1, (code, rows)
                assert folded[0]["status"] == "review" and "16-byte" in folded[0]["evidence"]
            else:
                assert not folded, (code, rows)


def test_separate_native_stores(build, tmp_path):
    source = tmp_path / "parallel_lanes.c"
    source.write_text("""
typedef unsigned __int64 Word;
__declspec(dllexport) void scatter(Word *keys, Word *values, const Word *pair) {
    *keys = pair[0];
    *values = pair[1];
}
""", encoding="ascii")
    with live_session(build(str(source), architecture="x64", optimization="/O2")) as c:
        c.declare("struct Key { unsigned value, mask; };",
                  "struct Value { unsigned index, rank; };",
                  "struct Pair { Key key; Value value; };")
        c.types(scatter="void scatter(Key *keys, Value *values, const Pair *pair)")
        addr = c.exports["scatter"]
        code = c.call("decompile", addr=addr)["code"]
        findings = c.scan(addrs=addr, kinds="type_conflict")["findings"]
        assert not findings and "*values = pair->value" in code
        assert c.call("separate_stores", addr=addr, sites=[hex(int(addr, 0) + 3)])["unchanged"]
        c.declare("struct Iterator { Key *keys; Value *values; };")
        c.python("""
import idc, ida_bytes, ida_funcs, ida_segment, ida_ua, ida_auto
start = 0x30000000
assert ida_segment.add_segm(0, start, start + 0x1000, "test_lanes", "CODE")
seg = ida_segment.getseg(start)
seg.bitness = 2
seg.update()
# Save r14/r15, fetch two independent destination pointers, copy the two lanes.
code=bytes.fromhex("41 56 41 57 4c 8b 31 4c 8b 79 08 48 8b 02 49 89 06 48 8b 42 08 49 89 07 49 83 c6 08 49 83 c7 08 48 83 c2 10 41 ff c8 75 e2 41 5f 41 5e c3")
ida_bytes.put_bytes(start,code)
pos=start
while pos<start+len(code):
    size=ida_ua.create_insn(pos)
    assert size>0
    pos+=size
assert ida_funcs.add_func(start,pos)
assert idc.SetType(start, "void __fastcall copy_lanes(Iterator *it, const Pair *p, unsigned count);")
ida_auto.auto_wait()
""")
        addr = "0x30000000"
        code = c.call("decompile", addr=addr)["code"]
        assert "*keys = *p;" in code and "*values =" not in code, code
        opts = dict(addr=addr, sites=["0x3000000e"])
        for invalid in (["0x3000000e"] * 2, ["0x3000000e", "0x30000011"]):
            result = c.server.router.route_request("tools/call", {"name": "separate_stores",
                "arguments": dict(instance_id=c.instance, addr=addr, sites=invalid, preview=False)})
            assert result["isError"] and "Internal Error" not in str(result)
            assert c.call("repair_status", addrs=addr)["rows"][0]["records"] == 0
        preview = c.call("separate_stores", **opts)
        assert not preview["applied"] and len(preview["rows"][0]["assignments"]) == 2
        assert c.call("decompile", addr=addr)["code"] == code
        saved = c.call("separate_stores", preview=False, **opts)
        assert saved["applied"] and saved["rows"] == preview["rows"]
        assert c.call("separate_stores", preview=False, **opts)["unchanged"]
        after = c.call("decompile", addr=addr)["code"]
        assert "*values =" in after and "*keys = *p;" not in after, after
        assert not c.scan(addrs=addr, kinds="type_conflict")["findings"]
        assert c.call("repair_status", addrs=addr)["rows"][0]["active"] == 1
        assert c.call("undo_annotations", undo_token=saved["undo_token"])["rolled_back"]
        assert c.call("decompile", addr=addr)["code"] == code


def test_numeric_member_address(build, tmp_path):
    source = tmp_path / "numeric_member.c"
    source.write_text("""
__declspec(dllexport) unsigned read_words(unsigned *p, __int64 n) {
    return p[n-2] + p[n-1];
}
__declspec(dllexport) unsigned named(unsigned *p) {
    return p[1] + p[2];
}
""", encoding="ascii")
    with live_session(build(str(source), architecture="x64", optimization="/O2")) as c:
        c.declare("struct Raw12 { unsigned char bytes[12]; };",
                  "struct Row12 { union { struct { unsigned key, secondary, payload; }; Raw12 raw; }; };")
        c.types(read_words="unsigned read_words(Row12 *p, __int64 n)", named="unsigned named(Row12 *p)")
        addr = c.exports["read_words"]
        code = c.call("decompile", addr=addr)["code"]
        assert "->0" in code, code
        findings = c.scan(addrs=addr, kinds="field_type")["findings"]
        assert len(findings) == 2 and all("Numeric member" in f["evidence"] for f in findings), findings
        normal = c.exports["named"]
        assert "secondary" in c.call("decompile", addr=normal)["code"]
        assert not c.scan(addrs=normal, kinds="field_type")["findings"]
        for finding in findings:
            site = finding["ea"]
            expr, = c.call("union_selection", addr=site)["expressions"]
            assert c.call("union_selection", addr=site, expression_id=expr["expression_id"], member_index=1)["changed"]
        assert "->0" not in c.call("decompile", addr=addr)["code"]
        assert not c.scan(addrs=addr, kinds="field_type")["findings"]


def test_setcc_result_width(build, tmp_path):
    source = tmp_path / "compare.c"
    source.write_text("__declspec(dllexport) int fixture(void) { return 1; }", encoding="ascii")
    with live_session(build(str(source), architecture="x64", optimization="/O2")) as c:
        c.python("""
import idc,ida_bytes,ida_funcs,ida_segment,ida_ua,ida_auto
assert ida_segment.add_segm(0,0x30000000,0x30001000,"setcc","CODE")
seg=ida_segment.getseg(0x30000000)
seg.bitness=2
seg.update()
start=0x30000000
code=bytes.fromhex("0f b6 01 0f b6 12 2b c2 8b c8 79 06 b8 ff ff ff ff c3 33 c0 85 c9 0f 9f c0 c3")
ida_bytes.put_bytes(start,code)
pos=start
while pos<start+len(code):
 size=ida_ua.create_insn(pos)
 assert size>0
 pos+=size
assert ida_funcs.add_func(start,pos) and idc.SetType(start,"int cmp(const unsigned char *left, const unsigned char *right);")
ida_auto.auto_wait()
""")
        addr = "0x30000000"
        opts = dict(addr=addr, sites=["0x30000016"], mode="setcc_result")

        def reject(**kwargs):
            result = c.server.router.route_request("tools/call", {"name": "separate_stores",
                "arguments": dict(opts, instance_id=c.instance, preview=False, **kwargs)})
            assert result["isError"] and "Internal Error" not in str(result)

        reject()  # Inferred 64-bit local, no address cast.
        c.call("set_type", edits=[dict(addr=addr, kind="local", local_id="30000000:3000000d:r8", ty="int")])
        original = c.call("decompile", addr=addr)["code"]
        assert "*(_QWORD *)&" in original
        # A second incoming edge at SETcc bypasses the zeroing instruction.
        c.python("""
import ida_xref
assert ida_xref.add_cref(0x3000000C, 0x30000016, ida_xref.fl_JN | ida_xref.XREF_USER)
""")
        reject()
        c.python("""
import ida_xref
ida_xref.del_cref(0x3000000C, 0x30000016, False)
""")
        reject(sites=["0x30000014"])
        reject(sites=opts["sites"] * 2)
        reject(sites=opts["sites"] + ["0x30000014"])
        preview = c.call("separate_stores", **opts)
        assert not preview["applied"] and len(preview["rows"]) == 1
        assert c.call("decompile", addr=addr)["code"] == original
        saved = c.call("separate_stores", **opts, preview=False)
        assert saved["applied"] and saved["rows"] == preview["rows"]
        assert c.call("separate_stores", **opts)["unchanged"]
        after = c.call("decompile", addr=addr)["code"]
        assert "*(_QWORD *)&" not in after and "return -1;" in after and "> 0;" in after
        assert c.call("repair_status", addrs=addr)["rows"][0]["active"] == 1
        assert not c.scan(addrs=addr, kinds="type_conflict")["findings"]


def test_movnti_width(build, tmp_path):
    source = tmp_path / "stream_words.c"
    source.write_text("__declspec(dllexport) int fixture(void) { return 1; }", encoding="ascii")
    with live_session(build(str(source), architecture="x64", optimization="/O2")) as c:
        c.python("""
import idc, ida_bytes, ida_funcs, ida_segment, ida_ua, ida_auto
assert ida_segment.add_segm(0, 0x30000000, 0x30001000, "stream", "CODE")
seg = ida_segment.getseg(0x30000000)
seg.bitness = 2
seg.update()
for start, raw, decl in [
    (0x30000000, "48 0f c3 11 48 0f c3 51 08 c3", "void wide(__int64 *p, __int64 value);"),
    (0x30000020, "0f c3 11 c3", "void narrow(int *p, int value);"),
]:
    code = bytes.fromhex(raw)
    ida_bytes.put_bytes(start, code)
    pos = start
    while pos < start + len(code):
        size = ida_ua.create_insn(pos)
        assert size > 0
        pos += size
    assert ida_funcs.add_func(start, pos) and idc.SetType(start, decl)
ida_auto.auto_wait()
""")
        wide, narrow = "0x30000000", "0x30000020"
        def scan(addr):
            return c.scan(addrs=addr, kinds="type_conflict")["findings"]
        original = c.call("decompile", addr=wide)["code"]
        assert not scan(narrow)
        assert "_mm_stream_si32" in c.call("decompile", addr=narrow)["code"]
        hits = [x["ea"] for x in scan(wide) if "MOVNTI" in x["evidence"]]
        assert len(hits) == 2, original
        opts = dict(addr=wide, sites=hits, mode="stream64")
        for bad in (dict(addr=narrow, sites=[narrow]), dict(sites=[hits[0], narrow]),
                    dict(sites=hits[:1]*2), dict(mode="bad")):
            result = c.server.router.route_request("tools/call", {"name": "separate_stores",
                "arguments": dict(opts, instance_id=c.instance, preview=False, **bad)})
            assert result["isError"] and "Internal Error" not in str(result)
        preview = c.call("separate_stores", **opts)
        assert not preview["applied"] and len(preview["rows"]) == 2
        assert c.call("decompile", addr=wide)["code"] == original
        saved = c.call("separate_stores", **opts, preview=False)
        assert saved["applied"] and saved["rows"] == preview["rows"]
        assert c.call("separate_stores", **opts)["unchanged"]
        assert c.call("decompile", addr=wide)["code"].count("_mm_stream_si64") == 2
        assert not scan(wide)
        assert c.call("repair_status", addrs=wide)["rows"][0]["active"] == 2
        assert c.call("undo_annotations", undo_token=saved["undo_token"])["rolled_back"]
        assert c.call("decompile", addr=wide)["code"] == original


@pytest.mark.parametrize("arch", ["x86", "x64"])
def test_condition_counter_branch_and_partial_registers(build, tmp_path, arch):
    source = tmp_path / "condition_flags.c"
    source.write_text("__declspec(dllexport) int fixture(void) { return 1; }", encoding="ascii")
    with live_session(build(str(source), architecture=arch, optimization="/O2")) as c:
        # Comparison codes use EAX, AL and AH. JRCXZ/JECXZ/JCXZ read the count
        # register directly, unlike a flag-based JZ after the same tests.
        cases = [
            ("83 f8 07 83 f8 07 e3 01 90 c3", 6, "unknown"),
            ("83 f8 07 83 f8 07 67 e3 01 90 c3", 6, "unknown"),
            ("83 f8 07 83 f8 07 74 01 90 c3", 6, "all_paths_unchanged"),
            ("83 f8 07 b4 01 83 f8 07 74 01 90 c3", 8, "input_written"),
            ("3c 07 b8 01 00 00 00 3c 07 74 01 90 c3", 9, "input_written"),
            ("80 fc 07 b8 01 00 00 00 80 fc 07 74 01 90 c3", 11, "input_written"),
            ("3c 07 b4 01 3c 07 74 01 90 c3", 6, "all_paths_unchanged"),
            ("80 fc 07 b0 01 80 fc 07 74 01 90 c3", 8, "all_paths_unchanged"),
            ("38 c8 b5 01 38 c8 74 01 90 c3", 6, "all_paths_unchanged"),
            ("38 c8 b1 01 38 c8 74 01 90 c3", 6, "input_written"),
            ("80 fc 07 b4 01 80 fc 07 74 01 90 c3", 8, "input_written"),
        ]
        c.python(f"""
import idc, ida_bytes, ida_funcs, ida_segment, ida_ua, ida_auto
start = 0x30000000
assert ida_segment.add_segm(0, start, start + 0x1000, "flags", "CODE")
seg = ida_segment.getseg(start)
seg.bitness = {2 if arch == "x64" else 1}
seg.update()
for i, (raw, _, _) in enumerate({cases!r}):
    pos = base = start + i * 0x20
    code = bytes.fromhex(raw)
    ida_bytes.put_bytes(base, code)
    while pos < base + len(code):
        size = ida_ua.create_insn(pos)
        assert size > 0
        pos += size
    assert ida_funcs.add_func(base, pos)
ida_auto.auto_wait()
""")
        addresses = [0x30000000 + i * 0x20 for i in range(len(cases))]
        sites = [hex(base + case[1]) for base, case in zip(addresses, cases)]
        rows = c.call("register_evidence", addrs=list(map(hex, addresses)), conditions=sites,
                      conditions_only=True)["rows"]
        actual = [row["conditions"][0]["status"] for row in rows]
        assert actual == [case[2] for case in cases], ",".join(actual)


def test_store_byte_lifetime(build, tmp_path):
    source = tmp_path / "tail.c"
    source.write_text("__declspec(dllexport) int fixture(void) { return 1; }", encoding="ascii")
    with live_session(build(str(source), architecture="x64", optimization="/O2")) as c:
        c.python("""
import idc, ida_bytes, ida_funcs, ida_segment, ida_ua, ida_auto
start = 0x30000000
assert ida_segment.add_segm(0, start, start + 0x1000, "tail", "CODE")
seg = ida_segment.getseg(start)
seg.bitness = 2
seg.update()
# Initial DL on short path. On the other path use a new RDX with a different low byte.
code = bytes.fromhex("4d 85 c0 74 0e 48 0f b6 d2 48 69 d2 02 01 00 00 48 89 11 88 51 08 c3")
ida_bytes.put_bytes(start, code)
pos = start
while pos < start + len(code):
    size = ida_ua.create_insn(pos)
    assert size > 0
    pos += size
assert ida_funcs.add_func(start, pos) and idc.SetType(start, "void tail(char *p, int fill, __int64 count);")
ida_auto.auto_wait()
""")
        addr = "0x30000000"
        opts = dict(addr=addr, sites=["0x30000013"], mode="low_byte")
        before = c.call("decompile", addr=addr)["code"]
        def warnings():
            return [x for x in c.scan(addrs=addr, kinds="warning")["findings"] if "would overlap" in x["evidence"]]
        assert warnings(), before
        ordinary = c.call("decomp_scan", addrs=addr, kinds="warning", verify_stability=True)
        assert "warning_trace" not in ordinary
        traced = c.call("decomp_scan", addrs=addr, kinds="warning", verify_stability=True,
                        trace_warnings=True)
        assert traced["page_digest"] != ordinary["page_digest"]
        assert traced["findings"] == ordinary["findings"]
        first, second = traced["warning_trace"][0]["passes"]
        assert traced["warning_trace"][0]["addr"] == addr
        assert first and first == second and all(isinstance(i, int) and ea.startswith("0x") for ea, i in first)
        preview = c.call("separate_stores", **opts)
        assert not preview["applied"] and c.call("decompile", addr=addr)["code"] == before
        result = c.call("separate_stores", **opts, preview=False)
        after = c.call("decompile", addr=addr)["code"]
        assert result["applied"] and not warnings(), after
        import re
        # The wide path changes the low byte. Both definitions must reach the final store.
        byte = re.search(r"\b(\w+) = fill;", after)
        assert byte, after
        sources = re.findall(r"\b" + byte.group(1) + r" = (\w+);", after)
        assert len(sources) == 2 and sources[1] != "fill", after
        assert after.count("= " + byte.group(1) + ";") == 1, after
        assert c.call("repair_status", addrs=addr)["rows"][0]["active"] == 1
        assert c.call("undo_annotations", undo_token=result["undo_token"])["rolled_back"]
        assert c.call("decompile", addr=addr)["code"] == before


@pytest.mark.parametrize("mnemonic, instructions", [
    ("vmovd", "f3 0f 6f 01 c5 f9 7e c0"),
    ("vmovmskps", "c5 fc 10 01 c5 fc 50 c0"),
])
def test_movd_zero_extension(build, tmp_path, mnemonic, instructions):
    source = tmp_path / "stream_words.c"
    source.write_text("__declspec(dllexport) int fixture(void) { return 1; }", encoding="ascii")
    with live_session(build(str(source), architecture="x64", optimization="/O2")) as c:
        c.python("""
import idc, ida_bytes, ida_funcs, ida_segment, ida_ua, ida_auto
assert ida_segment.add_segm(0, 0x30000000, 0x30001000, "stream", "CODE")
seg = ida_segment.getseg(0x30000000)
seg.bitness = 2
seg.update()
for start, raw, decl in [
    (0x30000000, "48 89 c8 85 d2 74 0c INSTRUCTIONS 48 c1 e0 05 c3",
     "unsigned __int64 readIndex(const void *p, int enabled);"),
]:
    code = bytes.fromhex(raw)
    ida_bytes.put_bytes(start, code)
    pos = start
    while pos < start + len(code):
        size = ida_ua.create_insn(pos)
        assert size > 0
        pos += size
    assert ida_funcs.add_func(start, pos) and idc.SetType(start, decl)
ida_auto.auto_wait()
""".replace("INSTRUCTIONS", instructions))
        addr = "0x30000000"
        opts = dict(addr=addr, sites=["0x3000000b"], mode="movd_zext")
        original = c.call("decompile", addr=addr)["code"]
        hits = c.scan(addrs=addr, kinds="type_conflict")["findings"]
        if "__asm" in original:
            # 9.2 has no lifted VMOVD here. Never claim this was repaired.
            assert mnemonic + " eax, " in original and "LODWORD" not in original
            assert not any("movd_zext" in x["evidence"] for x in hits)
            rejected = c.server.router.route_request("tools/call", {"name": "separate_stores",
                "arguments": dict(opts, instance_id=c.instance, preview=False)})
            assert rejected["isError"] and "No partial MOVD assignment" in str(rejected)
            assert c.call("decompile", addr=addr)["code"] == original
            return
        assert [x["ea"] for x in hits if "movd_zext" in x["evidence"] and mnemonic.upper() in x["evidence"]] == opts["sites"], original
        bad = c.server.router.route_request("tools/call", {"name": "separate_stores",
            "arguments": dict(opts, sites=[addr], instance_id=c.instance, preview=False)})
        assert bad["isError"] and "Internal Error" not in str(bad)
        preview = c.call("separate_stores", **opts)
        assert not preview["applied"] and c.call("decompile", addr=addr)["code"] == original
        saved = c.call("separate_stores", **opts, preview=False)
        assert saved["applied"] and saved["rows"] == preview["rows"]
        assert c.call("separate_stores", **opts)["unchanged"]
        assert "LODWORD" not in c.call("decompile", addr=addr)["code"]
        assert not any("movd_zext" in x["evidence"] for x in c.scan(addrs=addr, kinds="type_conflict")["findings"])
        assert c.call("repair_status", addrs=addr)["rows"][0]["active"] == 1
        assert c.call("undo_annotations", undo_token=saved["undo_token"])["rolled_back"]
        assert c.call("decompile", addr=addr)["code"] == original


def test_mixed_review_batch_keeps_related_name_signatures(build):
    with live_session(build("decomp_callsite")) as c:
        caller, related = c.exports["one_value"], c.exports["three_values"]
        c.python(f"assert ida_name.set_name({caller}, 'unknown_libname_17')")
        marker, = c.scan(addrs=caller, kinds="placeholder_name")["findings"]
        names = c.scan(addrs=related, kinds="argument_name")["findings"]
        assert names
        items = [dict(marker, note="Reviewed caller", related_addrs=[related]),
                 dict(names[0], note="Reviewed argument")]
        keys = [r["review_id"] for r in c.call("review_batch", items=items)["reviews"]]
        assert len(keys) == 2
        c.python(f"""
import ida_netnode as nn, json
records = json.loads(nn.netnode("$ ida_auto_mcp.finding_reviews.v1").getblob(0, "R"))
assert "name_signature" not in records[{keys[0]!r}]
assert records[{keys[1]!r}]["name_signature"]
""")
        findings = c.scan(addrs=[caller, related], kinds=["placeholder_name", "argument_name"],
                          include_reviewed=True)["findings"]
        assert {x.get("review_id") for x in findings if x.get("review_state") == "reviewed"} == set(keys)
        assert c.call("review_batch", reconfirm=keys)["saved"] == 2
        c.edit("set_type", edits={"kind": "function", "addr": related,
                                  "signature": "int __cdecl sample(int first, int second, int third)"})
        row, = c.scan(addrs=caller, kinds="placeholder_name")["findings"]
        assert row["review_state"] == "reopened"


def test_pointer_index_sign(build, tmp_path):
    source = tmp_path / "stream_words.c"
    source.write_text("__declspec(dllexport) int fixture(void) { return 1; }", encoding="ascii")
    with live_session(build(str(source), architecture="x64", optimization="/O2")) as c:
        c.python("""
import idc, ida_bytes, ida_funcs, ida_segment, ida_ua, ida_auto
assert ida_segment.add_segm(0, 0x30000000, 0x30001000, "stream", "CODE")
seg = ida_segment.getseg(0x30000000)
seg.bitness = 2
seg.update()
for start, raw, decl in [
    (0x30000000, "48 c1 fa 03 48 8d 04 95 00 00 00 00 48 29 c1 8b 11 49 29 c0 41 03 10 49 29 c1 41 03 11 89 11 48 01 d0 c3",
     "__int64 readIndex(int *first, __int64 step, int *second, int *third);"),
]:
    code = bytes.fromhex(raw)
    ida_bytes.put_bytes(start, code)
    pos = start
    while pos < start + len(code):
        size = ida_ua.create_insn(pos)
        assert size > 0
        pos += size
    assert ida_funcs.add_func(start, pos) and idc.SetType(start, decl)
ida_auto.auto_wait()
""")
        addr = "0x30000000"
        original = c.call("decompile", addr=addr)["code"]
        sites = ["0x3000000c", "0x30000011", "0x30000017"]
        def conflicts():
            hits = c.scan(addrs=addr, kinds="type_conflict")["findings"]
            return sorted(x["ea"] for x in hits if "repair_pointer_index" in x["evidence"])
        assert conflicts() == sites, original
        def reject(targets):
            bad = c.server.router.route_request("tools/call", {"name": "repair_pointer_index",
                "arguments": dict(addr=addr, instance_id=c.instance, sites=targets, preview=False)})
            assert bad["isError"], bad
        reject(sites)
        assert c.call("decompile", addr=addr)["code"] == original
        var, = [v for v in c.call("list_locals", addr=addr)["locals"] if v["type"] == "unsigned __int64"]
        c.edit("set_type", edits={"kind":"local", "addr":addr, "local_id":var["local_id"], "ty":"__int64"})
        before = c.call("decompile", addr=addr)["code"]
        assert conflicts() == sites
        reject(sites + sites[:1])
        reject(sites + ["0x30000004"])
        preview = c.call("repair_pointer_index", addr=addr, sites=sites)
        assert [x["width"] for x in preview["indexes"]] == [4, 4, 4]
        assert c.call("decompile", addr=addr)["code"] == before
        saved = c.call("repair_pointer_index", addr=addr, sites=sites, preview=False)
        after = c.call("decompile", addr=addr)["code"]
        assert after.count(" / 4LL)") == 3 and after.count("[-(") == 3 and not conflicts(), after
        assert c.call("repair_status", addrs=addr)["rows"][0]["active"] == 3
        assert c.call("undo_annotations", undo_token=saved["undo_token"])["rolled_back"]
        assert c.call("decompile", addr=addr)["code"] == before
        assert conflicts() == sites


@pytest.mark.parametrize("arch", ["x86", "x64"])
def test_operand_enum_batch(build, tmp_path, arch):
    source = tmp_path / "enum_immediate.c"
    source.write_text("__declspec(dllexport) int fixture(int x) { return x == 0x02014b50 || x == 0x04034b50; }")
    with live_session(build(str(source), architecture=arch, optimization="/Od")) as c:
        c.declare("enum ZipMarker { ZipCentral=0x02014b50, ZipLocal=0x04034b50 };")
        addr = c.exports["fixture"]
        sites = c.python(f"""
for ea in idautils.FuncItems({addr}):
 if idc.get_operand_value(ea,1) in (0x02014b50,0x04034b50):
  print(hex(ea),idc.get_operand_value(ea,1))
""").splitlines()
        labels = {0x02014b50: "ZipCentral", 0x04034b50: "ZipLocal"}
        rows = [dict(addr=a, operand=1, member=labels[int(v)]) for a, v in (s.split() for s in sites)]
        assert len(rows) == 2

        def read():
            return [c.call("operand_offset", addr=r["addr"], operand=1) for r in rows]

        def run(items, action="apply"):
            return c.call("operand_offset", enum_name="ZipMarker", enum_items=items, action=action)

        before = read()
        with pytest.raises(AssertionError, match="instruction address"):
            c.call("operand_offset", operand=1)
        with pytest.raises(AssertionError, match="existing operand"):
            c.call("operand_offset", addr=rows[0]["addr"])
        with pytest.raises(AssertionError, match="enum_items alone"):
            c.call("operand_offset", addr=rows[0]["addr"], enum_name="ZipMarker",
                   action="apply", enum_items=rows)
        preview = run(rows, "preview")
        assert not preview["applied"] and preview["count"] == 2 and read() == before
        for bad in (rows[0], dict(rows[1], member=rows[0]["member"]), dict(rows[1], operand=0)):
            with pytest.raises(AssertionError, match="Duplicate operand|differs from|Expected an immediate"):
                run([rows[0], bad])
            assert read() == before
        c.python("""
import ida_bytes as ib
ib._real_enum = ib.op_enum
ib._attempts = 0
def refuse_second(*args, module=ib):
    module._attempts += 1
    return False if module._attempts == 2 else module._real_enum(*args)
ib.op_enum = refuse_second
""")
        try:
            failed = run(rows)
            assert not failed["applied"] and failed["rolled_back"], failed
            assert read() == before
        finally:
            c.python("""import ida_bytes as ib
ib.op_enum = ib._real_enum
del ib._real_enum, ib._attempts""")
        result = run(rows)
        assert result["applied"], result
        assert [x["expression"] for x in read()] == [r["member"] for r in rows]
        assert c.call("undo_annotations", undo_token=result["undo_token"])["rolled_back"]
        assert read() == before


def test_review_standalone_sites_read_once_per_batch(build):
    with live_session(build("decomp_callsite")) as c:
        c.python("""
import ida_segment, ida_bytes
assert ida_segment.add_segm(0, 0x30000000, 0x30000100, "review_data", "DATA")
assert ida_bytes.create_dword(0x30000000, 4)
assert ida_bytes.create_dword(0x30000004, 4)
mod = ida_bytes
mod._reads = []
mod._original_global = mod.get_item_head
def counted(ea, module=mod):
    if ea in (0x30000000, 0x30000004):
        module._reads.append(ea)
    return module._original_global(ea)
mod.get_item_head = counted
""")
        try:
            def reads():
                return int(c.python("import ida_bytes; print(len(ida_bytes._reads))"))
            first = dict(rule="global_name", ea="0x30000000", note="fixture word")
            other = dict(first, ea="0x30000004")
            stale = dict(first, evidence="old evidence")
            rejected = c.call("review_batch", items=[stale, dict(stale, ea=other["ea"]), stale, stale],
                              partial=True, failures_only=True)
            assert rejected["skipped"] == 4 and reads() == 2
            missing = dict(first, function=first["ea"])
            result = c.call("review_batch", items=[missing, other, first, first, missing], partial=True,
                            failures_only=True)
            assert result["saved"] == 2
            assert [(r["index"], r["status"]) for r in result["reviews"]] == [
                (0, "stale"), (3, "duplicate"), (4, "stale")
            ]
            before = reads()
            c.python("import ida_name; assert ida_name.set_name(0x30000000, 'known_word')")
            result = c.call("review_batch", items=[first, first], partial=True)
            assert result["saved"] == 0 and result["skipped"] == 2
            assert all(r["status"] == "stale" and r["current_total"] == 0 for r in result["reviews"])
            assert reads() == before + 1
        finally:
            c.python("""
import ida_bytes
ida_bytes.get_item_head = ida_bytes._original_global
del ida_bytes._original_global, ida_bytes._reads
""")


def test_review_batch_shared_site(build):
    with live_session(build("decomp_callsite")) as c:
        addr = c.exports["one_value"]
        c.python(f"assert ida_name.set_name({addr}, 'unknown_libname_7')")
        row, = c.scan(addrs=addr, kinds="placeholder_name")["findings"]
        site = [row["ea"], row.get("subject", ""), row["evidence"]]
        group = dict(site=site, rule=row["rule"], note_prefix="Проверено ",
                     rows=[[addr, "вручную", [addr]]])

        def reject(groups, partial=True):
            result = c.server.router.route_request("tools/call", {"name": "review_batch", "arguments": {
                "instance_id": c.instance, "groups": groups, "partial": partial}})
            assert result["isError"], result

        for bad in (dict(function=addr), dict(site=site[:2]), dict(site=[addr, "", " "]),
                    dict(site=[False, "", "x"]), dict(rows=[[None, "x"]]), dict(rows=[[addr, " "]]),
                    dict(rows=[[addr]]), dict(rows=[[addr, "x", False]]), dict(rows=group["rows"] * 500)):
            reject([group, dict(group, **bad)])
        stale = dict(group, site=[*site[:2], "stale"])
        reject([group, stale], partial=False)
        assert not c.call("review_finding", action="list")["total"]
        normal = dict(function=addr, rule=row["rule"], rows=[[*site, "duplicate"]])
        result = c.call("review_batch", groups=[stale, group, normal], partial=True, verbose=True,
                        max_output_chars=0)
        assert result["saved"] == 1 and result["skipped"] == 2
        assert [(r["index"], r["status"]) for r in result["reviews"]] == [
            (0, "stale"), (1, "recorded"), (2, "duplicate")]
        record, = c.call("review_finding", action="list")["reviews"]
        assert record["note"] == "Проверено вручную" and record["related_addrs"] == [row["function"]]

def test_raw_integer_union_address(build):
    with live_session(build("decomp_scan")) as c:
        c.declare("struct FieldRecord { int header; int id; short reserved; short flags; int pad; int value; };",
                  "union RecordRef { unsigned int raw; FieldRecord *entry; };")
        addr = c.exports["raw_record"]
        c.types(raw_record="int __cdecl raw_record(RecordRef ref)")
        code = c.code("raw_record")
        rows = c.scan(addrs=[addr], kinds=["raw_fields"], verify_stability=True)
        assert not rows['partial'] and not rows['unstable_functions']
        assert "ref.raw" in code
        assert any(row["subject"] == "ref.raw" and "[4, 10, 16]" in row["evidence"]
                   for row in rows["findings"])
        c.types(raw_record="int __cdecl raw_record(FieldRecord *record)")
        assert "record->flags" in c.code("raw_record")
        assert not c.scan(addrs=[addr], kinds=["raw_fields"], verify_stability=True)["findings"]


def test_review_groups_require_exact_subject_and_keep_first_note(build, tmp_path):
    from test_decomp_scan_gui import save_and_verify

    saved = tmp_path / "subject.i64"
    with live_session(build("decomp_callsite")) as c:
        addr = c.exports["three_values"]
        row = c.scan(addrs=addr, kinds="argument_name")["findings"][0]
        assert row["subject"] and row["evidence"]
        site = [row["ea"], "", row["evidence"]]
        missing = dict(rule=row["rule"], function=addr, rows=[[*site, "missing"]])
        shared = dict(rule=row["rule"], site=site, rows=[[addr, "shared missing"]])
        exact = dict(rule=row["rule"], function=addr,
                     rows=[[row["ea"], row["subject"], row["evidence"], "Проверено"]])
        evidence = row["evidence"]
        wrapped = dict(exact, evidence_wrap=[evidence[:1], evidence[2:]],
                       rows=[[row["ea"], row["subject"], evidence[1], "Проверено"]])
        stale = dict(wrapped, evidence_wrap=["wrong", evidence[2:]])
        for invalid in [missing, shared, stale]:
            rejected = c.server.router.route_request("tools/call", {"name": "review_batch", "arguments": {
                "instance_id": c.instance, "groups": [invalid]}})
            assert rejected.get("isError"), rejected
            assert c.call("review_finding", action="list")["total"] == 0
        result = c.call("review_batch", groups=[missing, wrapped, shared, exact],
                        failures_only=True, partial=True)
        assert (result["saved"], result["skipped"], result["total"]) == (1, 3, 4)
        assert [(r["index"], r["status"]) for r in result["reviews"]] == [
            (0, "stale"), (2, "stale"), (3, "duplicate")]
        save_and_verify(c, saved)
    with live_session(saved) as c:
        assert c.call("review_finding", action="list")["total"] == 1
        findings = c.scan(addrs=addr, kinds="argument_name", include_reviewed=True)["findings"]
        current, = [x for x in findings if x.get("review_state") == "reviewed"]
        assert current["subject"] == row["subject"] and current["review_note"] == "Проверено"


def test_reconfirm_changed_evidence_hint(build, tmp_path):
    src = tmp_path / "allocator.c"
    src.write_text("""
__declspec(dllexport) __declspec(noinline) void *allocate(unsigned long long bytes) { return (void *)bytes; }
__declspec(dllexport) void *caller(unsigned long long count) { return allocate(16 * count); }
""")
    with live_session(build(str(src), "x64")) as c:
        addr = c.exports["caller"]
        c.declare("struct Entry { unsigned __int64 key, value; };")
        c.types(allocate="void *f(unsigned __int64 bytes);", caller="Entry *f(unsigned __int64 count);")
        row, = c.scan(addrs=addr, kinds="return_cast")["findings"]
        assert "count" in row["evidence"]
        for kinds in (["return_cast", "warning"], ["return_cast", "type_conflict"]):
            rows = c.scan(addrs=addr, kinds=kinds)["findings"]
            assert [r for r in rows if r["rule"] == "return_cast"] == [row]
        saved = c.call("review_batch", items=[dict(row, note="Reviewed previous expression")])
        key = saved["reviews"][0]["review_id"]
        c.types(caller="Entry *f(unsigned __int64 newCapacity);")
        current, = c.scan(addrs=addr, kinds="return_cast")["findings"]
        assert current["evidence"] == row["evidence"].replace("count", "newCapacity")
        before = c.call("review_finding", action="list")
        for tool, args in [("review_finding", dict(action="reconfirm", review_id=key)),
                           ("review_batch", dict(reconfirm=[key]))]:
            reply = c.server.router.route_request("tools/call", {"name": tool, "arguments": {
                "instance_id": c.instance, **args}})
            assert reply["isError"] and "Evidence changed" in reply["content"][0]["text"], reply
        result = c.call("review_batch", reconfirm=[key], partial=True)
        assert result["saved"] == 0 and result["reviews"][0]["status"] == "stale"
        assert c.call("review_finding", action="list") == before


def test_reconfirm_requires_original_scope(build):
    with live_session(build("decomp_callsite")) as c:
        addr = c.exports["three_values"]
        row = c.scan(addrs=addr, kinds="argument_name")["findings"][0]
        assert row["subject"]
        saved = c.call("review_batch", items=[dict(row, note="Older finding")])
        key = saved["reviews"][0]["review_id"]
        # Model a previous scanner that supplied the same evidence without
        # a subject, or attached it to a different global at the same site.
        for change in ({"subject": ""}, {"global_ea": addr}):
            import hashlib
            import json
            prior = dict(row, **change)
            identity = [prior.get(k) for k in ("function", "rule", "ea", "global_ea")]
            identity.append(prior.get("subject") or prior["evidence"])
            old = hashlib.sha256(json.dumps(identity).encode()).hexdigest()[:32]
            c.python(f"""
import ida_netnode as nn, json
node = nn.netnode("$ ida_auto_mcp.finding_reviews.v1")
record = json.loads(node.getblob(0, "R")).popitem()[1]
record["finding"] = {prior!r}
assert node.setblob(json.dumps({{{old!r}: record}}).encode(), 0, "R")
""")
            assert old != key
            before = c.call("review_finding", action="list")
            result = c.call("review_batch", reconfirm=[old], partial=True, failures_only=True)
            assert result["saved"] == 0 and result["reviews"][0]["status"] == "stale", result
            for tool, args in [("review_finding", dict(action="reconfirm", review_id=old)),
                               ("review_batch", dict(reconfirm=[old]))]:
                reply = c.server.router.route_request("tools/call", {"name": tool, "arguments": {
                    "instance_id": c.instance, **args}})
                assert reply["isError"] and "Evidence changed" not in reply["content"][0]["text"], reply
            assert c.call("review_finding", action="list") == before


def test_funcargvec_index_hint(build):
    with live_session(build("decomp_callsite")) as c:
        setup = """import ida_typeinf
p = ida_typeinf.func_type_data_t()
p.push_back(ida_typeinf.funcarg_t())
print('once')
"""
        failure = c.call("py_eval", code=setup + "print(p[-1].type.get_size())")
        assert failure["stdout"].strip() == "once", failure
        assert "OverflowError" in failure["stderr"] and "p[p.size() - 1]" in failure["stderr"], failure
        good = c.call("py_eval", code=setup + "if p.size() > 0: print(p[p.size() - 1].type.get_size())")
        assert not good["stderr"] and len(good["stdout"].splitlines()) == 2, good


def test_digest_of_ida_bytes(build):
    import hashlib
    with live_session(build("decomp_callsite")) as c:
        ea = c.exports["three_values"]
        raw = bytes.fromhex(c.python(f"import ida_bytes; print(ida_bytes.get_bytes({ea}, 16).hex())"))
        assert len(raw) == 16
        code = f"import ida_bytes; mcp_sha256(ida_bytes.get_bytes({ea}, 16))"
        result = c.call("py_eval", code=code, json_result=True)
        assert not result["stderr"] and result["result"] == hashlib.sha256(raw).hexdigest()
        assert "expects bytes" in c.call("py_eval", code="mcp_sha256(None)")["stderr"]
        assert "not allowed" in c.call("py_eval", code="import hashlib")["stderr"]


def test_worker_close_after_local_inspection(build, tmp_path):
    import os
    import pytest
    if os.getenv("IDA_HEADLESS") != "1":
        pytest.skip("requires idalib")
    snap=tmp_path/'saved.i64'
    with live_session(build('decomp_callsite')) as c:
        addresses=[c.exports[n] for n in ('one_value','three_values')]
        saved=c.call('idb_save',path=str(snap),verify_decompilation='metadata')
        assert saved['ok'] and saved['verification']['ok']
    for i in range(3):
        with live_session(snap,load_exports=False) as c:
            assert c.call('server_health')['status']=='ok'
            ctx = c.call("py_context", action="create")["context_id"] if i == 2 else ""
            result = c.call("py_eval", context_id=ctx, code=f"""
import ida_hexrays as h
def inspect(ea):
    cf=h.decompile(ea,None,h.DECOMP_NO_CACHE)
    pc=cf.get_pseudocode()
    loc=cf.get_lvars()
    settings=h.lvar_uservec_t()
    h.restore_user_lvar_settings(settings,ea)
    return cf,pc,loc,settings
h.clear_cached_cfuncs()
for address in {addresses!r}:
    cf,pc,loc,settings=inspect(int(address,16))
    print(len(pc),len(loc))
""")
            assert not result["stderr"] and len(result["stdout"].splitlines()) == 2, result


def test_truncated_global_preview_preserves_size_checks(build):
    with live_session(build("decomp_callsite")) as c:
        c.python("""
import ida_bytes, ida_segment
ea = 0x30000000
assert ida_segment.add_segm(0, ea, ea + 0x1000, "table", "DATA")
assert ida_bytes.create_data(ea, ida_bytes.FF_DWORD, 68, -1)
assert ida_bytes.set_cmt(ea, "Table " + "x" * 2000, False)
""")
        inspect = """import ida_bytes, idc
ea = 0x30000000
assert ida_bytes.get_item_size(ea) == 68 and not idc.get_type(ea)
print(repr(ida_bytes.get_cmt(ea, False)))"""
        before = c.python(inspect)
        assert before.startswith("'Table ") and len(before) > 512
        for size in (64, 68):
            edit = dict(kind="global", addr="0x30000000", ty="unsigned int[17]", preview=True, expected_size=size)
            full, = c.call("set_type", edits=[edit], max_output_chars=0)
            short, = c.call("set_type", edits=[edit], max_output_chars=512)
            assert full["physical_size"] == full["requested_size"] == 68
            assert short["truncated"] and short["cache_id"] and "items" not in short
            assert short["applied"] is False and short["size_matches"] is (size == 68)
            for key in ("physical_size", "declared_size", "requested_size", "expected_size", "next_offset"):
                assert short[key] == full[key]
            if size != 68:
                assert short["can_apply"] is False and short["warning"] == full["warning"]
        assert c.python(inspect) == before


@pytest.mark.parametrize("scenario", ["head", "members", "user", "changed"])
def test_guard_keeps_structure_offset_references(build, scenario, tmp_path):
    with live_session(build("decomp_callsite", architecture="x64")) as c:
        c.declare("struct GuardOffsets { unsigned int flags, first, spare, second; };")
        setup = """
import ida_bytes as b, ida_typeinf as ti, ida_nalt as na, ida_xref as xr, idautils, ida_auto
records = list(range(0x30000000, 0x300000b0, 16))
def targets(ea):
    return [ea+0x800, ea+0x804]
"""
        setup += f"scenario = {scenario!r}\n"
        c.python(setup + """
import ida_segment
assert ida_segment.add_segm(0, records[0], records[0]+0x1000, "offsets", "DATA")
t=ti.tinfo_t()
assert t.get_named_type(None, "GuardOffsets")
for ea in records:
    for off,dst in zip((4,12),targets(ea)):
        b.put_dword(ea+off, dst)
    assert b.create_struct(ea,16,t.get_tid())
    na.set_tinfo(ea,t)
assert ida_auto.auto_wait()
for ea in records:
    for dst in targets(ea):
        assert xr.add_dref(ea,dst,xr.dr_O | (xr.XREF_USER if scenario=="user" else 0))
""")
        check = setup + """
for ea in records:
    assert b.get_item_size(ea)==16
    t=ti.tinfo_t()
    assert na.get_tinfo(t,ea) and t.get_size()==16
    refs=[(x.to,bool(x.user)) for x in idautils.XrefsFrom(ea) if x.type==xr.dr_O]
    assert sorted(refs)==[(dst, scenario=="user") for dst in targets(ea)],(hex(ea),refs)
    for dst in targets(ea):
        assert [x.frm for x in idautils.XrefsTo(dst) if x.type==xr.dr_O]==[ea]
"""
        c.python(check)
        split = c.call_result("py_eval", code=setup + """
for ea in records:
    t=ti.tinfo_t()
    assert na.get_tinfo(t,ea)
    old=ida_auto.get_auto_state()
    try:
        if scenario=="members":
            ida_auto.set_auto_state(ida_auto.AU_TYPE)
        assert b.del_items(ea,b.DELIT_SIMPLE,16)
        assert b.create_data(ea,b.FF_DWORD,4,-1)
        if scenario=="members":
            for off,dst in zip((4,12),targets(ea)):
                assert b.create_data(ea+off,b.FF_DWORD,4,-1)
                assert xr.add_dref(ea+off,dst,xr.dr_O)
                assert dst in list(idautils.DataRefsFrom(ea+off))
        if scenario=="changed":
            b.put_dword(ea+4,0)
        na.set_tinfo(ea,t)
        assert b.get_item_size(ea)==4
    finally:
        if scenario=="members":
            ida_auto.set_auto_state(old)
""")
        assert not split["stderr"], split
        if scenario == "changed":
            assert split["status"] == "integrity_failed" and split["data_integrity"]["mismatches"] == 11
            assert "bytes changed" in split["data_integrity"]["examples"][0]["error"]
            return
        assert not split.get("error"), split
        assert split["data_integrity"]["affected"] == 11
        assert split["data_integrity"]["mismatches"] == 0
        assert all(r["verified_drefs"] == 2 for r in split["data_integrity"]["examples"])
        for _ in range(2):
            assert c.call("analysis_wait", timeout_sec=60)["finished"]
            c.python(check)
        snapshot = tmp_path / "restored.i64"
        assert c.call("idb_save", path=str(snapshot), verify_decompilation="sample", timeout_sec=120)["ok"]
    with live_session(snapshot, load_exports=False) as copy:
        copy.python(check)


def test_review_batch_malformed_links(build):
    with live_session(build("decomp_callsite")) as c:
        addr = c.exports["one_value"]
        c.python(f"assert ida_name.set_name({addr}, 'unknown_libname_7')")
        row, = c.scan(addrs=addr, kinds="placeholder_name")["findings"]
        item = dict(row, note="Checked fixture", related_addrs=[addr])
        key = c.call("review_batch", items=[item])["reviews"][0]["review_id"]
        c.python(f"""
import ida_netnode as nn, json
node = nn.netnode("$ ida_auto_mcp.finding_reviews.v1")
records = json.loads(node.getblob(0, "R"))
records[{key!r}]["related"] = [{addr!r}]
nn._invalid_test_blob = json.dumps(records).encode()
assert node.setblob(nn._invalid_test_blob, 0, "R")
""")
        for args in (dict(reconfirm=[key]), dict(groups=[dict(function=addr, rule=row["rule"], review_ids=[key])]),
                     dict(items=[dict(row, note="Edited note")])):
            reply = c.server.router.route_request("tools/call", {"name": "review_batch", "arguments": {
                "instance_id": c.instance, **args}})
            assert reply["isError"] and "Invalid saved review addresses" in reply["content"][0]["text"], reply
        c.python("""import ida_netnode as nn
assert nn.netnode("$ ida_auto_mcp.finding_reviews.v1").getblob(0, "R") == nn._invalid_test_blob
del nn._invalid_test_blob""")
        assert c.call("review_batch", items=[item])["saved"] == 1


def test_review_batch_incoming_item_edges(build):
    with live_session(build("decomp_callsite")) as c:
        c.python("""
import ida_bytes, ida_funcs, ida_problems, ida_segment, ida_ua, ida_xref
start = 0x30000000
obj = start + 0x100
assert ida_segment.add_segm(0, start, start + 0x1000, "test_code", "CODE")
ida_bytes.put_bytes(start, bytes.fromhex("90 90 90 c3"))
for i in range(4):
    assert ida_ua.create_insn(start + i) == 1
assert ida_funcs.add_func(start, start + 4)
assert ida_bytes.create_dword(obj, 4)
assert ida_xref.add_dref(start+2, obj+1, ida_xref.dr_O | ida_xref.XREF_USER)
for i in range(2):
    ida_problems.remember_problem(ida_problems.PR_ILLADDR, start + i, "fixture")
""")
        findings = c.call("decomp_scan", addrs=["0x30000000"], kinds=["ida_problem"])["findings"]
        items = [dict(row, note="Checked fixture") for row in findings if "fixture" in row["evidence"]]
        assert len(items) == 2
        assert len(c.call("review_batch", function_items=items)["reviews"]) == 2
        opts = dict(touching="0x30000103", include_items=True, count=1, brief=True)
        def run(**extra):
            return c.call("review_batch", verify_only=True, verify_page=dict(opts, **extra))
        assert run()["records_total"] == 0
        empty = run(plan_only=True)
        assert empty["selected"] == 0 and not empty["by_rule"] and "verified" not in empty
        plan = run(include_referrers=True, plan_only=True, timing=True, brief=False)
        assert plan["plan_only"] and plan["selected"] == 1 and plan["records_total"] == 2
        assert plan["by_function"] == {"0x30000000": 1} and plan["by_rule"] == {"ida_problem": 1}
        assert plan["timing"]["calls"] == 0 and "verified" not in plan
        first = run(include_referrers=True, digest=plan["digest"])
        assert first["verified"] == 1 and first["records_total"] == 2
        cursor = dict(include_referrers=True, offset=first["next_offset"], digest=first["digest"])
        next_plan = run(**cursor, plan_only=True)
        assert "by_function" not in next_plan and next_plan["selected"] == 1
        assert next_plan["next_offset"] is None and next_plan["digest"] == plan["digest"]
        assert run(**cursor) == dict(verified=1, next_offset=None)
        c.python("import ida_xref; ida_xref.del_dref(0x30000002, 0x30000101)")
        with pytest.raises(AssertionError, match="changed"):
            run(**cursor, plan_only=True)
        with pytest.raises(AssertionError, match="changed"):
            run(**cursor)
        assert run(include_referrers=True)["records_total"] == 0


def test_review_batch_mixed_items_and_ids(build):
    with live_session(build("decomp_callsite")) as c:
        c.python("""
import ida_bytes, ida_funcs, ida_problems, ida_segment, ida_ua
start = 0x30000000
assert ida_segment.add_segm(0, start, start + 0x1000, "test_code", "CODE")
ida_bytes.put_bytes(start, b'\\x90' * 170 + b'\\xc3')
for i in range(171):
    assert ida_ua.create_insn(start + i) == 1
assert ida_funcs.add_func(start, start + 171)
for i in range(170):
    ida_problems.remember_problem(ida_problems.PR_ILLADDR, start + i, "fixture")
""")
        addr = "0x30000000"
        def scan():
            return c.call("decomp_scan", addrs=[addr], kinds=["ida_problem"],
                          limit=500, include_reviewed=True, max_output_chars=0)["findings"]

        items = [dict(row, note="Checked fixture boundary") for row in scan() if "fixture" in row["evidence"]]
        assert len(items) == 170
        def reject(**args):
            result = c.server.router.route_request("tools/call", {"name": "review_batch", "arguments": {
                "instance_id": c.instance, **args}})
            assert result["isError"], result

        initial = c.call("review_batch", function_items=items, max_output_chars=0)
        ids = [row["review_id"] for row in initial["reviews"]]
        assert len(ids) == 170
        reject(reconfirm=ids * 3)
        assert c.call("review_batch", reconfirm=ids, summary_only=True) == dict(
            saved=170, skipped=0, total=170, skipped_indices={})
        assert c.call("review_finding", action="audit_refs") == dict(
            checked=170, skipped=0, changed=0, total=0, groups=[], next_offset=None)
        # Change only a reference, leaving the saved review blob untouched.
        source = c.exports["one_value"]
        c.python(f"import ida_xref as xr; assert xr.add_dref({source}, {addr}, xr.dr_O | xr.XREF_USER)")
        assert c.call("review_finding", action="audit_refs") == dict(
            checked=170, skipped=0, changed=170, total=1,
            groups=[dict(function=addr, changed=170)], next_offset=None)
        assert c.call("review_finding", action="audit_refs", compact=True, count=500)["groups"] == [[addr, 170]]
        batch_scan = dict(addrs=[addr], kinds=["ida_problem"], include_reviewed=True,
                          include_batch_groups=True, limit=500)
        batch = c.call("decomp_scan", **batch_scan, compact=True, max_output_chars=0)
        assert [g["review_page"][:2] for g in batch["batch_groups"]] == [[0, 100], [100, 70]]
        clipped_scan = c.call("decomp_scan", **batch_scan, max_output_chars=1600)
        assert clipped_scan["partial"] and "batch_groups" not in clipped_scan
        head = c.call("review_batch", verify_only=True, verify_page={"count": 5})
        assert head["skipped_ids"] == {"changed_components": sorted(ids)[:5]}
        assert head["records_total"] == 170 and head["next_offset"] == 5
        raw_head = c.call("review_batch", verify_only=True, verify_page={"count": 5, "blob_digest": True})
        assert raw_head["digest"] != head["digest"]
        assert dict(raw_head, digest=head["digest"]) == head
        raw_cursor = dict(offset=5, digest=raw_head["digest"], blob_digest=True)
        reject(verify_only=True, verify_page=dict(raw_cursor, blob_digest=False))
        assert c.call("review_batch", verify_only=True, verify_page={"count": 5, "isolate_bytes": 1}) == head
        reject(verify_only=True, verify_page={"isolate_bytes": True})
        reject(verify_only=True, verify_page={"timing": 1})
        timed = c.call("review_batch", verify_only=True, verify_page={"count": 5, "timing": True})
        stats = timed.pop("timing")
        assert timed == head and stats["calls"] > 0 and stats["slowest_ea"]
        assert stats["elapsed_ms"] >= stats["decompile_ms"] >= stats["slowest_ms"] >= 0
        scoped = c.call("review_batch", verify_only=True, verify_page={"touching": addr, "count": 5})
        assert scoped["skipped_ids"] == head["skipped_ids"] and scoped["digest"] != head["digest"]
        site = c.call("review_batch", verify_only=True, verify_page={"touching": "0x30000001"})
        assert site["records_total"] == 1 and site["next_offset"] is None
        expanded = c.call("review_batch", verify_only=True, verify_page={
            "touching": addr, "count": 5, "include_chunks": True})
        assert expanded["skipped_ids"] == head["skipped_ids"] and expanded["digest"] != scoped["digest"]
        reject(verify_only=True, verify_page={"touching": "0x30000001", "include_chunks": True})
        union = c.call("review_batch", verify_only=True, verify_page={
            "touching": [addr, "0x30000001", addr], "count": 5})
        assert union["records_total"] == 170 and union["skipped_ids"] == head["skipped_ids"]
        assert union["digest"] != scoped["digest"]
        reject(verify_only=True, verify_page={"touching": []})
        empty = c.call("review_batch", verify_only=True, verify_page={"touching": "0x300000AA"})
        assert empty["records_total"] == empty["total"] == 0
        measured = c.call("review_batch", verify_only=True, verify_page={
            "touching": "0x300000AA", "brief": True, "timing": True})
        zero = measured["timing"]
        assert zero["calls"] == zero["decompile_ms"] == zero["slowest_ms"] == 0
        assert zero["slowest_ea"] is None and measured["digest"] == empty["digest"]
        assert c.call("review_batch", verify_only=True, verify_page={
            "touching": "0x300000AA", "brief": True}) == dict(
                verified=0, next_offset=None, digest=empty["digest"], records_total=0)
        reject(verify_only=True, verify_page={"offset": 5, "digest": scoped["digest"]})
        cursor = dict(offset=5, count=500, digest=head["digest"])
        tail = c.call("review_batch", verify_only=True, verify_page=cursor, max_output_chars=0)
        assert tail["skipped_ids"] == {"changed_components": sorted(ids)[5:]}
        measured = c.call("review_batch", verify_only=True, verify_page=dict(cursor, timing=True),
                          max_output_chars=0)
        assert measured.pop("timing")["calls"] > 0 and measured == tail
        assert c.call("review_batch", verify_only=True, verify_page=dict(cursor, brief=True),
                      max_output_chars=0) == tail
        assert tail["next_offset"] is None
        raw_tail = c.call("review_batch", verify_only=True, verify_page=raw_cursor, max_output_chars=0)
        assert dict(raw_tail, digest=tail["digest"]) == tail
        reject(verify_page={})
        reject(verify_only=True, verify_page={}, forget=ids)
        reject(verify_only=True, verify_page={"offset": 1})
        # A failed check must never repair fingerprints or migrate a decision.
        verify = dict(verify_only=True, groups=batch["batch_groups"])
        report = c.call("review_batch", **verify, max_output_chars=0)
        assert report == dict(verified=0, total=170, skipped=170,
                              skipped_indices={"changed_components": list(range(170))})
        reject(verify_only=True, items=items[:1])
        reject(verify_only=True, reconfirm=ids, use_cache=True)
        reject(verify_only=True, forget=ids)
        reject(verify_only=True, groups=[{"function": addr, "rule": "ida_problem", "items": items[:1]}])
        assert c.call("review_finding", action="audit_refs")["changed"] == 170
        all_details = dict(action="audit_refs", audit_details=True)
        page = c.call("review_finding", **all_details, compact=True, count=2)
        assert page["changes"] == [[addr, key, "ida_problem", [addr]] for key in sorted(ids)[:2]]
        assert page["next_offset"] == 2 and page["total"] == 170
        tail = c.call("review_finding", **all_details, offset=169)
        assert tail["changes"] == [dict(function=addr, review_id=max(ids), rule="ida_problem", references=[addr])]
        assert tail["next_offset"] is None
        detail = dict(action="audit_refs", function=addr)
        first = c.call("review_finding", **detail, count=1)
        assert first["checked"] == first["changed"] == first["total"] == 170
        assert first["next_offset"] == 1
        assert first["changes"] == [dict(review_id=min(ids), rule="ida_problem", references=[addr])]
        limited = c.call("review_finding", **detail, offset=1, count=500, compact=True, max_output_chars=600)
        assert limited["partial"] and limited["truncated"] and limited["cache_id"]
        assert limited["next_offset"] == 1 + len(limited["changes"]) < 170
        next_page = c.call("review_finding", **detail, offset=limited["next_offset"], count=500,
                           compact=True, max_output_chars=0)
        tail = c.call("review_finding", **detail, rule="ida_problem", offset=1, count=500,
                      compact=True, max_output_chars=0)
        assert limited["changes"] + next_page["changes"] == tail["changes"]
        clipped = c.call("review_finding", action="list", function=addr, rule="ida_problem",
                         include_batch_group=True, count=100, max_output_chars=1200)
        assert clipped["partial"] and "batch_group" not in clipped
        assert clipped["next_offset"] == len(clipped["reviews"]) > 0
        listing = dict(action="list", function=addr, rule="ida_problem", count=100)
        plain = c.call("review_finding", **listing, max_output_chars=0)
        short = c.call("review_finding", **listing, compact=True, max_output_chars=0)
        assert [dict(zip(short["review_columns"], r)) for r in short["reviews"]] == plain["reviews"]
        assert short["next_offset"] == plain["next_offset"] == 100
        assert short["total"] == plain["total"] == 170
        limited_list = c.call("review_finding", **listing, compact=True, include_batch_group=True,
                              offset=2, max_output_chars=1200)
        assert limited_list["partial"] and "batch_group" not in limited_list
        assert limited_list["review_columns"] == short["review_columns"]
        assert 2 < limited_list["next_offset"] < 100
        assert limited_list["reviews"] == short["reviews"][2:limited_list["next_offset"]]
        assert tail["changes"] == [[key, "ida_problem", [addr]] for key in sorted(ids)[1:]]
        assert tail["next_offset"] is None
        assert c.call("review_finding", **detail, rule="warning")["checked"] == 0
        with pytest.raises(AssertionError, match="1..500"):
            c.call("review_finding", action="audit_refs", count=501)
        with pytest.raises(AssertionError, match="1..100"):
            c.call("review_finding", action="list", count=101)
        c.python(f"import ida_xref as xr; xr.del_dref({source}, {addr})")
        assert c.call("review_finding", action="audit_refs")["changed"] == 0
        assert c.call("review_finding", **detail)["changes"] == []
        ok = dict(verified=170, total=170, skipped=0, skipped_indices={})
        assert c.call("review_batch", **verify) == ok
        assert c.call("review_batch", verify_only=True, reconfirm=ids) == ok
        reject(verify_only=True, reconfirm=["missing"])
        c.call("review_batch", items=[dict(items[0], note="Updated note")])
        reject(**verify)
        reject(verify_only=True, verify_page=cursor)
        reject(verify_only=True, verify_page=raw_cursor)
        page_check = c.call("review_batch", verify_only=True, verify_page={"count": 500})
        assert page_check["verified"] == 170 and not page_check["skipped_ids"]
        first = c.call("review_batch", verify_only=True, verify_page={"count": 5, "brief": True})
        assert first == dict(verified=5, records_total=170, digest=page_check["digest"], next_offset=5)
        reject(verify_only=True, verify_page=dict(cursor, brief=True))
        assert c.call("review_batch", verify_only=True, verify_page=dict(
            cursor, digest=first["digest"], brief=True, compact_failures=True)) == dict(
                verified=165, next_offset=None)
        assert c.call("review_batch", verify_only=True, reconfirm=ids) == ok
        assert c.call("review_batch", forget=ids)["remaining"] == 0

        # Five new findings and one exact saved ID in a single request.
        previous = dict(items[5], note="Retain this note", related_addrs=[addr])
        key = c.call("review_batch", items=[previous])["reviews"][0]["review_id"]
        reject(items=items[:5], reconfirm=["missing"], partial=True)
        reject(items=items[:5], reconfirm=[key, key])
        reject(items=items[:6], reconfirm=[key])
        reject(items=items[:100], reconfirm=[key])
        reject(items=[], reconfirm=[key])
        assert [x["review_note"] for x in scan() if x.get("review_state") == "reviewed"] == [previous["note"]]
        mixed = c.call("review_batch", items=items[:5], reconfirm=[key], verbose=True, max_output_chars=0)
        assert mixed["saved"] == 6 and not mixed["skipped"]
        assert [x["index"] for x in mixed["reviews"]] == list(range(6))
        last = mixed["reviews"][-1]
        assert last["review_id"] == key and last["note"] == previous["note"]
        assert last["related_addrs"] == [addr]
        compact = c.call("review_batch", reconfirm=[key])
        assert compact["reviews"] == [dict(review_id=key, index=0, status="recorded")]
        group = dict(function=addr, rule="ida_problem", review_ids=[key])
        assert c.call("review_batch", groups=[group]) == compact
        assert c.call("review_batch", groups=[group], verbose=True)["reviews"] == [dict(last, index=0)]
        assert c.call("review_finding", action="reconfirm", review_id=key)["related_addrs"] == [addr]
        keys = [x["review_id"] for x in mixed["reviews"]]
        assert c.call("review_batch", items=items[:5], reconfirm=[key], failures_only=True) == dict(
            saved=6, skipped=0, total=6, reviews=[])
        assert c.call("review_batch", forget=keys)["remaining"] == 0
        key = c.call("review_batch", items=[previous])["reviews"][0]["review_id"]
        c.python("import ida_problems as p; p.forget_problem(p.PR_ILLADDR, 0x30000005)")
        reject(items=items[:5], reconfirm=[key])
        assert not any(x.get("review_state") == "reviewed" for x in scan())
        result = c.call("review_batch", items=items[:5], reconfirm=[key], partial=True, failures_only=True)
        assert result["saved"] == 5 and result["skipped"] == 1
        assert result["reviews"][0]["index"] == 5 and result["reviews"][0]["status"] == "stale"


def test_review_batch_cold_large_store_keeps_untouched_records(build):
    with live_session(build("decomp_callsite")) as c:
        addr = c.exports["one_value"]
        c.python(f"assert ida_name.set_name({addr}, 'unknown_libname_7')")
        row, = c.scan(addrs=addr, kinds="placeholder_name")["findings"]
        item = dict(row, note="Первичная проверка")
        key = c.call("review_batch", items=[item])["reviews"][0]["review_id"]
        # Simulate opening a large store with a real finding after six full blocks.
        c.python(f"""
import ida_netnode as nn, json
node = nn.netnode("$ ida_auto_mcp.finding_reviews.v1")
original = json.loads(node.getblob(0, "R"))
data = {{f"{{i:032x}}": {{"note": "Сохранить", "related": [i]}} for i in range(769)}}
data[{key!r}] = original[{key!r}]
assert node.setblob(json.dumps(data).encode(), 0, "R")
""")
        for note in ("Вторая проверка", "Последняя проверка"):
            result = c.call("review_batch", items=[dict(item, note=note)], failures_only=True)
            assert result == dict(saved=1, skipped=0, total=1, reviews=[])
            c.python(f"""
import ida_netnode as nn, json
node = nn.netnode("$ ida_auto_mcp.finding_reviews.v1")
data = json.loads(node.getblob(0, "R"))
assert data.pop({key!r})["note"] == {note!r}
assert data == {{f"{{i:032x}}": {{"note": "Сохранить", "related": [i]}} for i in range(769)}}
""")



def test_separate_register_copy_preview_persistence_and_undo(build, tmp_path):
    source = tmp_path / "copy.c"
    source.write_text("__declspec(dllexport) int fixture(void) { return 1; }", encoding="ascii")
    with live_session(build(str(source), architecture="x64", optimization="/O2")) as c:
        c.python("""
import idc, ida_bytes, ida_funcs, ida_segment, ida_ua, ida_auto
start = 0x30000000
assert ida_segment.add_segm(0, start, start + 4096, "regcopy", "CODE")
seg = ida_segment.getseg(start)
seg.bitness = 2
seg.update()
# Save requested byte count across a callback, then compare it to the result.
code = bytes.fromhex("53 48 83 ec 20 4c 89 c0 41 89 d0 8b 11 41 29 d0 44 8b 49 04 41 01 d1 "
                     "44 89 c3 48 01 ca ff d0 48 39 d8 0f 94 c0 48 83 c4 20 5b c3")
ida_bytes.put_bytes(start, code)
pos = start
while pos < start + len(code):
    size = ida_ua.create_insn(pos)
    assert size > 0
    pos += size
assert ida_funcs.add_func(start, pos) and idc.SetType(start, "bool readSpan(unsigned int *p, unsigned int size, unsigned __int64 (*cb)(void *, void *, unsigned __int64, unsigned int));")
ida_auto.auto_wait()
""")
        addr = "0x30000000"
        opts = dict(addr=addr, sites=["0x30000017"], mode="register_copy")
        original = c.call("decompile", addr=addr)["code"]
        assert "== (unsigned int)cb" in original
        for sites in (["0x3000000d"], ["0x30000017"] * 2, ["0x30000018"]):
            bad = c.server.router.route_request("tools/call", {"name": "separate_stores",
                "arguments": dict(opts, sites=sites, instance_id=c.instance, preview=False)})
            assert bad["isError"] and "Internal Error" not in str(bad)
        preview = c.call("separate_stores", **opts)
        assert not preview["applied"] and c.call("decompile", addr=addr)["code"] == original
        saved = c.call("separate_stores", **opts, preview=False)
        assert saved["applied"] and saved["rows"] == preview["rows"]
        assert c.call("separate_stores", **opts)["unchanged"]
        updated = c.call("decompile", addr=addr)["code"]
        binding = saved["rows"][0]["assignments"][0].split(" = ")[0]
        assert "== " + binding + ";" in updated and "size -" in updated
        assert "(unsigned int)cb" not in updated and "LODWORD" not in updated
        assert not c.scan(addrs=addr, kinds="uninitialized_local")["findings"]
        assert c.call("repair_status", addrs=addr)["rows"][0]["active"] == 1
        assert c.call("undo_annotations", undo_token=saved["undo_token"])["rolled_back"]
        assert c.call("decompile", addr=addr)["code"] == original



@pytest.mark.parametrize("base", [False, True, "different_slot"])
def test_stack_lea_address_repair(build, tmp_path, base):
    import json
    source = tmp_path / "copy.c"
    source.write_text("__declspec(dllexport) int fixture(void) { return 1; }", encoding="ascii")
    with live_session(build(str(source), architecture="x64", optimization="/O2")) as c:
        c.python("""
import idc, ida_bytes, ida_funcs, ida_segment, ida_ua, ida_auto
start = 0x30000000
assert ida_segment.add_segm(0, start, start + 4096, "regcopy", "CODE")
seg = ida_segment.getseg(start)
seg.bitness = 2
seg.update()
# Two references to the same stack byte, with a pointer difference truncated to int.
code = bytes.fromhex("53 48 83 ec 40 48 8d 5c 24 37 88 0b 48 ff cb ff ca 75 f7 "
                     "48 8d 44 24 37 29 d8 48 83 c4 40 5b c3")
if USE_BASE:
    code = code.replace(bytes.fromhex("24 37"), bytes.fromhex("24 20")).replace(
        bytes.fromhex("48 ff cb"), bytes.fromhex("48 ff c3"))
if OTHER_SLOT:
    code = code.replace(bytes.fromhex("48 8d 44 24 20"), bytes.fromhex("48 8d 44 24 21"))
ida_bytes.put_bytes(start, code)
pos = start
while pos < start + len(code):
    size = ida_ua.create_insn(pos)
    assert size > 0
    pos += size
assert ida_funcs.add_func(start, pos) and idc.SetType(start, "int writeDigits(char digit, int count);")
ida_auto.auto_wait()
import ida_typeinf as ti, ida_frame
t = ti.tinfo_t()
assert ti.parse_decl(t, None, "char digits[24];", ti.PT_SIL)
fn = ida_funcs.get_func(start)
ida_frame.delete_frame_members(fn, 32, 56)
assert ida_frame.define_stkvar(fn, "digits", 32 - fn.frsize, t), fn.frsize
ida_auto.auto_wait()
""".replace("USE_BASE", str(bool(base))).replace("OTHER_SLOT", str(base == "different_slot")))
        addr = "0x30000000"
        opts = dict(addr=addr, sites=["0x30000013"])
        original = c.call("decompile", addr=addr)["code"]
        if base == "different_slot":
            assert " + 33 - " in original and " = digits;" in original, original
            bad = c.server.router.route_request("tools/call", {"name": "repair_pointer_index",
                "arguments": dict(opts, instance_id=c.instance, preview=False)})
            assert bad["isError"] and "Unverified" in str(bad), bad
            assert c.call("decompile", addr=addr)["code"] == original
            return
        if base:
            assert " + 32 - " in original and " = digits;" in original, original
        else:
            assert " + 55 - " in original and original.count("&digits[23]") == 1
        for rejected in (["0x30000005"], ["0x30000014"], ["0x30000013"] * 2):
            bad = c.server.router.route_request("tools/call", {"name": "repair_pointer_index",
                "arguments": dict(opts, sites=rejected, instance_id=c.instance, preview=False)})
            assert bad["isError"] and "Internal Error" not in str(bad)
        preview = c.call("repair_pointer_index", **opts)
        assert preview["indexes"][0]["offset"] == (0 if base else 23) and preview["indexes"][0]["count"] == 1
        assert c.call("decompile", addr=addr)["code"] == original
        saved = c.call("repair_pointer_index", **opts, preview=False)
        after = c.call("decompile", addr=addr)["code"]
        if base:
            assert "return (int)digits - " in after and " + 32 - " not in after, after
        else:
            assert after.count("&digits[23]") == 2 and "return (int)&digits[23] - " in after
        assert saved["applied"] and preview["indexes"] == saved["indexes"]
        status = c.call("repair_status", addrs=addr)["rows"][0]
        assert status["active"] == 1 and not status["inactive"]
        warnings = json.loads(c.python("""
import ida_hexrays as h, json
cf=h.decompile(0x30000000, flags=h.DECOMP_NO_CACHE)
cf.get_pseudocode()
print(json.dumps([dict(site=hex(x.ea), id=x.id, text=x.text or "") for x in cf.get_warnings()
                  if x.ea == 0x30000013]))
"""))
        assert any(w["id"] == 42 for w in warnings)
        assert status["site_warnings"] == warnings
        evidence, = c.call("repair_status", addrs=addr, timeout_sec=60)["rows"][0]["unused_stack_inputs"]
        assert evidence["site"] == opts["sites"][0] and evidence["uses"] == 0
        assert evidence["anchor"] == saved["indexes"][0]["anchor"]
        assert evidence["array_id"] == saved["indexes"][0]["local"]
        assert evidence["offset"] == (0 if base else 23)
        assert c.call("undo_annotations", undo_token=saved["undo_token"])["rolled_back"]
        assert "site_warnings" not in c.call("repair_status", addrs=addr)["rows"][0]
        assert c.call("decompile", addr=addr)["code"] == original


def test_array_base_repair(build, tmp_path):
    source = tmp_path / "tables.c"
    source.write_text("__declspec(dllexport) int fixture(void) { return 1; }", encoding="ascii")
    with live_session(build(str(source), architecture="x64", optimization="/O2")) as c:
        c.declare("struct IndexPair { unsigned __int64 key; unsigned __int64 value; };")
        c.python("""
import idc, ida_bytes, ida_funcs, ida_segment, ida_ua, ida_auto
start = 0x30000000
assert ida_segment.add_segm(0, start, start + 4096, "tables", "CODE")
seg = ida_segment.getseg(start)
seg.bitness = 2
seg.update()
# The two loads share an earlier RIP-relative base. The other functions
# overwrite its low dword or have a conditional edge past the LEA.
for off, pre, middle in [(0, "", ""), (64, "", "31 d2"), (128, "74 07", "")]:
    ea = start + off
    prefix = bytes.fromhex(pre)
    disp = start + 512 - ea - len(prefix) - 7
    code = prefix + bytes.fromhex("48 8d 15") + disp.to_bytes(4, "little")
    code += bytes.fromhex(middle + " 48 03 c9 48 8b 84 ca 00 01 00 00 4c 8b 84 ca 08 01 00 00 49 03 c0 c3")
    ida_bytes.put_bytes(ea, code)
    pos = ea
    while pos < ea + len(code):
        size = ida_ua.create_insn(pos)
        assert size > 0
        pos += size
    assert ida_funcs.add_func(ea, pos)
    assert idc.SetType(ea, "unsigned __int64 lookup%d(unsigned __int64 index);" % off)
ida_auto.auto_wait()
for off, name in [(512, "firstPairs"), (768, "secondPairs")]:
    ida_bytes.del_items(start+off, ida_bytes.DELIT_SIMPLE, 128)
    ida_bytes.put_bytes(start+off, bytes(range(128)))
    assert idc.SetType(start+off, "IndexPair pairs[8];"), off
    import ida_name
    assert ida_name.set_name(start+off, name, ida_name.SN_NOWARN | ida_name.SN_FORCE), (off, name, idc.get_name(start+off))
ida_auto.auto_wait()
""")
        addr = "0x30000000"
        opts = dict(addr=addr, base_lea=addr, target_array="0x30000300", sites=["0x3000000a", "0x30000012"])
        original = c.call("decompile", addr=addr)["code"]
        assert "firstPairs" in original and "secondPairs" not in original, original
        for changes in [dict(target_array="0x30000308"), dict(base_lea=""), dict(sites=[addr]),
                        dict(addr="0x30000040", base_lea="0x30000040", sites=["0x3000004c"]),
                        dict(addr="0x30000080", base_lea="0x30000082", sites=["0x3000008c"])]:
            bad = c.server.router.route_request("tools/call", {"name": "repair_pointer_index",
                "arguments": dict(opts | changes, instance_id=c.instance, preview=False)})
            assert bad["isError"] and "Internal Error" not in str(bad), bad
        plan = c.call("repair_pointer_index", **opts)
        assert [x["field"] for x in plan["indexes"]] == [0, 8]
        assert c.call("decompile", addr=addr)["code"] == original
        saved = c.call("repair_pointer_index", **opts, preview=False)
        after = c.call("decompile", addr=addr)["code"]
        assert "firstPairs" not in after and after.count("secondPairs") == 2, after
        assert c.call("repair_status", addrs=addr)["rows"][0]["active"] == 2
        assert c.call("undo_annotations", undo_token=saved["undo_token"])["rolled_back"]
        assert c.call("decompile", addr=addr)["code"] == original
        c.call("repair_pointer_index", **opts, preview=False)
        c.python("import idc\nassert idc.SetType(0x30000300, 'unsigned __int64 words[16];')")
        assert c.call("repair_status", addrs=addr)["rows"][0]["active"] == 0
        assert "firstPairs" in c.call("decompile", addr=addr)["code"]


@pytest.mark.parametrize("batch", [False, True])
def test_union_qword_to_two_dwords(build, batch):
    with live_session(build("decomp_callsite", architecture="x64")) as c:
        c.declare("struct TestPair { unsigned int mode; unsigned int variant; unsigned __int64 payload; };",
                  "struct TestHandle { void *ops; };",
                  "union TestScratch { TestPair decoded; TestHandle context; };")
        c.python("""
import idc, ida_bytes, ida_funcs, ida_segment, ida_ua, ida_auto, ida_hexrays as h, ida_pro
start = 0x30000000
assert ida_segment.add_segm(0, start, start + 0x1000, "test_split", "CODE")
seg = ida_segment.getseg(start)
seg.bitness = 2
seg.update()
# Reserve a stack slot, initialize a qword to 1, pass its address, return.
code=bytes.fromhex("48 83 ec 38 48 c7 44 24 20 01 00 00 00 48 8d 4c 24 20 e8 09 00 00 00 48 83 c4 38 c3")
for addr, data in [(start+32,b'\\xc3'),(start,code)]:
    ida_bytes.put_bytes(addr,data)
    pos=addr
    while pos<addr+len(data):
        size=ida_ua.create_insn(pos)
        assert size>0
        pos+=size
    assert ida_funcs.add_func(addr,pos)
assert idc.SetType(start+32, "void __fastcall accept_pair(TestScratch *p);")
ida_auto.auto_wait()
cf=h.decompile(start)
cf.get_pseudocode()
v=ida_pro.intvec_t()
v.push_back(1)
cf.set_user_union_selection(start+4,v)
cf.save_user_unions()
h.mark_cfunc_dirty(start)
""")
        addr = "0x30000004"
        before = c.call("union_selection", addr=addr)["expressions"]
        assert len(before) == 1 and before[0]["selected"] == 1, before
        choice = dict(addr=addr, expression_id=before[0]["expression_id"], member_index=0)
        if batch:
            assert c.call("union_selection", addr=addr, edits=[choice]) == {"changed": 1, "verified": 1}
        else:
            assert c.call("union_selection", **choice)["changed"]
        after = c.call("union_selection", addr=addr)["expressions"]
        version = c.python("import ida_kernwin; print(ida_kernwin.get_kernel_version())").strip()
        if version.startswith("9.2") or (not version.startswith("9.5") and len(after) == 1):
            assert [x["selected"] for x in after] == [0]
            assert "*(_QWORD *)&p.decoded.mode = 1;" in after[0]["line"]
            return
        assert [x["selected"] for x in after] == [0, 0]
        assert ".mode = 1" in after[0]["line"] and ".variant = 0" in after[1]["line"]


def test_out_argument_stack_split(build):
    with live_session(build("decomp_callsite", architecture="x64")) as c:
        c.declare("struct OutputObject { unsigned int size; };")
        c.python("""
import idc, ida_bytes, ida_funcs, ida_segment, ida_ua, ida_auto
start = 0x30000000
assert ida_segment.add_segm(0, start, start + 0x1000, "test_output", "CODE")
seg = ida_segment.getseg(start)
seg.bitness = 2
seg.update()
# The first call consumes an integer slot. The next fills it through argument 1.
code=bytes.fromhex("48 83 ec 28 48 89 4c 24 20 48 8d 4c 24 20 e8 2d 00 00 00 48 8d 54 24 20 33 c9 e8 31 00 00 00 48 8b 44 24 20 48 83 c4 28 c3")
for addr, data in [(start+64,b'\\xc3'),(start+80,b'\\xc3'),(start,code)]:
    ida_bytes.put_bytes(addr,data)
    pos=addr
    while pos<addr+len(data):
        size=ida_ua.create_insn(pos)
        assert size>0
        pos+=size
    assert ida_funcs.add_func(addr,pos)
assert idc.SetType(start+64, "void __fastcall read_slot(const unsigned __int64 *p);")
assert idc.SetType(start+80, "void __fastcall produce(int kind, OutputObject **out);")
ida_auto.auto_wait()
""")
        addr = "0x30000000"
        def slots():
            return [x for x in c.call("list_locals", addr=addr)["locals"] if "stack_offset" in x]
        before = slots()
        assert len(before) == 1, before
        args = dict(addr=addr, at="0x3000001a", boundary="out_argument",
                    local=before[0]["local_id"], new_type="OutputObject *")
        for change in (dict(at="0x3000000e", new_type="unsigned __int64"), dict(new_type="unsigned int"),
                       dict(new_type="void *"), dict(at="0x30000013")):
            with pytest.raises(AssertionError, match="writable|stack slot"):
                c.call("split_stack_local", **dict(args, **change))
            assert slots() == before
        preview = c.call("split_stack_local", preview=True, **args)
        assert preview["ok"] and preview["argument_index"] == 1 and slots() == before, preview
        applied = c.call("split_stack_local", **args)
        assert applied["ok"] and applied["new"] == preview["new"]
        assert applied.get("inferred_changes") == preview.get("inferred_changes")
        assert applied["new"]["split_at"] == args["at"] and len(slots()) == 2
        assert c.call("split_stack_local", **args)["already_split"]
        after = slots()
        ids = [row["local_id"] for row in reversed(after)]
        exact = c.call("list_locals", addr=addr, local_ids=[ids[0], "stale", ids[1]])
        assert exact["locals"] == after[::-1] and exact["next_offset"] is None
        assert exact["missing"] == ["stale"] and not exact["ambiguous"]
        assert exact["total"] == c.call("list_locals", addr=addr)["total"]
        for opts in ({}, dict(count=1), dict(offset=9999), dict(names_only=True),
                     dict(local_ids=[ids[1], "stale", ids[0]]), dict(local_ids=["stale"])):
            full = c.call("list_locals", addr=addr, **opts)
            short = c.call("list_locals", addr=addr, compact=True, **opts)
            columns = short.pop("columns")
            short["locals"] = [{k: v for k, v in zip(columns, row, strict=True) if v is not None}
                               for row in short.pop("rows")]
            assert short == full
        with pytest.raises(AssertionError, match="compact"):
            c.call("list_locals", addr=addr, compact=True, verify_names={ids[0]: "test"})
        for invalid in [dict(local_ids=ids*2), dict(local_ids=[" "]), dict(local_ids=ids, count=1)]:
            with pytest.raises(AssertionError):
                c.call("list_locals", addr=addr, **invalid)


def test_review_batch_mixed_retry_reuses_verified_block(build):
    with live_session(build("decomp_callsite")) as c:
        items = []
        for i, name in enumerate(("one_value", "three_values")):
            addr = c.exports[name]
            c.python(f"assert ida_name.set_name({addr}, 'unknown_libname_{i+7}')")
            row, = c.scan(addrs=addr, kinds="placeholder_name")["findings"]
            items.append(dict(row, note=f"Original {i}"))
        first, second = [r["review_id"] for r in c.call("review_batch", items=items)["reviews"]]
        c.python(f"""
import ida_netnode as nn, json
node = nn.netnode("$ ida_auto_mcp.finding_reviews.v1")
old = json.loads(node.getblob(0, "R"))
data = {{{first!r}: old[{first!r}]}}
for i in range(512):
    data[f"{{i:032x}}"] = {{"note": "Пример", "related": [i]}}
data[{second!r}] = old[{second!r}]
assert node.setblob(json.dumps(data).encode(), 0, "R")
""")
        items[1]["note"] = "Cold write"
        assert c.call("review_batch", items=items)["saved"] == 2
        before = c.python(f"""
import ida_netnode as nn, json
print(json.dumps(json.loads(nn.netnode("$ ida_auto_mcp.finding_reviews.v1").getblob(0, "R"))[{first!r}]))
""")
        items[1]["note"] = "Updated after retry 🔍"
        result = c.call("review_batch", items=items[::-1], failures_only=True)
        assert result == dict(saved=2, skipped=0, total=2, reviews=[])
        c.python(f"""
import ida_netnode as nn, json
disk = json.loads(nn.netnode("$ ida_auto_mcp.finding_reviews.v1").getblob(0, "R"))
assert len(disk) == 514
assert disk[{second!r}]["note"] == {items[1]['note']!r}
assert disk[{first!r}] == json.loads({before!r})
""")


def test_review_stale_preview_prioritizes_requested_argument(build):
    with live_session(build("decomp_callsite")) as c:
        addr = c.exports["three_values"]
        params = ", ".join(f"int a{i}" for i in range(1, 11))
        c.edit("set_type", edits={"kind": "function", "addr": addr,
                                  "signature": f"int __cdecl sample({params})"})
        rows = c.scan(addrs=addr, kinds="argument_name")["findings"]
        assert len(rows) == 10 and len({r["ea"] for r in rows}) == 1, rows
        tagged = c.scan(addrs=addr, kinds="argument_name", include_local_ids=True)["findings"]
        shifted = [dict(r, subject=tagged[0]["subject"], note="Check shifted subject")
                   for r in tagged[3:]]
        rejected = c.call("review_batch", items=shifted, partial=True, max_output_chars=0)
        assert rejected["saved"] == 0 and rejected["skipped"] == len(shifted)
        for expected, decision in zip(tagged[3:], rejected["reviews"], strict=True):
            assert decision["status"] == "stale"
            assert decision["current"][0]["subject"] == expected["subject"]
            assert decision["current"][0]["local_id"] == expected["local_id"]
            assert len(decision["current"]) == 3 and decision["current_total"] == 10
        assert len({r["subject"] for r in rows}) == 10
        stale = [dict(r, evidence="old evidence", note="Recheck") for r in rows]
        groups = [dict(function=addr, rule="argument_name", rows=[
            [r["ea"], r["subject"], r["evidence"], r["note"]] for r in stale])]
        for args in (dict(items=stale), dict(function_items=stale), dict(groups=groups)):
            result = c.call("review_batch", partial=True, failures_only=True,
                            max_output_chars=0, **args)
            assert result["saved"] == 0 and result["skipped"] == 10
            for i, decision in enumerate(result["reviews"]):
                assert decision["status"] == "stale" and decision["index"] == i
                assert decision["current_total"] == 10 and len(decision["current"]) == 3
                assert decision["current"][0]["subject"] == rows[i]["subject"]
                assert decision["current"][0]["evidence"] == rows[i]["evidence"]
        assert not any(r.get("review_state") for r in c.scan(
            addrs=addr, kinds="argument_name", include_reviewed=True)["findings"])
        dense = c.call("review_batch", function_items=stale * 50, partial=True,
                       failures_only=True, max_output_chars=256)
        assert dense["saved"] == 0 and dense["skipped"] == 500 and dense["cache_id"]
        assert dense["skipped_ranges"] == {"stale": [[0, 499]]}
        brief = c.call("review_batch", function_items=stale * 50, partial=True,
                       summary_only=True, max_output_chars=256)
        assert brief["skipped_ranges"] == dense["skipped_ranges"] and brief["cache_id"]
        valid = [dict(r, note="Checked argument") for r in rows[:8]]
        short = c.call("review_batch", items=[*valid, valid[0], stale[9]], partial=True,
                       verbose=True, max_output_chars=512)
        assert short["truncated"] and short["cache_id"] and short["saved"] == 8
        assert short["skipped_indices"] == {"duplicate": [8], "stale": [9]}
        brief = c.call("review_batch", items=[*valid, valid[0], stale[9]], partial=True, summary_only=True)
        assert brief == dict(saved=8, skipped=2, total=10, skipped_indices=short["skipped_indices"])
        assert len(c.scan(addrs=addr, kinds="argument_name")["findings"]) == 2
        by_id = [dict(function=addr, ea=r["ea"], rule="argument_name", local_id=r["local_id"],
                      note="Checked storage") for r in reversed(tagged[8:])]
        saved = c.call("review_batch", items=by_id, verbose=True, max_output_chars=0)
        assert saved["saved"] == 2
        assert [x["finding"]["subject"] for x in saved["reviews"]] == [
            r["subject"] for r in reversed(tagged[8:])]


def test_global_expected_type_same_size_change(build):
    with live_session(build("decomp_callsite", architecture="x64")) as c:
        c.declare("struct SourceRow { unsigned int value; };", "struct TargetRow { unsigned int value; };")
        c.python("""
import ida_bytes, ida_segment
ea = 0x30000000
assert ida_segment.add_segm(0, ea, ea + 0x1000, "table", "DATA")
assert ida_bytes.create_data(ea, ida_bytes.FF_QWORD, 8, -1)
assert ida_bytes.set_cmt(ea, "Comment " + "x" * 2000, False)
""")
        def edit(**kwargs):
            row, = c.call("set_type", edits=[dict(kind="global", addr="0x30000000", **kwargs)],
                          max_output_chars=512)
            return row
        with pytest.raises(AssertionError, match="each object in edits"):
            c.call("set_type", edits=[dict(kind="global", addr="0x30000000", ty="SourceRow *")],
                   preview=True)
        before = edit(ty="SourceRow *", expected_type="", preview=True)
        assert before["type_matches"] and before["current_type"] == ""
        assert edit(ty="SourceRow *", expected_type="")["ok"]
        stale = dict(ty="TargetRow *", expected_type="TargetRow *", expected_size=8)
        preview = edit(**stale, preview=True)
        assert preview["truncated"] and preview["current_type"] == "SourceRow *"
        assert preview["requested_type"] == "TargetRow *" and preview["size_matches"]
        assert not preview["type_matches"] and not preview["can_apply"]
        both = edit(**dict(stale, expected_size=4), preview=True)
        assert not both["size_matches"] and not both["type_matches"]
        assert "expected_size" in both["warning"] and "expected_type" in both["warning"]
        rejected = edit(**stale)
        assert not rejected["ok"] and not rejected["applied"] and rejected["observed_type"] == "SourceRow *"
        assert not edit(ty="TargetRow *", expected_type="")["ok"]
        assert edit(ty="TargetRow *", preview=True)["current_type"] == "SourceRow *"
        assert edit(ty="TargetRow *", expected_type=preview["current_type"], expected_size=8)["ok"]
        assert edit(ty="SourceRow *", preview=True)["current_type"] == "TargetRow *"


@pytest.mark.parametrize("mode", ["direct", "global", "physical", "refs"])
def test_flex_layout(build, mode, tmp_path):
    with live_session(build("decomp_callsite")) as c:
        c.declare("struct FlexRow { int level; void *first; void *second; };",
                  "struct FlexHeader { unsigned int values[4]; FlexRow rows[]; };",
                  "struct FixedHeader { unsigned int values[4]; FlexRow rows[1]; };")
        setup="""import ida_typeinf as ti, ida_bytes as b, ida_nalt as na, ida_name as nm
ea=0x50000080
tid=ti.get_named_type_tid('FlexHeader')
other=ti.get_named_type_tid('FixedHeader')
"""
        c.python(setup+"""
assert ida_segment.add_segm(0,0x50000000,0x50001000,'layouts','DATA')
b.put_bytes(ea,bytes(28))
assert b.create_struct(ea,28,tid)
na.del_tinfo(ea)
assert nm.set_name(ea,'auto_table_491',nm.SN_AUTO|nm.SN_NOWARN)
t=ti.tinfo_t()
assert t.get_type_by_tid(tid)
assert t.get_size()==16 and t.is_varstruct()
import ida_xref as xr
assert xr.add_dref(ea,ea+128,xr.dr_O|xr.XREF_USER)
""")
        check = setup + """
assert nm.get_name(ea)=='auto_table_491' and b.has_auto_name(b.get_flags(ea))
assert b.get_item_size(ea)==28 and na.get_strid(ea)==tid
assert not na.get_tinfo(ti.tinfo_t(),ea)
assert ea+128 in list(idautils.DataRefsFrom(ea))
"""
        c.python(check)
        if mode == "refs":
            result = c.call_result("py_eval", code=setup + """
import ida_xref as xr
assert b.del_items(ea,b.DELIT_SIMPLE,28) and b.create_struct(ea,28,tid)
na.del_tinfo(ea)
assert nm.set_name(ea,'auto_table_491',nm.SN_AUTO|nm.SN_NOWARN)
xr.del_dref(ea,ea+128)
""")
            assert not result["stderr"] and result["status"] == "integrity_failed", result
            issue, = result["data_integrity"]["examples"]
            assert issue["error"] == "Flexible structure: outgoing data references lost or changed"
            return
        if mode == "global":
            edit = dict(kind="global", addr="0x50000080", ty="const FixedHeader", expected_size=28)
            preview, = c.call("set_type", edits=[dict(edit, preview=True)])
            assert not preview["can_apply"] and preview["original_layout"]["header_size"] == 16
            result, = c.call("set_type", edits=[edit])
            assert not result["ok"] and not result["applied"] and result["original_layout"]["automatic"]
            c.python(check)
            snapshot = tmp_path / "flexible.i64"
            assert c.call("idb_save", path=str(snapshot), verify_decompilation="sample", timeout_sec=120)["ok"]
        else:
            change="assert b.del_items(ea,b.DELIT_SIMPLE,28) and b.create_struct(ea,28,other)\n" if mode=='physical' else ""
            result=c.call_result("py_eval", code=setup+change+"""
t=ti.tinfo_t()
assert t.get_type_by_tid(other)
t.set_const()
assert na.set_tinfo(ea,t)
""")
            assert not result["stderr"] and result["status"] == "integrity_failed", result
            issue, = result["data_integrity"]["examples"]
            assert issue["name"] == "auto_table_491" and issue["current_type"] == "const FixedHeader"
            assert (issue["physical_tid"] == issue["current_tid"]) == (mode == "direct")
            if mode == "physical":
                assert "original name changed" in issue["error"]
            return
    with live_session(snapshot, load_exports=False) as copy:
        copy.python(check)


def test_review_batch_rechecks_supplied_global_address(build):
    with live_session(build("decomp_callsite")) as c:
        c.python("""
import ida_segment, ida_bytes
assert ida_segment.add_segm(0, 0x30000000, 0x30000100, "review_data", "DATA")
assert ida_bytes.create_dword(0x30000000, 4)
assert ida_bytes.create_dword(0x30000004, 4)
""")
        item = dict(rule="global_name", ea="0x30000000", note="fixture word")
        wrong = dict(item, global_ea="0x30000004")
        result = c.call("review_batch", items=[wrong], partial=True, summary_only=True)
        assert result == dict(saved=0, skipped=1, total=1, skipped_indices={"stale": [0]})
        assert c.call("review_finding", action="list")["total"] == 0
        correct = dict(item, global_ea=0x30000000)
        rejected = c.server.router.route_request("tools/call", {"name": "review_batch", "arguments": {
            "instance_id": c.instance, "items": [correct, wrong]}})
        assert rejected.get("isError"), rejected
        assert c.call("review_finding", action="list")["total"] == 0
        result = c.call("review_batch", items=[wrong, correct, correct], partial=True, summary_only=True)
        assert result == dict(saved=1, skipped=2, total=3, skipped_indices={"stale": [0], "duplicate": [2]})
        saved, = c.call("review_finding", action="list")["reviews"]
        assert saved["finding"]["global_ea"] == item["ea"]
        assert c.call("review_batch", reconfirm=[saved["review_id"]])["saved"] == 1


@pytest.mark.parametrize("mode", ["scan", "single", "batch", "mixed", "replace"])
def test_review_id_mismatch_never_retargets_a_note(build, mode):
    with live_session(build("decomp_callsite")) as c:
        items = []
        for i, name in enumerate(("one_value", "three_values")):
            addr = c.exports[name]
            c.python(f"assert ida_name.set_name({addr}, 'unknown_libname_{i+7}')")
            row, = c.scan(addrs=addr, kinds="placeholder_name")["findings"]
            items.append(dict(row, note=f"Original {i}"))
        first, second = [r["review_id"] for r in c.call("review_batch", items=items)["reviews"]]
        assert c.call("review_finding", action="audit_ids") == dict(
            checked=2, mismatches=0, conflicts=[], next_offset=None)
        # Simulate a saved finding copied into a different record while its
        # original ID, fingerprint and note remain untouched.
        c.python(f"""
import ida_netnode as nn, json
node = nn.netnode("$ ida_auto_mcp.finding_reviews.v1")
disk = json.loads(node.getblob(0, "R"))
disk[{first!r}]["finding"] = disk.pop({second!r})["finding"]
assert node.setblob(json.dumps(disk).encode(), 0, "R")
""")
        before = c.call("review_finding", action="list")
        assert c.call("review_finding", action="audit_ids") == dict(
            checked=1, mismatches=1, conflicts=[dict(review_id=first, expected_id=second)], next_offset=None)
        if mode == "scan":
            reopened, = c.scan(addrs=c.exports["one_value"], kinds="placeholder_name")["findings"]
            assert reopened["review_state"] == "reopened"
            assert reopened["changed_components"] == ["review_id"]
            assert "review_note" not in reopened
        else:
            tool = "review_finding" if mode == "single" else "review_batch"
            args = dict(action="reconfirm", review_id=first) if mode == "single" else dict(
                reconfirm=[first], partial=True)
            if mode == "mixed":
                args["items"] = [items[0]]
            elif mode == "replace":
                args = dict(items=items[::-1], partial=True)
            reply = c.server.router.route_request("tools/call", {"name": tool, "arguments": {
                "instance_id": c.instance, **args}})
            assert reply.get("isError") and "no longer matches" in str(reply), reply
        assert c.call("review_finding", action="list") == before


def test_shared_review_links_preserve_saved_rows(build):
    with live_session(build("decomp_callsite")) as c:
        rows = []
        for i, name in enumerate(("one_value", "three_values")):
            addr = c.exports[name]
            c.python(f"assert ida_name.set_name({addr}, 'unknown_libname_{i+7}')")
            row, = c.scan(addrs=addr, kinds="placeholder_name")["findings"]
            rows.append(dict(row, note="Reviewed fixture"))
        a, b = rows
        links = [a["ea"], b["ea"]]
        both = c.call("review_batch", items=rows, shared_related_addrs=links*2, verbose=True)
        assert all(set(r["related_addrs"]) == set(links) for r in both["reviews"])
        first = both["reviews"][0]["review_id"]
        mixed = c.call("review_batch", items=[b], reconfirm=[first], verbose=True,
                       shared_related_addrs=links[:1])
        assert mixed["reviews"][0]["related_addrs"] == links[:1]
        assert set(mixed["reviews"][1]["related_addrs"]) == set(links)
        groups = [dict(function=a["function"], rule=a["rule"], review_ids=[first]),
                  dict(function=b["function"], rule=b["rule"],
                       rows=[[b["ea"], "", b["evidence"], b["note"]]])]
        grouped = c.call("review_batch", groups=groups, shared_related_addrs=links[1:], verbose=True)
        assert set(grouped["reviews"][0]["related_addrs"]) == set(links)
        assert grouped["reviews"][1]["related_addrs"] == links[1:]
        before = c.call("review_finding", action="list")
        for extra in (dict(items=[a, dict(b, related_addrs=[])]), dict(forget=[first]),
                      dict(reconfirm=[first]), dict(groups=groups[:1])):
            with pytest.raises(AssertionError):
                c.call("review_batch", shared_related_addrs=links, **extra)
        with pytest.raises(AssertionError):
            c.call("review_batch", function_items=[a], shared_related_addrs=["0x1"])
        assert c.call("review_finding", action="list") == before


def test_review_repeat_pages_are_read_only(build):
    with live_session(build("decomp_callsite")) as c:
        c.python("""
import ida_netnode as nn, json
from ida_auto_mcp.ida_mcp import api_reviews as ar
node = nn.netnode("$ ida_auto_mcp.finding_reviews.v1", 0, True)
records = {}
for value in ("one", "two", "three"):
    f = dict(function="0x1", ea="0x2", rule="warning", evidence=value, status="review")
    records[ar._key(f)] = dict(finding=f,note="test",related=[])
assert node.setblob(json.dumps(records).encode(), 0, "R")
""")
        before = c.call("review_finding", action="list")
        pages = [c.call("review_finding", action="audit_repeats", offset=i, count=1) for i in range(2)]
        assert [p["next_offset"] for p in pages] == [1, None]
        assert all(p["candidates"] == 2 and len(p["pairs"]) == 1 for p in pages)
        assert len({k for p in pages for k in p["pairs"][0].values()}) == 3
        assert before == c.call("review_finding", action="list")


def test_review_literal_pairs_preserve_separate_notes_and_links(build):
    with live_session(build("decomp_callsite")) as c:
        c.python("""
import ida_netnode as nn, json
from ida_auto_mcp.ida_mcp import api_reviews as ar
node = nn.netnode("$ ida_auto_mcp.finding_reviews.v1", 0, True)
records = {}
for i, number in enumerate(("320", "0x140u", "321", "320LL")):
    row = dict(function="0x1", ea="0x3" if i==3 else "0x2", rule="return_cast",
               evidence=f"allocate({number})", status="review")
    records[ar._key(row)] = dict(finding=row, note=number, related=[i+1])
assert node.setblob(json.dumps(records).encode(), 0, "R")
""")
        before = c.call("review_finding", action="list")
        assert c.call("review_finding", action="audit_repeats")["candidates"] == 0
        result = c.call("review_finding", action="audit_literals")
        assert result["candidates"] == 1
        assert set(result["pairs"][0].values()) == {
            r["review_id"] for r in before["reviews"] if r["note"] in {"320", "0x140u"}}
        assert c.call("review_finding", action="audit_repeats")["candidates"] == 0
        assert c.call("review_finding", action="list") == before


def test_review_page_digest_guard(build):
    with live_session(build("decomp_callsite")) as c:
        addr = c.exports["one_value"]
        c.python(f"assert ida_name.set_name({addr}, 'unknown_libname_7')")
        row, = c.scan(addrs=addr, kinds="placeholder_name")["findings"]
        item = dict(row, note="original")
        rid = c.call("review_batch", items=[item])["reviews"][0]["review_id"]
        opts = dict(action="list", function=addr, rule="placeholder_name", include_batch_group=True)
        page = c.call("review_finding", **opts)
        assert page["reviews"][0]["review_id"] == rid
        assert "batch_group" not in c.call("review_finding", offset=1, **opts)
        group = page["batch_group"]
        short = c.call("review_finding", compact=True, **opts)
        assert short["batch_group"] == group
        assert dict(zip(short["review_columns"], short["reviews"][0])) == page["reviews"][0]
        assert c.call("review_finding", compact=True, offset=1, **opts)["reviews"] == []
        assert c.call("review_batch", groups=[group])["reviews"][0]["review_id"] == rid
        c.call("review_batch", items=[dict(item, note="edited")])
        with pytest.raises(AssertionError, match="saved review page changed"):
            c.call("review_batch", groups=[group], partial=True)
        fresh = c.call("review_finding", **opts)
        assert fresh["reviews"][0]["note"] == "edited"
        c.call("review_batch", groups=[fresh["batch_group"]], summary_only=True)


def test_review_id_audit_pages_only_conflicts(build):
    with live_session(build("decomp_callsite")) as c:
        c.python("""
import ida_netnode as nn
node = nn.netnode("$ ida_auto_mcp.finding_reviews.v1", 0, True)
assert node.setblob(b'{"z":{},"a":{"finding":null}}', 0, "R")
""")
        for i, key in enumerate(("a", "z")):
            result = c.call("review_finding", action="audit_ids", offset=i, count=1)
            assert result == dict(checked=2, mismatches=2, conflicts=[dict(review_id=key, expected_id=None)],
                                  next_offset=1 if i == 0 else None)


def test_global_preview_reads_actual_tail_comments(build):
    with live_session(build("decomp_callsite")) as c:
        c.python("""
import ida_bytes as b, ida_segment, ida_xref as xr
ea = 0x30000000
assert ida_segment.add_segm(0, ea, ea+4096, "preview_table", "DATA")
for offset in (0, 4, 1024):
    assert b.create_dword(ea+offset, 4)
    assert b.set_cmt(ea+offset, 'комментарий '+str(offset), False)
    assert b.set_cmt(ea+offset, 'repeat '+str(offset), True)
assert b.del_items(ea, b.DELIT_SIMPLE, 1200)
assert b.create_data(ea, b.FF_DWORD, 1200, -1)
assert b.get_cmt(ea+4, False) == 'комментарий 0'
assert b.create_dword(ea+2048, 4)
assert xr.add_dref(ea+2048, ea+16, xr.dr_O | xr.XREF_USER)
""")
        edit = dict(kind="global", addr="0x30000000", ty="unsigned int[300]", preview=True)
        for offset, expected in ((0, [0, 4, 16]), (1024, [1024])):
            page, = c.call("set_type", edits=[dict(edit, offset=offset)], max_output_chars=0)
            assert page["next_offset"] == (1024 if offset == 0 else None)
            assert [int(r["addr"], 16)-0x30000000 for r in page["items"]] == expected
            for row, delta in zip(page["items"], expected):
                assert row["item_head"] == "0x30000000" and row["item_size"] == 1200
                if delta == 16:
                    assert "comments" not in row and row["incoming"][0]["from"] == "0x30000800"
                else:
                    assert row["comments"] == [f"комментарий {delta}", f"repeat {delta}"]


def test_review_batch_supplied_id_cannot_follow_another_site(build):
    with live_session(build("decomp_callsite")) as c:
        c.python("""
import ida_segment, ida_bytes
assert ida_segment.add_segm(0, 0x30000000, 0x30000100, "review_ids", "DATA")
for ea in (0x30000000, 0x30000004):
    assert ida_bytes.create_dword(ea, 4)
""")
        item = dict(rule="global_name", ea="0x30000000", note="first")
        key = c.call("review_batch", items=[item])["reviews"][0]["review_id"]
        wrong = dict(item, review_id=key, ea="0x30000004")
        correct = dict(item, review_id=key, note="updated")
        response = c.server.router.route_request("tools/call", {"name":"review_batch", "arguments":{
            "instance_id": c.instance, "items":[correct, wrong]}})
        assert response.get("isError"), response
        saved, = c.call("review_finding", action="list")["reviews"]
        assert saved["note"] == "first"
        result = c.call("review_batch", items=[wrong, correct], partial=True, summary_only=True)
        assert result == dict(saved=1, skipped=1, total=2, skipped_indices={"stale":[0]})
        saved, = c.call("review_finding", action="list")["reviews"]
        assert saved["note"] == "updated" and saved["review_id"] == key


def test_function_queries_live_entry_tail_and_gap(build):
    with live_session(build("decomp_callsite")) as c:
        c.python("""
import ida_segment, ida_bytes, ida_ua, ida_funcs, ida_auto
base = 0x30000000
assert ida_segment.add_segm(0, base, base+256, "query_code", "CODE")
for off in (0, 32, 64):
    ida_bytes.put_bytes(base+off, bytes([144, 195]))
    assert ida_ua.create_insn(base+off) == 1
    assert ida_ua.create_insn(base+off+1) == 1
assert ida_funcs.add_func(base, base+2)
assert ida_funcs.add_func(base+32, base+34)
assert ida_funcs.append_func_tail(ida_funcs.get_func(base), base+64, base+66)
ida_auto.auto_wait()
""")
        result = c.call("list_funcs", queries={"filter":"*","offset":0,"count":1000})
        fn, = [f for f in result[0]["data"] if int(f["addr"],16)==0x30000000]
        assert int(fn["size"], 16) == 4
        entry = "0x30000000"
        tail = c.call("set_instruction_intrinsic", addr="0x30000040", function_addr=entry)
        assert tail["function"] == entry
        gap = c.server.router.route_request("tools/call", {
            "name": "set_instruction_intrinsic", "arguments": {
                "instance_id": c.instance, "addr": "0x30000020", "function_addr": entry}})
        assert gap.get("isError") and "outside this function" in str(gap), gap


def test_argument_register_placeholder_requires_matching_storage(build):
    with live_session(build("decomp_callsite", architecture="x64")) as c:
        addr = c.exports["three_values"]
        for name in ("rcx0", "rdx0", "rcx0Count", "rcx", "context"):
            c.edit("set_type", edits=dict(kind="function", addr=addr, signature=(
                f"int __fastcall sample(__int64 {name}, int second, int third)")))
            rows = c.scan(addrs=addr, kinds="argument_name", verify_stability=True, include_reviewed=True)["findings"]
            batch = c.call("local_evidence", addrs=addr, include_placeholders=True, detail="bindings")
            assert not batch["partial"], batch
            evidence = batch["functions"][addr]
            protected = [r for r in evidence["rows"] if r[0] in evidence["protected_ids"]]
            if name == "rcx0":
                assert [r[1] for r in protected] == [name], evidence
                assert not any(r[1] == name for r in c.call(
                    "local_evidence", addrs=addr)["functions"][addr]["rows"])
                filtered = c.call("local_evidence", addrs=addr, include_placeholders=True,
                                  names=["second"])["functions"][addr]
                assert not filtered["protected_ids"]
                row, = rows
                assert row["status"] == "review" and "rcx0" in row["evidence"]
                result = c.call("review_batch", items=[dict(row, note="fixture input in RCX")])
                assert result["saved"] == 1
            else:
                assert not rows and not protected, (rows, protected)


@pytest.mark.parametrize("mode", ["single", "items", "group", "wrong_id"])
def test_review_note_dependencies(build, mode):
    with live_session(build("decomp_callsite")) as c:
        addr = c.exports["one_value"]
        c.python(f"""
import ida_bytes, ida_segment
assert ida_name.set_name({addr}, "unknown_libname_7")
assert ida_segment.add_segm(0, 0x30000000, 0x30000100, "review_links", "DATA")
assert ida_bytes.create_dword(0x30000000, 4)
ida_bytes.put_dword(0x30000000, 11)
""")
        row, = c.scan(addrs=addr, kinds="placeholder_name")["findings"]
        links = ["0x30000000"]
        key = c.call("review_batch", items=[dict(row, note="original", related_addrs=links)])["reviews"][0]["review_id"]
        args = dict(action="record", addr=addr, rule=row["rule"], function=addr, note="edited", review_id=key)
        if mode == "wrong_id":
            response = c.server.router.route_request("tools/call", {"name": "review_finding", "arguments":
                dict(args, instance_id=c.instance, review_id="f" * 32)})
            assert response.get("isError"), response
            saved, = c.call("review_finding", action="list")["reviews"]
            assert saved["note"] == "original" and saved["related_addrs"] == links
            return
        if mode == "single":
            changed = c.call("review_finding", **args)
        elif mode == "group":
            site = [row["ea"], row.get("subject", ""), row["evidence"]]
            changed, = c.call("review_batch", verbose=True, groups=[
                dict(site=site, rule=row["rule"], rows=[[addr, "edited"]])])["reviews"]
        else:
            changed, = c.call("review_batch", verbose=True, items=[
                dict(row, review_id=key, note="edited")])["reviews"]
        assert changed["related_addrs"] == links and changed["review_id"] == key
        saved, = c.call("review_finding", action="list")["reviews"]
        assert saved["note"] == "edited" and saved["related_addrs"] == links
        c.python("import ida_bytes; ida_bytes.put_dword(0x30000000, 42)")
        current, = c.scan(addrs=addr, kinds="placeholder_name", include_reviewed=True)["findings"]
        assert current["review_state"] == "reopened"
        if mode == "items":
            c.python("import ida_segment; assert ida_segment.del_segm(0x30000000, ida_segment.SEGMOD_KILL)")
            response = c.server.router.route_request("tools/call", {"name": "review_batch", "arguments":
                dict(instance_id=c.instance, items=[dict(row, note="invalid")], partial=True)})
            assert response.get("isError") and "outside the database" in str(response), response
            saved, = c.call("review_finding", action="list")["reviews"]
            assert saved["note"] == "edited" and saved["related_addrs"] == links
        cleared = c.call("review_finding", **args, related_addrs=[])
        assert cleared["related_addrs"] == []
        saved, = c.call("review_finding", action="list")["reviews"]
        assert saved["related_addrs"] == []


def test_callsite_pointer_return_view(build, tmp_path):
    source = tmp_path / "view.c"
    source.write_text("""
typedef struct Item { unsigned a, b, c, d, e; } Item;
__declspec(dllexport) __declspec(noinline) unsigned char *__cdecl span(unsigned char *p, unsigned off, unsigned n) {
    return n == 0 ? 0 : p + off;
}
__declspec(dllexport) unsigned __cdecl field(unsigned char *p, unsigned off) {
    const Item *record = (const Item *)span(p, off, 20);
    return record ? record->d : 0;
}
""", encoding="ascii")
    with live_session(build(str(source), optimization="/Od")) as c:
        addr = c.exports["field"]
        c.declare("struct ViewRecord { unsigned a, b, c, d, e; };")
        site = c.python(f"import idautils,idc\nprint(hex(next(e for e in idautils.FuncItems({addr}) if idc.print_insn_mnem(e)=='call')))")
        c.edit("set_type", edits=dict(kind="function", addr=c.exports["span"],
               signature="unsigned char *__cdecl span(unsigned char *p, unsigned off, unsigned n)"))
        c.edit("set_type", edits=dict(kind="function", addr=addr,
               signature="unsigned __cdecl field(unsigned char *p, unsigned off)"))
        edit = dict(kind="callsite", addr=site,
                    ty="const ViewRecord *(__cdecl *)(unsigned char *, unsigned, unsigned)")
        same = dict(edit, ty="unsigned char *(__cdecl *)(unsigned char *, unsigned, unsigned)", preview=True)
        result = c.call("set_type", edits=[same], max_output_chars=0)
        row, = result["result"] if isinstance(result, dict) else result
        assert row["ok"] and "pointer_return_mismatch" not in row, row
        short = c.call("set_type", edits=[dict(edit, preview=True)], max_output_chars=256)
        first, = short["result"] if isinstance(short, dict) else short
        assert first["truncated"] and first["cache_id"]
        assert first["callsite_diagnostics"] == {"pointer_return_mismatch": 1}
        inferred = c.call("apply_call_types", addrs=[addr], callee=c.exports["span"], arg_index=2,
                          by_value={"20": edit["ty"]}, preview=True, max_output_chars=256)
        assert inferred["truncated"] and inferred["preview"] and inferred["cache_id"]
        assert inferred["callsite_diagnostics"] == first["callsite_diagnostics"]
        assert inferred["results_total"] == inferred["evidence_total"] == 1 and inferred["failed"] == 0
        import json
        for summary in (first, inferred):
            cached = c.server.server.registry.methods["tools/call"](
                name="get_cached_output", arguments=dict(cache_id=summary["cache_id"], offset=0, size=0))
            full = json.loads(cached["structuredContent"]["chunk"])
            rows = full.get("results", full.get("result")) if isinstance(full, dict) else full
            assert "ViewRecord" in rows[0]["pointer_return_mismatch"]["prototype_type"]
        for preview in (True, False):
            result = c.call("set_type", edits=[dict(edit, preview=preview)], max_output_chars=0)
            row, = result["result"] if isinstance(result, dict) else result
            assert row["ok"] and row["applied"] is not preview, row
            mismatch = row["pointer_return_mismatch"]
            assert "ViewRecord" in mismatch["prototype_type"]
            assert mismatch["expression_type"] in ("unsigned __int8 *", "unsigned char *")


def test_review_id_same_site(build, tmp_path):
    from collections import Counter

    source = tmp_path / "shared.c"
    source.write_text(
        "__declspec(dllexport) int sample(" + ",".join(f"int x{k}" for k in range(80))
        + ") { return " + "+".join(f"x{k}" for k in range(80)) + "; }", encoding="ascii")
    with live_session(build(str(source), optimization="/Od")) as c:
        addr = c.exports["sample"]
        findings = c.call("decomp_scan", addrs=[addr], kinds=["argument_name"],
                          limit=500, max_output_chars=0)["findings"]
        site, count = Counter(r["ea"] for r in findings).most_common(1)[0]
        assert count >= 8
        selected = [dict(r, note="fixture") for r in findings if r["ea"] == site][:80]
        saved = c.call("review_batch", function_items=selected, max_output_chars=0)
        requests = [dict(ea=site, function=addr, rule="argument_name", review_id=r["review_id"],
                         note="fixture") for r in saved["reviews"]]
        stale = dict(requests[-1], evidence="obsolete")
        suggestions = c.call("review_batch", function_items=[stale], partial=True, max_output_chars=0)
        assert suggestions["saved"] == 0
        row, = suggestions["reviews"]
        assert row["status"] == "stale" and row["current"][0]["subject"] == selected[-1]["subject"]
        items = [requests[i % len(requests)] for i in range(500)]
        items[497] = dict(items[497], review_id="missing")
        items[498] = dict(items[498], subject="missing")
        result = c.call("review_batch", function_items=items, partial=True, summary_only=True, max_output_chars=0)
        assert result["saved"] == len(requests)
        assert result["skipped_indices"] == {
            "stale": [497, 498], "duplicate": [i for i in range(len(requests), 500) if i not in (497, 498)]}
        brief = c.call("review_batch", function_items=items, partial=True, max_output_chars=256)
        assert brief["skipped_ranges"] == {
            "stale": [[497, 498]], "duplicate": [[len(requests), 496], [499, 499]]}


def test_review_batch_forget_blocks(build):
    with live_session(build("decomp_callsite")) as c:
        c.python("""
import ida_netnode as nn, json
node = nn.netnode("$ ida_auto_mcp.finding_reviews.v1", 0, True)
data = {f"{i:032x}": {"note": "Пример 🔎", "related": [i]} for i in range(1024)}
assert node.setblob(json.dumps(data).encode(), 0, "R")
node.altset(0, 1)
""")
        assert c.call("review_finding", action="forget", review_id="0"*32)["forgotten"] == "0"*32
        ids = [f"{i:032x}" for i in [3, *range(129, 257), 765]]
        assert c.call("review_batch", forget=ids) == dict(forgotten=130, remaining=893)
        assert c.call("review_batch", forget=[f"{999:032x}"])["remaining"] == 892
        c.python("""
import ida_netnode as nn, json
disk = json.loads(nn.netnode("$ ida_auto_mcp.finding_reviews.v1").getblob(0, "R"))
expected = {f"{i:032x}": {"note": "Пример 🔎", "related": [i]} for i in range(1024)
            if i not in (0, 3, 765, 999) and not 129 <= i <= 256}
assert list(disk.items()) == list(expected.items())
""")


def test_global_preview_string_layout(build):
    with live_session(build("decomp_callsite")) as c:
        c.python("""
import ida_bytes as b, ida_segment, ida_nalt as na
ea = 0x30000000
assert ida_segment.add_segm(0, ea, ea+4096, "string_items", "DATA")
for i, (codec, kind) in enumerate([("ascii", na.STRTYPE_C), ("utf-16le", na.STRTYPE_C_16),
                                   ("utf-32le", na.STRTYPE_C_32)]):
    for j in (0, 1):
        addr = ea + (i*2+j)*128
        raw = ("data file " + chr(0)*j).encode(codec)
        b.put_bytes(addr, raw + bytes(4))
        assert b.create_strlit(addr, len(raw), kind)
        assert b.get_item_size(addr) == len(raw)
""")
        for i, width in enumerate((1, 2, 4)):
            for j in (0, 1):
                addr = hex(0x30000000 + (i*2+j)*128)
                size = width * (10+j)
                edit = dict(kind="global", addr=addr, ty=f"unsigned char[{size}]", expected_size=size, preview=True)
                preview, = c.call("set_type", edits=[edit])
                assert preview["ok"] and not preview["applied"] and preview["size_matches"]
                assert preview["items"][0]["string_layout"] == dict(unit_bytes=width, units=10+j, ends_in_nul=bool(j))


def test_mixed_metadata_scan_skips_decompiler(build):
    with live_session(build("decomp_extended", optimization="/Od")) as c:
        addr = c.exports["repeat"]
        opts = dict(addrs=addr, verify_stability=True, max_output_chars=0)
        left = "function_boundary,function_inside_data,placeholder_name"
        right = "function_prototype,ida_problem,seh_target_data"
        kinds = left + "," + right
        reference = [row for group in (left, right)
                     for row in c.call("decomp_scan", kinds=group, **opts)["findings"]]
        result = c.call("decomp_scan", kinds=kinds, **opts)
        assert result["functions_scanned"] == 1 and not result["partial"]
        assert not result["errors"] and not result["unstable_functions"]
        assert result["findings"] == reference
        assert c.python(f"""
import ida_funcs
from ida_auto_mcp.ida_mcp import api_decomp_scan as scan
meta = set("{kinds}".split(","))
checks = []
for rules in (meta, meta | {{"decompile_failed"}}):
    inspection = scan.Inspection(ida_funcs.get_func({addr}), rules, rules)
    assert inspection.inspect() is None
    checks.append(bool(getattr(inspection, "cf", None)))
print(checks)
""") == "[False, True]"
        full = c.call("decomp_scan", kinds=kinds + ",local_name", **opts)
        assert any(row["rule"] == "local_name" for row in full["findings"])
        assert [row for row in full["findings"] if row["rule"] != "local_name"] == reference


def test_scan_local_ids_and_review_guard(build):
    with live_session(build("decomp_extended", optimization="/Od")) as c:
        addr = c.exports["repeat"]
        opts = dict(addrs=addr, kinds="local_name", verify_stability=True, max_output_chars=0)
        plain = c.call("decomp_scan", **opts)
        tagged = c.call("decomp_scan", **opts, include_local_ids=True)
        assert plain["page_digest"] != tagged["page_digest"]
        assert not tagged["unstable_functions"] and tagged["findings"]
        # The full expression walk is the reference for the name-only path.
        def scan_names(kinds):
            result = c.call("decomp_scan", **dict(opts, kinds=kinds), include_local_ids=True)
            assert not result["partial"] and not result["errors"] and not result["unstable_functions"]
            return [r for r in result["findings"] if r["rule"] in ("argument_name", "local_name")]

        reference = scan_names("argument_name,local_name,raw_fields")
        assert scan_names("argument_name,local_name") == reference
        mixed = "argument_name,local_name,function_prototype,placeholder_name,ida_problem,decompile_failed"
        assert scan_names(mixed) == reference
        for kinds in (mixed, mixed + ",raw_fields"):
            scan = c.call("decomp_scan", **dict(opts, kinds=kinds), include_local_ids=True)
            rows = [r for r in scan["findings"] if r["rule"] != "raw_fields"]
            if kinds == mixed:
                fast = rows
            else:
                assert rows == fast
        assert scan_names("argument_name") == [r for r in reference if r["rule"] == "argument_name"]
        assert tagged["findings"] == [r for r in reference if r["rule"] == "local_name"]
        all_vars = c.call("list_locals", addr=addr, max_output_chars=0)["locals"]
        ids = {x["local_id"] for x in all_vars}
        expected = [{k: row[k] for k in ("local_id", "name", "visible")} for row in all_vars]
        page = c.call("list_locals", addr=addr, names_only=True, offset=1, count=2)
        assert page["locals"] == expected[1:3]
        selected = expected[:3][::-1]
        exact = c.call("list_locals", addr=addr, names_only=True,
                       local_ids=["stale"] + [row["local_id"] for row in selected])
        assert exact["locals"] == selected and exact["missing"] == ["stale"]
        assert exact["next_offset"] is None and not exact["ambiguous"]
        assert c.call("list_locals", addr=addr, offset=1, count=2)["locals"] == all_vars[1:3]
        assert not c.call("list_locals", addr=addr, offset=len(all_vars))["locals"]
        missing = c.call("list_locals", addr=addr, local_ids=["stale"])
        assert not missing["locals"] and missing["missing"] == ["stale"]
        key = tagged["findings"][0]["local_id"]
        current = next(v for v in all_vars if v["local_id"] == key)
        # A matching generated placeholder must not count as a saved name.
        check = c.call("list_locals", addr=addr, verify_names={key: current["name"], "stale": "absent"})
        assert check["total"] == 2 and check["verified"] == 0 and not check["storage"]
        assert check["missing"] == ["stale"] and not check["ambiguous"]
        assert [v["local_id"] for v in check["mismatches"]] == [key]
        args = [v for v in all_vars if v["argument"]]
        assert args and all(v["visible"] for v in args)
        assert c.call("list_locals", addr=addr, local_ids=[v["local_id"] for v in args])["locals"] == args
        rows = tagged["findings"]
        assert all(r["local_id"] in ids for r in rows)
        assert [{k: v for k, v in r.items() if k != "local_id"} for r in rows] == plain["findings"]
        if len(rows) > 1:
            first = c.call("decomp_scan", **opts, include_local_ids=True, limit=1)
            assert first["next_finding_offset"] == 1 and first["page_digest"] == tagged["page_digest"]
            more = c.call("decomp_scan", **opts, include_local_ids=True, finding_offset=1,
                          expected_page_digest=tagged["page_digest"])
            assert more["page_reused"] and more["findings"] == rows[1:]
        item = dict(rows[0], note="Confirmed fixture binding")
        stale = dict(item, local_id=item["local_id"] + ":wrong")
        result = c.call("review_batch", items=[stale], partial=True, summary_only=True)
        assert result["skipped_indices"] == {"stale": [0]} and not result["saved"]
        assert c.call("review_batch", items=[item])["saved"] == 1
        reviewed = c.call("decomp_scan", **opts, include_reviewed=True)
        assert reviewed["findings"][0]["review_state"] == "reviewed"


def test_raw_fields_split_stack_transfer(build, tmp_path):
    source = tmp_path / "stackrecord.c"
    source.write_text("""
typedef int (*Transfer)(void *, void *, unsigned int, unsigned int);
__declspec(dllexport) int fixture(Transfer cb) {
    unsigned char data[88];
    if (cb(0, data, 88, 0) != 88) return 0;
    return *(int *)(data + 4) + *(int *)(data + 68) + *(int *)(data + 80);
}
__declspec(dllexport) int small(Transfer cb) {
    unsigned char data[8];
    if (cb(0, data, 8, 0) != 8) return 0;
    return *(int *)(data + 1) + data[5] + data[6];
}
__declspec(dllexport) int mismatch(Transfer cb) {
    unsigned char data[88];
    if (cb(0, data, 88, 0) != 1) return 0;
    return *(int *)(data + 4) + *(int *)(data + 68) + *(int *)(data + 80);
}
""", encoding="ascii")
    with live_session(build(str(source), architecture="x64", optimization="/O2")) as c:
        addr = c.exports["fixture"]
        c.declare("struct __attribute__((packed)) Transfer88 { int start; int base; char pad[60]; int length; int extra; int unknown; int offset; int end; };",
                  "struct __attribute__((packed)) Transfer8 { char tag; int value; char x; char y; char end; };")
        for name, count, offsets in (("fixture", 88, [4, 68, 80]), ("small", 8, [1, 5, 6]),
                                     ("mismatch", 88, [])):
            addr = c.exports[name]
            c.types(**{name: f"int {name}(int (*cb)(void *io, void *buffer, unsigned int byteCount, unsigned int offset))"})
            def scan():
                result = c.scan(addrs=addr, kinds="raw_fields", verify_stability=True)
                assert not result["errors"] and not result["unstable_functions"]
                return [x for x in result["findings"] if "split stack record" in x["evidence"]]
            if not offsets:
                assert not scan()
                continue
            row, = scan()
            assert f"{count} bytes" in row["evidence"] and str(offsets) in row["evidence"], row
            local = c.call("list_locals", addr=addr, max_output_chars=0)["locals"][int(row["subject"].split()[1])]
            c.edit("set_type", edits=dict(kind="local", addr=addr, local_id=local["local_id"],
                                         variable=local["name"], ty=f"Transfer{count}"))
            assert not scan()


def test_raw_fields_adjacent_transfer_arrays(build, tmp_path):
    source = tmp_path / "adjacent.c"
    source.write_text("""
typedef int (*Transfer)(void *, void *, unsigned int, unsigned int);
__declspec(dllexport) int fixture(Transfer cb) {
    struct { unsigned char data[256]; unsigned __int64 end; } record;
    if (cb(&record.end, record.data, 16, 0) != 16) return 0;
    if (cb(0, record.data, 256, 1) != 256) return 0;
    return cb(0, record.data + 7, 6, 2) == 6;
}
__declspec(dllexport) int unchecked(Transfer cb) {
    struct { unsigned char data[256]; unsigned __int64 end; } record;
    if (cb(&record.end, record.data, 256, 1) != 256) return 0;
    return cb(0, record.data + 7, 6, 2) == 1;
}
__declspec(dllexport) int shortRead(Transfer cb) {
    struct { unsigned char data[256]; unsigned __int64 end; } record;
    if (cb(&record.end, record.data, 255, 1) != 255) return 0;
    return cb(0, record.data + 7, 6, 2) == 6;
}
""", encoding="ascii")
    with live_session(build(str(source), architecture="x64", optimization="/O2")) as c:
        addr = c.exports["fixture"]
        c.types(fixture="int fixture(int (*cb)(void *, void *, unsigned int, unsigned int))")
        def hits(target=addr):
            result = c.scan(addrs=target, kinds="raw_fields", verify_stability=True)
            assert not result["errors"] and not result["unstable_functions"]
            return [x for x in result["findings"] if "split stack record" in x["evidence"]]
        for name in ("fixture", "unchecked", "shortRead"):
            code = c.code(name)
            assert "[7]" in code and "[249]" in code
            if name != "fixture":
                assert not hits(c.exports[name])
        row, = hits()
        assert "256 bytes" in row["evidence"] and "[7]" in row["evidence"]
        local = c.call("list_locals", addr=addr, max_output_chars=0)["locals"][int(row["subject"].split()[1])]
        c.edit("set_type", edits=dict(kind="local", addr=addr, local_id=local["local_id"],
                                      variable=local["name"], ty="unsigned __int8[256]"))
        assert not hits()


def test_member_pointer_return_call_signature(build):
    """Replay the stale integer call type while retaining the typed member and result."""
    with live_session(build("decomp_callsite", architecture="x64")) as c:
        c.declare("struct BufferOps { int tag; const unsigned char *(__fastcall *read)(int); };")
        c.types(raw_value="int __fastcall f(BufferOps *slot, int value)")
        caller = c.exports["raw_value"]
        result = c.python(f"""
import ida_funcs, ida_typeinf as ti, ida_hexrays as hx
from ida_auto_mcp.ida_mcp import api_decomp_scan as scan
cf = hx.decompile({caller})
cf.get_pseudocode()
e, = [item.cexpr for item in cf.treeitems if item.op == hx.cot_call]
assert e.x.op == hx.cot_memptr and e.type.is_ptr(), (e.dstr(), str(e.type))
def replay(ret):
    expr = hx.cexpr_t(e)
    t = ti.tinfo_t()
    assert ti.parse_decl(t, None, ret + " __fastcall read(int);", ti.PT_SIL)
    expr.a.functype = t
    inspection = scan.Inspection(ida_funcs.get_func({caller}), {{"call_signature"}}, False)
    inspection.cf = cf
    inspection.call(expr)
    return list(inspection.rows.values())
assert not replay("const unsigned char *")
row, = replay("__int64")
assert row["ea"] == hex(e.ea) and row["status"] == "review"
assert "pointer" in row["evidence"] and "__int64" in row["evidence"]
print("verified")
""")
        assert "verified" in result


def test_global_array_over_strings(build):
    with live_session(build("decomp_callsite")) as c:
        c.python("""
import ida_bytes as b, ida_segment, ida_nalt as na, ida_xref as xr, idautils
ea = 0x30000000
assert ida_segment.add_segm(0, ea, ea+4096, "array_strings", "DATA")
b.put_bytes(ea, b"A\\0\\0\\0B\\0\\0\\0NEXT")
for off in (0, 4):
    assert b.create_strlit(ea+off, 2, na.STRTYPE_C)
    assert b.create_word(ea+off+2, 2)
assert b.create_dword(ea+8, 4)
assert b.create_dword(ea+16, 4)
assert xr.add_dref(ea+16,ea,xr.dr_O | xr.XREF_USER)
""")
        addr = "0x30000000"
        edit = dict(kind="global", addr=addr, ty="const unsigned int[2]", expected_size=8)
        preview, = c.call("set_type", edits=dict(edit, preview=True))
        result, = c.call("set_type", edits=edit)
        assert not result["ok"] and result.get("applied") is False, result
        assert preview["size_matches"] and preview["can_apply"] is False
        assert "define_records" in preview["warning"] and "define_records" in result["error"]
        c.python("""
import ida_bytes as b, ida_nalt as na
ea = 0x30000000
assert not na.has_ti(ea)
assert all(b.get_item_size(ea+i)==2 for i in (0,2,4,6))
assert all(b.is_strlit(b.get_flags(ea+i)) for i in (0,4))
""")
        same, = c.call("set_type", edits=dict(edit, ty="char[2]", expected_size=2, preview=True))
        assert same["size_matches"] and same.get("can_apply", True)
        options = dict(addr=addr, ty="const unsigned int[2]")
        c.python("import ida_bytes as b\nassert b.set_cmt(0x30000004, 'keep', False)")
        blocked = c.call("define_records", preview=False, **options)
        assert not blocked["applied"] and blocked["blocked_count"]
        c.python("import ida_bytes as b\nassert b.get_cmt(0x30000004, False)=='keep'\nassert b.set_cmt(0x30000004, '', False)")
        assert not c.call("define_records", **options)["blocked_count"]
        change = c.call("define_records", preview=False, **options)
        assert change["applied"], change
        c.python("""
import ida_bytes as b, idautils, ida_nalt as na, ida_typeinf as ti
ea = 0x30000000
t = ti.tinfo_t()
assert b.get_item_size(ea)==8 and na.get_tinfo(t,ea) and t.get_array_nelems()==2
assert b.get_item_size(ea+8)==4 and b.get_bytes(ea,12)==b"A\\0\\0\\0B\\0\\0\\0NEXT"
assert list(idautils.DataRefsTo(ea))==[ea+16]
""")
        assert c.call("undo_annotations", undo_token=change["undo_token"])["rolled_back"]
        c.python("""
import ida_bytes as b, idautils
ea = 0x30000000
assert all(b.get_item_size(ea+i)==2 for i in (0,2,4,6))
assert all(b.is_strlit(b.get_flags(ea+i)) for i in (0,4))
assert list(idautils.DataRefsTo(ea))==[ea+16]
""")

def test_global_split_array_preview(build):
    with live_session(build("decomp_callsite")) as c:
        c.declare("struct OriginalElement { unsigned first; unsigned second; };")
        c.declare("struct LocalElement { unsigned first; unsigned second; };")
        setup = c.call_result("py_eval", code="""
import ida_bytes as b, ida_typeinf as ti, ida_nalt as na, ida_segment, ida_name
ea=0x30000000
assert ida_segment.add_segm(0,ea,ea+4096,"split_array","DATA")
row=ti.tinfo_t()
assert row.get_named_type(ti.get_idati(),"OriginalElement")
for off in (0,8,16):
    assert ti.apply_tinfo(ea+off,row,ti.TINFO_DEFINITE)
row.set_const()
arr=ti.tinfo_t()
assert arr.create_array(row,3)
assert na.set_tinfo(ea,arr)
na.set_userti(ea)
assert ida_name.set_name(ea,"sampleArray")
assert b.set_cmt(ea+8,"second row",False)
""")
        assert not setup.get("stderr") and (not setup.get("error") or setup.get("partial")), setup
        inspect = """
import ida_bytes as b, ida_typeinf as ti, ida_nalt as na, ida_name
for addr in (0x30000000,0x30000008,0x30000010):
    t=ti.tinfo_t()
    assert na.get_tinfo(t,addr)
    assert b.get_item_head(addr)==addr and b.get_item_size(addr)==8
    print(b.get_flags(addr),na.get_strid(addr),t.serialize(),na.is_userti(addr),ida_name.get_name(addr),b.get_cmt(addr,False))
"""
        before = c.python(inspect)
        edit = dict(kind="global",addr="0x30000000",ty="const LocalElement[3]",expected_size=24)
        preview, = c.call("set_type",edits=dict(edit,preview=True))
        assert before == c.python(inspect)
        same = dict(edit, ty="const OriginalElement[3]")
        same_preview, = c.call("set_type", edits=dict(same, preview=True))
        assert same_preview["current_type"] == same_preview["requested_type"]
        assert same_preview["can_apply"] is False
        same_result, = c.call("set_type", edits=same)
        assert not same_result["ok"] and same_result["applied"] is False
        assert before == c.python(inspect)
        response = c.call_result("set_type",edits=edit)
        result, = response
        after = c.python(inspect)
        assert preview.get("can_apply") is False, (preview,result,before,after)
        assert preview["size_matches"] and preview["declared_size"] == 24 and preview["physical_size"] == 8
        assert not result["ok"] and result["applied"] is False
        assert before == after and "sampleArray" in before and "second row" in before
        assert preview["original_layout"] == result["original_layout"] == {
            "type":"split_array", "physical":8, "declared":24, "requested":24}
        assert preview["warning"] == result["error"]
        assert "define_records" in preview["warning"]
        single, = c.call("set_type", edits=dict(edit, ty="OriginalElement", expected_size=8, preview=True))
        assert single["size_matches"] and single.get("can_apply", True)
        assert before == c.python(inspect)


def test_switch_case_width_aliases(build):
    with live_session(build("decomp_switch_labels", optimization="/Od")) as c:
        result = c.python("""
from ida_auto_mcp.ida_mcp.api_decomp_scan import _switch_values
labels = [3, 15, 43, 49, 131, 139, 193, 235, 0xffffffffffffffeb]
values, warning = _switch_values(labels, 1)
assert values == labels[:-1] and "9 raw case values but 8 distinct" in warning
assert "0xeb and 0xffffffffffffffeb" in warning
assert _switch_values(labels, 8) == (labels, None)
assert _switch_values([0xeb, 0x1eb], 2) == ([0xeb, 0x1eb], None)
assert _switch_values([-1, 0xffff], 2)[0] == [-1]
assert _switch_values([0, 0x100000000], 4)[0] == [0]
assert _switch_values(labels, 0) == (labels, None)
from ida_auto_mcp.ida_mcp.api_annotations import _switch_result
rows = [dict(value=hex(value), label="Example", target=None if value == 235 else "0x20")
        for value in reversed(labels)]
rows.append(dict(label="default", target=None))
for compact in (True, False):
    full = _switch_result(16, "Demo", rows, rows, compact, width=1)
    assert full["case_aliases"] == warning
    assert len(full["rows" if compact else "cases"]) == len(rows)
    summary = _switch_result(16, "Demo", rows, rows, compact, width=1, summary_only=True)
    assert summary == dict(addr="0x10", enum_name="Demo", case_aliases=warning)
    assert "case_aliases" not in _switch_result(16, "Demo", rows, rows, compact, width=8)
    assert "case_aliases" not in _switch_result(16, "Demo", rows[1:], rows[1:], compact, width=1)
print("verified")
""")
        assert result == "verified"


def test_global_split_pointer_array_shrink(build):
    with live_session(build("decomp_callsite")) as c:
        c.declare("struct PointerRow { unsigned index; };")
        c.python("""
import ida_bytes as b, ida_typeinf as ti, ida_nalt as na, ida_segment, ida_name, ida_xref as xr
base = 0x30000000
assert ida_segment.add_segm(0,base,base+4096,"split_ptr","DATA")
row = ti.tinfo_t()
assert row.get_named_type(ti.get_idati(),"PointerRow")
row.set_const()
ptr = ti.tinfo_t()
assert ptr.create_ptr(row) and ptr.get_size()==4
ptr.set_const()
for count in (2,3,4):
    for refs in (0,1):
        ea = base + count*256 + refs*64
        for i in range(count):
            slot = ea + i*4
            b.put_dword(slot, base+32)
            assert b.create_dword(slot,4)
            assert na.set_tinfo(slot, ptr)
            if refs:
                assert xr.add_dref(slot,base+32,xr.dr_O | xr.XREF_USER)
        arr = ti.tinfo_t()
        assert arr.create_array(ptr,count) and na.set_tinfo(ea,arr)
        na.set_userti(ea)
        assert ida_name.set_name(ea,"rows%d%d"%(count,refs))
        assert b.set_cmt(ea+4,"keep",False)
""")
        for count in (2, 3, 4):
            for refs in (0, 1):
                ea = 0x30000000 + count*256 + refs*64
                inspect = f"""
import ida_bytes as b, ida_typeinf as ti, ida_nalt as na, ida_name, idautils, ida_auto
ida_auto.auto_wait()
for addr in range({ea},{ea+4*count},4):
    t = ti.tinfo_t()
    print(b.get_item_head(addr), b.get_item_size(addr), b.get_flags(addr),
          t.serialize() if na.get_tinfo(t,addr) else None, na.is_userti(addr),
          ida_name.get_name(addr), b.get_cmt(addr,False), list(idautils.DataRefsFrom(addr)))
"""
                before = c.python(inspect)
                edit = dict(kind="global", addr=hex(ea), ty=f"const PointerRow *const [{count-1}]",
                            expected_size=(count-1)*4)
                preview, = c.call("set_type", edits=dict(edit, preview=True))
                assert preview["physical_size"] == 4 and preview["declared_size"] == 4*count
                assert preview["size_matches"] and before == c.python(inspect)
                result, = c.call("set_type", edits=edit)
                after = c.python(inspect)
                assert preview["can_apply"] is False and not preview["applied"]
                assert preview["original_layout"] == result["original_layout"] == {
                    "type": "split_array", "physical": 4, "declared": 4*count, "requested": 4*(count-1)}
                assert result["applied"] is False and not result["ok"]
                assert preview["warning"] == result["error"]
                assert before == after and "keep" in after and "rows" in after
        # A single physical pointer array has no separate tail to detach.
        c.python("""
import ida_typeinf as ti, ida_bytes as b
ea = 0x30000800
t = ti.tinfo_t()
assert ti.parse_decl(t, None, "const PointerRow *const whole[3];", ti.PT_SIL)
import ida_nalt as na
import ida_idaapi
b.put_bytes(ea, bytes(12))
b.del_items(ea, 0, 12)
assert b.create_data(ea, b.FF_DWORD, 12, ida_idaapi.BADADDR)
assert na.set_tinfo(ea, t)
assert b.get_item_size(ea) == 12
""")
        whole, = c.call("set_type", edits=dict(edit, addr="0x30000800", preview=True,
                                                ty="const PointerRow *const [2]", expected_size=8))
        assert whole["size_matches"] and whole.get("can_apply", True)


def test_raw_fields_single_tail_read(build, tmp_path):
    source = tmp_path / "tail.c"
    source.write_text("""
typedef int (*Transfer)(void *, void *, unsigned, unsigned);
typedef int (*Observe)(const unsigned char *);
__declspec(dllexport) int oneField(Transfer cb) {
    unsigned char data[10];
    if (cb(0,data,10,0)!=10) return 0;
    return data[0]==3 && *(int *)(data+5)==12345;
}
__declspec(dllexport) int padded(Transfer cb, Observe visit) {
    unsigned char data[144];
    if (cb(0,data,140,0)!=140) return 0;
    return visit(data+31) && data[139]==2;
}
__declspec(dllexport) int outside(Transfer cb, Observe visit) {
    unsigned char data[144];
    if (cb(0,data,140,0)!=140) return 0;
    return visit(data+31) && data[140]==2;
}
__declspec(dllexport) int independent(Transfer cb) {
    unsigned char data[16];
    if (cb(0,data,5,0)!=5) return 0;
    return data[0]==3 && *(int *)(data+5)==12345;
}
""", encoding="ascii")
    with live_session(build(str(source), architecture="x64", optimization="/O2")) as c:
        for name in ("oneField", "padded", "outside", "independent"):
            extra = ", int (*visit)(const unsigned char *)" if name in ("padded", "outside") else ""
            c.types(**{name: f"int {name}(int (*cb)(void *, void *, unsigned, unsigned){extra})"})
            addr = c.exports[name]
            result = c.scan(addrs=addr, kinds="raw_fields", verify_stability=True)
            assert not result["errors"] and not result["unstable_functions"]
            hits = [x for x in result["findings"] if "split stack record" in x["evidence"]]
            code = c.code(name)
            assert ("[31]" if extra else "[5]") in code, code
            if name in ("outside", "independent"):
                assert not hits
                continue
            row, = hits
            count, offset = (140, 31) if extra else (10, 5)
            assert f"{count} bytes" in row["evidence"] and f"[{offset}]" in row["evidence"]
            local = c.call("list_locals", addr=addr, max_output_chars=0)["locals"][int(row["subject"].split()[1])]
            c.edit("set_type", edits=dict(kind="local", addr=addr, local_id=local["local_id"],
                                          variable=local["name"], ty=f"unsigned __int8[{count}]"))
            after = c.scan(addrs=addr, kinds="raw_fields", verify_stability=True)
            assert not after["errors"] and not after["unstable_functions"]
            assert not any("split stack record" in x["evidence"] for x in after["findings"])


def test_store_through_narrow_local(build, tmp_path):
    source = tmp_path / "narrow_local.c"
    source.write_text("""
__declspec(dllexport) int fixture(unsigned __int64 value) {
    value >>= 32;
    return value == 123456 || value == 987654;
}
""", encoding="ascii")
    with live_session(build(str(source), architecture="x64", optimization="/O2")) as c:
        c.declare("enum SmallTag : unsigned int { TagFirst=123456, TagLast=987654 };",
                  "enum WideTag : unsigned __int64 { WideFirst=123456, WideLast=987654 };")
        c.types(fixture="int fixture(unsigned __int64 value)")
        addr = c.exports["fixture"]
        rows = c.call("list_locals", addr=addr, max_output_chars=0)["locals"]
        local, = [r for r in rows if r["name"] != "value" and r["type"] == "unsigned __int64"]
        assert not c.scan(addrs=addr, kinds="type_conflict")["findings"]
        for ty in ("SmallTag", "WideTag"):
            c.edit("set_type", edits=dict(kind="local", addr=addr, local_id=local["local_id"],
                                         variable=local["name"], ty=ty))
            code = c.code("fixture")
            result = c.scan(addrs=addr, kinds="type_conflict", verify_stability=True)
            assert not result["errors"] and not result["unstable_functions"]
            if ty == "SmallTag":
                assert "*(_QWORD *)&" + local["name"] in code, code
                row, = result["findings"]
                assert row["status"] == "review" and "8-byte store" in row["evidence"]
                assert "4-byte local " + local["name"] in row["evidence"]
            else:
                assert "WideFirst" in code and "WideLast" in code
                assert not result["findings"]


def test_compact_data_verifies_final_names(build):
    with live_session(build("decomp_callsite", optimization="/Od")) as c:
        addr = c.python("""
import ida_bytes, ida_segment
base = 0x50000000
assert ida_segment.add_segm(0, base, base+0x1000, "testdata", "DATA")
for p in (base, base+4, base+8):
    assert ida_bytes.create_dword(p, 4)
print(hex(base))
""").strip()
        rows = [dict(old=addr, new="FirstName"), dict(old="FirstName", new="FinalName"),
                dict(old="0x50000004", new="FinalName"), dict(old="NotThere", new="Absent"),
                dict(old="0x50000008", new="FinalName")]
        reply = c.call("rename", batch=dict(data=rows), compact_data=True, suffix_conflicts=True)
        assert reply["data_omitted"] == 1, reply
        assert [r["index"] for r in reply["data"]] == [0, 2, 3, 4]
        first, adjusted, failed, last = reply["data"]
        assert first["name_after"] == "FinalName"
        assert adjusted["name_after"] == adjusted["new"] != "FinalName"
        assert not failed["ok"] and failed["error"]
        assert last["name_after"] != adjusted["name_after"]
        full = c.call("rename", batch=dict(data=dict(old="FinalName", new="PlainName")))
        assert full == dict(data=[dict(old="FinalName", new="PlainName", ok=True, error=None)])
