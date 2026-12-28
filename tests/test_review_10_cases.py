"""Optional 1.0 report reproductions. All writes target disposable copies."""
import pytest

from test_099_cases import copy_case as copy_case, live_session, pytestmark as pytestmark


def test_fieldwise_lifetime(copy_case):
    with live_session(copy_case("split_fieldwise"), load_exports=False) as c:
        addr = "0x1800eef00"
        args = dict(addr=addr, local="1800eef00:1800ef0a6:s310", at="0x1800ef459",
                    boundary="first_store", new_type="CTC_AnomalyDetection_SendEventRequest")
        before = c.call("list_locals", addr=addr, count=500, max_output_chars=0)["locals"]
        result = c.call("split_stack_local", **args, preview=True)
        assert result["ok"], result
        assert c.call("list_locals", addr=addr, count=500, max_output_chars=0)["locals"] == before
        saved = c.call("split_stack_local", **args)
        assert saved["ok"] and saved["new"]["type"] == args["new_type"], saved


def test_register_locals_become_arguments(copy_case):
    with live_session(copy_case("settype_reg_to_arg"), load_exports=False) as c:
        edit = dict(addr="0x180123560", kind="function", preserve_locals=True, verify_locals=True, caller_limit=5,
                    signature="void __fastcall f(__int64 this, __int64 *storageRef, __int128 *signatureNameRef, __int128 *keyRef, __int128 *subkeyRef)")
        row, = c.call("set_type", edits=edit, max_output_chars=0)
        assert row["ok"], (row.get("error"),row.get("preserved_locals"))
        assert {"signatureNameRef", "keyRef"} <= {r["expected"] for r in row["preserved_locals"] if r.get("promoted_to_argument")}


def test_user_named_global(copy_case):
    with live_session(copy_case("settype_global_drops_name"), load_exports=False) as c:
        # The supplied snapshot is after the destructive conversion. Recreate
        # its named scalar and adjacent items before repeating the edit.
        reset = c.call_result("py_eval", code="""a=0x180173240
# This is an intentional reset to untyped DWORDs. DELIT_SIMPLE alone
# leaves the old EXCEPTION_RECORD declaration on the first scalar.
ida_nalt.del_tinfo(a)
assert ida_bytes.del_items(a, ida_bytes.DELIT_SIMPLE, 152)
for n in range(0, 152, 4):
    assert ida_bytes.create_dword(a+n,4)
assert idc.set_name(a, 'GS_ExceptionRecord')
assert idc.get_item_size(a)==4
assert not ida_nalt.get_tinfo(ida_typeinf.tinfo_t(),a)""")
        assert reset["status"] == "integrity_failed" and not reset["ok"], reset
        (loss,) = reset["data_integrity"]["examples"]
        assert loss["addr"] == "0x180173240" and loss["declaration_lost"]
        assert c.python("print(idc.get_name(0x180173240), idc.get_item_size(0x180173240))") == "GS_ExceptionRecord 4"
        row, = c.call("set_type", edits=dict(addr="0x180173240", kind="global", ty="EXCEPTION_RECORD", expected_size=152))
        assert row["ok"] and row["name"] == "GS_ExceptionRecord", row
        assert c.python("print(idc.get_name(0x180173240), idc.get_item_size(0x180173240))") == "GS_ExceptionRecord 152"


def test_template_member(copy_case):
    with live_session(copy_case("declare_template_member"), load_exports=False) as c:
        decl = ("struct CTC::Events::RBTMap { Gambit::Collections::RedBlackTree<unsigned __int64, unsigned int> tree; "
                "unsigned __int8 field_50; unsigned __int8 _pad51[3]; int field_54; };")
        row, = c.call("declare_type", decls=decl, expected_layouts=dict(name="CTC::Events::RBTMap",size=88,
                                                                       offsets=dict(field_50=80, field_54=84)))
        assert row["ok"], row


def test_index2(copy_case):
    with live_session(copy_case("rename_index2_1800dfa40"), load_exports=False) as c:
        batch = dict(local=[dict(func_addr="0x1800dfa40", old="v33", new="index2")])
        conflict, = c.call("rename", batch=batch)["local"]
        assert not conflict["ok"] and "0x28" in conflict["error"] and "clear_stale" in conflict["error"]
        row, = c.call("rename", batch=batch, clear_stale=True)["local"]
        assert row["ok"] and row["name_after"] == "index2", row
        current = c.call("list_locals", addr="0x1800dfa40", count=500, max_output_chars=0)["locals"]
        assert row["name_after"] == next(v["name"] for v in current if v["local_id"] == row["local_id"])


def test_anonymous_and_qualified(copy_case):
    with live_session(copy_case("settype_func_signature_invalid"), load_exports=False) as c:
        for name in ("std::string::string", ""):
            sig = f"MSVC_std_string *__fastcall {name}(MSVC_std_string *this, const MSVC_std_string *_Right)"
            row, = c.call("set_type", edits=dict(kind="function", addr="0x1800E6E80", signature=sig,
                                                 verify_locals=True, caller_limit=0))
            assert row["ok"] and "_Right" in row["stored_signature"], row


def test_three_operand_and_typed_callees(copy_case):
    with live_session(copy_case("rua_imul"), load_exports=False) as c:
        row = c.call("remove_unused_arguments", items=[dict(addr="0x1801f2200", indices=[1])],
                     preview=True)["rows"][0]["liveness"][1]
        assert "0x1801f24fd" in row["writes"] and "0x1801f24fd" not in row["reads"], row


def test_typed_calls_do_not_read_second_register(copy_case):
    with live_session(copy_case("libctc_db_repro_unused_arg"), load_exports=False) as c:
        pair = [dict(addr=a, indices=[1]) for a in ("0x1800017e0", "0x180001c40")]
        before = c.call("remove_unused_arguments", items=pair)["rows"][1]["liveness"][1]
        rows = c.call("remove_unused_arguments", items=pair, trust_callee_types=True)["rows"]
        assert all(r["liveness"][1]["removable"] and r.get("proposed") for r in rows), rows
        after = rows[1]["liveness"][1]
        assert len(after["uncertain"]) < len(before["uncertain"]), (before,after)
        assert any(e["reason"] == "not a declared input" for e in after["call_evidence"]), after
        applied = c.call("remove_unused_arguments", items=pair, trust_callee_types=True, preview=False)
        assert applied["applied"], applied
        for item in pair:
            assert len([r for r in c.call("list_locals",addr=item["addr"])["locals"] if r["argument"]]) == 1


def test_store_after_cursor_advance(copy_case):
    with live_session(copy_case("bdnext_unrolled_copy_type_conflict"), load_exports=False) as c:
        page = c.scan(addrs=["0x180012198"], kinds="type_conflict", include_remnants=True,
                      include_reviewed=True, max_output_chars=0)
        for site in ("0x18001226e", "0x1800122d6"):
            row = next(v for v in page["findings"] if v["ea"] == site)
            assert row["status"] == "remnant" and "[-16]" in row["evidence"], row


        repeated = c.scan(addrs=["0x180017fa9"], kinds="type_conflict", include_reviewed=True,
                          include_remnants=True, max_output_chars=0)
        assert not {r["ea"] for r in repeated["findings"]} & {"0x180017fa9", "0x180017fb6"}


def test_stability_on_saved_copy(copy_case):
    with live_session(copy_case("scan_nondet_pass3_vs_pass4"), load_exports=False) as c:
        args = dict(addrs=["0x18005a450", "0x18006fe20", "0x180070180", "0x18007fbd0", "0x1800a18f4"],
                    max_output_chars=0, limit=500)
        pages = [c.scan(**args), c.scan(**args),
                 c.scan(**args, stabilize=True, verify_stability=True, timeout_sec=900), c.scan(**args)]
        assert 5 <= pages[0]["primed_functions"] < 3904
        assert pages[2]["primed_functions"] == 3904
        for page in pages:
            assert set(page["ctree_digests"]) == set(args["addrs"]), page["errors"]
            assert not page["partial"] and not page["unstable_functions"] and not page["errors"]
            assert page["findings_total"] == len(page["findings"]) == 157
            assert pages[0]["ctree_digests"] == page["ctree_digests"]
            assert pages[0]["findings"] == page["findings"]


def test_idat_digest(copy_case, monkeypatch):
    from ida_auto_mcp.tools import database

    path = copy_case("ad_verify_nodigest")
    target = path.with_name("backup_" + path.name)
    sample = [dict(addr="0x180069d50", name="lnsrch"), dict(addr="0x18004d300", name="cpoly")]
    with live_session(path, load_exports=False) as c:
        assert c.call("idb_save")["ok"]
        saved = c.call("idb_save", path=str(target), verify_decompilation="sample", timeout_sec=240)
        assert saved["ok"] and saved["verification"]["ok"] and saved["verification"]["stable_metadata"], saved
        assert saved["verification"]["decompilation"]["compared"] == 8
        # Both root reads are empty in the first process only. Keep real
        # idat function enumeration, segments and both annotation checks.
        original = database._VERIFY_SCRIPT
        marker = path.with_name("empty-root-once")
        script = original.replace("out = metadata()", f"""
from pathlib import Path
marker = Path({str(marker)!r})
if not marker.exists():
    marker.touch()
    read_input_fingerprint = lambda: None
    ida_nalt.get_root_filename = lambda: None
out = metadata()""")
        monkeypatch.setattr(database, "_VERIFY_SCRIPT", script)
        for i in range(3):
            result = database.dispatch(c.server.router, "idb_verify", dict(
                path=str(target), instance_id=c.instance, expected=sample, timeout=240))
            assert result.get("ok") and result["functions"] == 4232 and result["segments"] == 5, result
            if i == 0:
                first = result["first_attempt"]
                assert result["attempts"] == 2 and first["reason"] == "missing_digest"
                assert first["discard_requested"]
                assert first["checked"] == 2 and first["mismatches"] == []
                assert first["functions"] == 4232 and first["segments"] == 5
                assert first["module"] is first["input_fingerprint"] is None
            assert result["compared"] and result["checked"] == 2 and result["mismatches"] == []
            assert result["stable_metadata"] and result["input_fingerprint"] == saved["verification"]["input_fingerprint"]


def test_review_id_and_legacy_snapshot(copy_case):
    source = copy_case("libctc_db_repro_unstable")
    with live_session(source, load_exports=False) as c:
        args = dict(addrs=["0x1802ebc50"], kinds="local_name,argument_name", include_reviewed=True,
                    verify_stability=True, max_output_chars=0)
        page = c.scan(**args)
        assert len(page["findings"]) == 5 and all(r.get("review_state") == "reviewed" for r in page["findings"]), page
        row = next(r for r in page["findings"] if r.get("subject") == "lvar 6")
        assert c.call("review_batch", items=[dict(f, note="check local type stability") for f in page["findings"]],
                      verbose=True, partial=True, timeout_sec=600)["saved"] == 5
        assert c.call("idb_save")["ok"]
    with live_session(source, load_exports=False) as c:
        c.python("""import ida_netnode, json
reviews = json.loads(ida_netnode.netnode("$ ida_auto_mcp.finding_reviews.v1").getblob(0, "R"))
rows = [v for v in reviews.values() if v['finding'].get('function') == '0x1802ebc50'
        and v['finding']['rule'] in ('local_name', 'argument_name')]
assert len([r for r in rows if r.get('name_signature')]) == 5""")
        check = c.scan(**args)
        current = next(r for r in check["findings"] if r.get("subject") == "lvar 6")
        assert current["review_state"] == "reviewed" and row["review_id"] == current["review_id"], current
        c.python("assert idc.set_name(0x1802ebc50, 'ExplicitUserChange')")
        changed = c.scan(**args)["findings"]
        assert len(changed) == 5 and all(r.get("review_state") == "reopened" for r in changed)


def test_busy_scan_from_second_client(copy_case):
    import time
    from concurrent.futures import ThreadPoolExecutor
    from ida_auto_mcp.router import InstanceRouter

    with live_session(copy_case("*vdbeexec_timeout"), load_exports=False) as c:
        second = InstanceRouter(c.server.registry)
        with ThreadPoolExecutor(1) as pool:
            future = pool.submit(c.server.router.route_request, "tools/call",
                                 dict(name="decomp_scan", arguments=dict(instance_id=c.instance,
                                      addrs=["0x1800be3b0"]*2, timeout_sec=24)))
            active = None
            try:
                for _ in range(80):
                    active = next((op for op in c.call("operation_status")["operations"]
                                   if op["tool"] == "decomp_scan" and op["state"] == "running"), None)
                    if active:
                        break
                    time.sleep(.05)
                assert active
                response = second.route_request("tools/call", dict(name="server_health",
                                                arguments=dict(instance_id=c.instance)))
                assert response["reason"] == "instance_busy" and response["tool"] == "decomp_scan", response
                assert response["operation_id"] == active["operation_id"]
            finally:
                if active and not future.done():
                    # A native decompilation may block the cancellation listener
                    # too. Only the authenticated control path may cancel work.
                    c.server.router.route_request("tools/call", dict(name="cancel_operation",
                        arguments=dict(instance_id=c.instance, operation_id=active["operation_id"])))
            future.result(timeout=150)


def test_integrity_on_split_metadata(copy_case, tmp_path):
    with live_session(copy_case("rtti_items_split"), load_exports=False) as c:
        saved = c.call("idb_save", path=str(tmp_path / "verified.i64"), verify_decompilation="sample")
        assert saved["ok"] and saved["data_integrity"]["complete"], saved
        assert saved["data_integrity"]["mismatches"] >= 42, saved["data_integrity"]


def _merge_checked(c, addr, offset, name, ty, size):
    args = dict(addr=addr, offset=offset, name=name, ty=ty, clear_saved=True)
    implicit = c.call("merge_stack_locals", addr=addr, offset=offset, name=name, ty=ty)
    assert implicit["requires_clear_saved"] and implicit["verified"] and implicit["rolled_back"], implicit
    plan = c.call("merge_stack_locals", **args)
    assert plan["before"] == implicit["before"] and plan["saved_overrides"] == implicit["saved_overrides"]
    assert plan["size"] == size and plan["saved_overrides"] and not plan["applied"]
    assert plan["verified"] and plan["rolled_back"] and plan["local"]["width"] == size, plan
    done = c.call("merge_stack_locals", **args, preview=False)
    assert done["verified"] and done["saved_overrides"] == plan["saved_overrides"]
    assert done["applied"], done.get("reason")
    assert done["local"]["width"] == size and done["local"]["type"].removeprefix("struct ") == ty, done
    assert c.call("undo_annotations", undo_token=done["undo_token"])["rolled_back"]
    assert c.call("merge_stack_locals", **args)["before"] == plan["before"]


def test_merge_frame_delta(copy_case):
    with live_session(copy_case("merge_stack_frame_layout"), load_exports=False) as c:
        _merge_checked(c, "0x1805d4ae0", 176, "parentNodeStack", "Gambit::Collections::Array", 48)


def test_merge_packed_frame_delta(copy_case):
    with live_session(copy_case("merge_ntheaders"), load_exports=False) as c:
        _merge_checked(c, "0x180607e50", 384, "ntHeaders", "Gambit::PE::NT_Headers", 265)


def _frame_slice(c, addr, off, end):
    return c.python(f"""f=ida_funcs.get_func({addr})
t=ida_typeinf.tinfo_t()
assert ida_frame.get_func_frame(t,f)
print([(m.name,m.offset//8,str(m.type),m.size//8) for m in t.iter_udt() if {off}<=m.offset//8<{end}])""")


def _stack_rows(c, addr, off, end):
    rows = c.call("list_locals", addr=addr, count=500, max_output_chars=0)["locals"]
    return [(v["local_id"], v["name"], v["type"], v["width"], v["user_type"])
            for v in rows if off <= v.get("stack_offset", -1) < end]


def test_narrow_stack_scalar(copy_case):
    # This earlier snapshot contains the pre-edit void pointer, before the
    # decompiler inferred a 3-element array spanning an alignment gap.
    with live_session(copy_case("merge_stack_frame_layout"), load_exports=False) as c:
        addr = "0x1805d4ae0"
        before = _frame_slice(c, addr, 84, 97)
        locals_before = _stack_rows(c, addr, 84, 96)
        assert locals_before[0][1:4] == ("cchName", "void *", 8)
        edit = dict(addr=addr, kind="local", variable="cchName", ty="unsigned int")
        result, = c.call("set_type", edits=edit)
        assert result["ok"], result
        _check_scalar(c, addr)
        assert c.call("undo_annotations", undo_token=result["undo_token"])["rolled_back"]
        assert _frame_slice(c, addr, 84, 97) == before
        assert _stack_rows(c, addr, 84, 96) == locals_before
        rows = c.call("set_type", edits=[dict(edit, ty="__int64", preserve_locals=True),
                                         dict(edit, variable="missingSlot")])
        assert all(not row["ok"] and row["rolled_back_by"] == 1 for row in rows), rows
        assert _frame_slice(c, addr, 84, 97) == before
        assert _stack_rows(c, addr, 84, 96) == locals_before


def test_moved_stack_definition(copy_case):
    with live_session(copy_case("settype_local_nolocal"), load_exports=False) as c:
        addr = "0x1807171b0"
        ty = "GRul::Compiler::SourceRange"
        old = _stack_rows(c, addr, 80, 92)
        assert len(old) == 2 and old[0][1] == "v18"
        edit = dict(addr=addr, kind="local", variable="v18", ty=ty)
        result, = c.call("set_type", edits=edit)
        assert result["ok"], result
        new, = _stack_rows(c, addr, 80, 92)
        assert new[0] == result["local_id"] != old[0][0]
        assert new[2].removeprefix("struct ") == ty and new[3:] == (12, True), new
        assert c.call("undo_annotations", undo_token=result["undo_token"])["rolled_back"]
        assert _stack_rows(c, addr, 80, 92) == old


def _check_scalar(c, addr):
    for _ in range(2):
        assert _stack_rows(c, addr, 84, 96)[0][2:] == ("unsigned int", 4, True)
        assert c.python(f"""f=ida_funcs.get_func({addr})
t=ida_typeinf.tinfo_t()
assert ida_frame.get_func_frame(t,f)
print([(m.offset//8,m.size//8,m.is_gap()) for m in t.iter_udt() if 84<=m.offset//8<96])""") == "[(84, 4, False), (88, 8, True)]"


def test_widened_stack_array_rollback(copy_case):
    with live_session(copy_case("settype_local_array3"), load_exports=False) as c:
        addr = "0x1805d4ae0"
        original = _frame_slice(c, addr, 84, 97)
        assert "'unsigned int[3]', 12" in original
        row, = c.call("set_type", edits=dict(addr=addr, kind="local", variable="tokenLength", ty="unsigned int"))
        assert row["ok"], row
        _check_scalar(c, addr)
        assert c.call("undo_annotations", undo_token=row["undo_token"])["rolled_back"]
        assert _stack_rows(c, addr, 84, 96)[0][1:4] == ("tokenLength", "unsigned int[3]", 12)
        assert _frame_slice(c, addr, 84, 97) == original


def _limit_disposable_worker(c):
    # Exercise the wall-clock timeout on fast hosts without sleeping in IDA.
    import ctypes
    import os
    import win32api
    import win32con
    import win32job
    info = c.server.registry.get_instance(c.instance)
    assert info["type"] == "idalib" and info["pid"] != os.getpid()
    job = win32job.CreateJobObject(None, "ida-mcp-test-" + str(info["pid"]))
    worker = win32api.OpenProcess(win32con.PROCESS_SET_QUOTA | win32con.PROCESS_TERMINATE, False, info["pid"])
    win32job.AssignProcessToJobObject(job, worker)
    worker.Close()
    # Hard cap, in hundredths of one percent across all logical processors.
    rate = (ctypes.c_uint32 * 2)(0x1 | 0x4, int(os.environ["IDA_TEST_CPU_RATE"]))
    api = ctypes.WinDLL("kernel32", use_last_error=True)
    if not api.SetInformationJobObject(ctypes.c_void_p(int(job)), 15, ctypes.byref(rate), ctypes.sizeof(rate)):
        raise ctypes.WinError(ctypes.get_last_error())
    return job


def test_original_large_scan_budget(copy_case):
    import os
    import time
    with live_session(copy_case("dynml_before_lvar_transfer"), load_exports=False) as c:
        addr = "0x1801d5af0"
        c.call("ida_settings", action="set", name="MAX_FUNCSIZE", value=512)
        job = _limit_disposable_worker(c) if os.getenv("IDA_TEST_CPU_RATE") else None
        start = time.monotonic()
        result = c.call("decomp_scan", addrs=[addr], timeout_sec=900, limit=500, max_output_chars=0)
        elapsed = time.monotonic() - start
        print("Original function scan seconds", round(elapsed, 2))
        if job:
            assert 240 < elapsed < 900
        assert not result["errors"] and not result["timed_out"], result["errors"]
        assert result["functions_scanned"] == 1 and addr in result["ctree_digests"]
        # The same data table refers to a dozen 213,910-byte siblings.
        assert 1 <= result["primed_functions"] < 24


def test_two_complete_fresh_scans(copy_case):
    from collections import Counter
    from time import monotonic

    def scan(c, repeat=False):
        rows, digests = Counter(), {}
        offset = 0
        start = monotonic()
        while True:
            cursor = 0
            first = None
            while True:
                page = c.call("decomp_scan", kinds="all", count=40, limit=500, finding_offset=cursor,
                              offset=offset, max_output_chars=0, timeout_sec=900)
                assert page["functions_total"] == 3904 and not page["errors"], page["errors"]
                assert not page["timed_out"] and not page["functions_skipped"]
                assert not page["unstable_functions"] and not page["changed_ctrees"]
                assert not page["changed_findings"] and not page.get("history_warning")
                if repeat:
                    assert page["history_compared"] == page["functions_scanned"]
                if first is None:
                    first = page["ctree_digests"]
                    assert len(first) == page["functions_scanned"]
                    assert not first.keys() & digests.keys()
                    digests.update(first)
                assert first == page["ctree_digests"]
                rows.update(tuple(str(r.get(k, "")) for k in (
                    "function", "ea", "rule", "subject", "evidence", "status", "review_state",
                    "review_id", "changed_components")) for r in page["findings"])
                following = page["next_finding_offset"]
                if following is None:
                    assert cursor + len(page["findings"]) == page["findings_total"]
                    break
                assert following > cursor
                cursor = following
            if page["next_offset"] is None:
                break
            assert page["next_offset"] == offset + len(first)
            offset = page["next_offset"]
            if offset % 400 == 0:
                print("Scanned", offset, round(monotonic()-start,1), flush=True)
        assert len(digests) == 3904
        print("Full pass", sum(rows.values()), round(monotonic()-start,1), flush=True)
        return rows, digests

    with live_session(copy_case("scan_nondet_pass3_vs_pass4"), load_exports=False) as c:
        before, first = scan(c)
        after, second = scan(c, repeat=True)
        changed = [a for a in first if first[a] != second.get(a)]
        assert before == after, (len(changed), changed[:20], list((before-after).items())[:4],
                                  list((after-before).items())[:4])
        assert not changed, changed[:20]


def test_rename_preserves_unsynced_user_type(copy_case):
    from ida_auto_mcp.tools import database
    path = copy_case("libctc_db_repro_argname_proto")
    with live_session(path, load_exports=False) as c:
        addr = "0x18001b490"
        check = """f=ida_hexrays.decompile(0x18001b490,None,ida_hexrays.DECOMP_NO_CACHE)
f.get_pseudocode()
v=f.get_lvars()[f.argidx[0]]
assert str(v.type())=="Gambit::Collections::Array *", str(v.type())
print(v.name, bool(v.has_user_type))"""
        assert "__int64 a1" in c.python(f"print(idc.get_type({addr}))")
        assert c.python(check) == "array True"
        renamed, = c.call("rename", batch=dict(local=[dict(func_addr=addr, old="array", new="targetArray")]))["local"]
        assert renamed["ok"] and renamed["prototype_synced"], renamed
        assert c.python(check).startswith("targetArray ")
        assert "Array *targetArray" in c.python(f"print(idc.get_type({addr}))")
        local = next(v for v in c.call("list_locals", addr=addr)["locals"] if v["name"] == "targetArray")
        assert local["type"] == "Gambit::Collections::Array *"
        target = path.with_name("backup.i64")
        assert c.call("idb_save", path=str(target), verify_decompilation="sample")["ok"]
        expected = [dict(addr=addr, prototype="void __fastcall(Gambit::Collections::Array *targetArray)",
                         locals=[dict(local_id=renamed["local_id"], type=local["type"], name="targetArray")])]
        verified = database.dispatch(c.server.router, "idb_verify", dict(
            path=str(target), instance_id=c.instance, expected=expected, timeout=240))
        assert verified["ok"] and verified["checked"] == 1, verified
        cleared, = c.call("rename", batch=dict(local=[dict(func_addr=addr, old="targetArray", new="")]))["local"]
        assert cleared["ok"] and cleared["prototype_synced"] and cleared["name_after"] != "targetArray", cleared
        assert "targetArray" not in c.python(check)
        assert "targetArray" not in c.python(f"print(idc.get_type({addr}))")


def test_argument_auto_sync(copy_case):
    with live_session(copy_case("libctc_db_repro_argname_proto"), load_exports=False) as c:
        addr = "0x18001b490"
        assert "__int64 a1" in c.python(f"print(idc.get_type({addr}))")
        row, = c.call("set_type", edits=dict(addr=addr, kind="local", variable="array",
                                              ty="Gambit::Collections::Array *"))
        assert row["ok"] and row["prototype_synced"], row
        assert "Array *array" in c.python(f"print(idc.get_type({addr}))")
        renamed, = c.call("rename", batch=dict(local=[dict(func_addr=addr, old="array", new="targetArray")]))["local"]
        assert renamed["ok"] and renamed["prototype_synced"], renamed
        assert "Array *targetArray" in c.python(f"print(idc.get_type({addr}))")


def test_existing_forward_block(copy_case):
    with live_session(copy_case("declare_fwd_qualified"), load_exports=False) as c:
        typ = "Gambit::Hashes::GenericHash"
        slots = " ".join(f"void (__fastcall *Init{i})(struct {typ} *this);" for i in range(11))
        block = (f"struct {typ};\nstruct {typ}_vtbl {{ {slots} }};\n"
                 f"struct {typ} {{ struct {typ}_vtbl *vtbl; }};")
        row, = c.call("declare_type", decls=[block], timeout_sec=90,
                      expected_layouts=[dict(name=typ+"_vtbl", size=88)])
        assert row["ok"], row
        failed, = c.call("declare_type", decls="struct AuditOK { int one; };\nstruct AuditFail { MissingType *bad; };")
        assert not failed["ok"] and failed["rolled_back"], failed
        c.python(f"""t=ida_typeinf.tinfo_t()
assert not t.get_named_type(None,'AuditOK')
assert t.get_named_type(None,'{typ}') and t.get_size()==8
assert t.get_named_type(None,'{typ}_vtbl') and t.get_size()==88 and len(list(t.iter_udt()))==11""")


def test_flag_preview(copy_case):
    with live_session(copy_case("setfuncflags_preview"), load_exports=False) as c:
        addrs = c.python("""a=[0x180016150]
for ea in idautils.Functions():
    if ea not in a and not ida_funcs.get_func(ea).flags & 4:
        a.append(ea)
    if len(a)==19:
        break
print(' '.join(hex(e) for e in a))""").split()
        assert len(addrs) == 19
        args = dict(addrs=addrs, library=True)
        plan = c.call("set_func_flags", **args)
        assert plan["status"] == "preview" and "preview=false" in plan["hint"]
        assert len(plan["result"]) == 19 and all(r["ok"] and not r["applied"] for r in plan["result"])
        check = f"print(sum(bool(ida_funcs.get_func(int(e,16)).flags & 4) for e in {addrs!r}))"
        assert c.python(check) == "0"
        result = c.call("set_func_flags", preview=False, **args)
        assert len(result["result"]) == 19 and all(r["applied"] for r in result["result"])
        assert c.python(check) == "19"


@pytest.mark.parametrize("busy", ["idle", "before_type", "before_create", "timeout"])
def test_prevent_fragmentation(copy_case, busy):
    import json
    with live_session(copy_case("rtti_items_split"), load_exports=False) as c:
        damaged = json.loads(c.python("""rows=[]
for start in idautils.Segments():
    seg=ida_segment.getseg(start)
    for ea in idautils.Heads(start,seg.end_ea):
        if not ida_bytes.is_data(ida_bytes.get_flags(ea)): continue
        tif=ida_typeinf.tinfo_t()
        if not ida_nalt.get_tinfo(tif,ea) or not tif.is_udt(): continue
        sz=tif.get_size()
        if 0 < sz < 4096 and sz!=ida_bytes.get_item_size(ea):
            rows.append((ea,sz,str(tif),ida_bytes.get_item_size(ea)))
print(json.dumps(rows))"""))
        assert len(damaged) == 42
        assert {0x180851D88, 0x180892898, 0x18089AFB0} <= {r[0] for r in damaged}
        rows = repr(damaged)
        if busy == "before_create":
            c.python("ida_auto.auto_mark(0x180851D88, ida_auto.AU_USED); assert not ida_auto.auto_is_ok()")
        c.python(f"""for ea,sz,name,actual in {rows}:
    t=ida_typeinf.tinfo_t()
    assert ida_nalt.get_tinfo(t,ea)
    tid=ida_typeinf.get_named_type_tid('EH_ThrowInfo') if name=='const _ThrowInfo' else t.get_tid()
    assert ida_bytes.del_items(ea,ida_bytes.DELIT_SIMPLE,sz)
    assert ida_bytes.create_struct(ea,sz,tid), (ea,name,tid)
    ida_nalt.set_tinfo(ea,t)""")
        assert c.call("analysis_wait", timeout_sec=60)["finished"]
        check = f"""for ea,sz,name,actual in {rows}:
    t=ida_typeinf.tinfo_t()
    assert ida_bytes.get_item_size(ea)==sz, (hex(ea),sz,ida_bytes.get_item_size(ea))
    assert ida_nalt.get_tinfo(t,ea) and str(t)==name, (hex(ea),name,str(t))
    if name=='const _ThrowInfo':
        assert ida_nalt.get_strid(ea)==ida_typeinf.get_named_type_tid('EH_ThrowInfo')"""
        c.python(check)
        row, = c.call("set_type", edits=dict(kind="global", addr="0x180851df4", ty="unsigned int[2]"))
        assert row["ok"], row
        c.python(check)
        c.declare("union TestStackSlot { unsigned int size; void *ptr; };")
        c.python(check)
        if busy == "before_type":
            c.python("ida_auto.auto_mark(0x180851df4, ida_auto.AU_USED); assert not ida_auto.auto_is_ok()")
        code = """for cc in ['__fastcall','__cdecl']:
    assert idc.SetType(0x1802a52a4,'void '+cc+' f(void *pExceptionObject, _ThrowInfo *pThrowInfo);')"""
        if busy == "timeout":
            reply = c.server.server.registry.methods["tools/call"](name="py_eval", arguments=dict(
                instance_id=c.instance, code=code + "\nend=time.monotonic()+8\nwhile time.monotonic() < end: pass", timeout_sec=1))
            assert reply["isError"] and "timed out" in str(reply), str(reply)[:600]
            assert c.call("analysis_wait", timeout_sec=60)["finished"]
            c.python(check)
            return
        propagated = c.call_result("py_eval", code=code)
        assert not propagated["stderr"] and not propagated.get("error"), str(propagated)[:1000]
        # Propagation may already have processed a subset during creation.
        audit = propagated.get("data_integrity", {})
        if busy != "before_create":
            assert audit.get("affected") == 42, audit
        assert not audit.get("mismatches"), audit
        assert c.call("analysis_wait", timeout_sec=60)["finished"]
        c.python(check)
        # Reproduce the exact size/type conflict even when IDA does not
        # spontaneously propagate the function edit into referenced records.
        split = c.call_result("py_eval", code=f"""for ea,sz,name,actual in {rows}:
    t=ida_typeinf.tinfo_t()
    assert ida_nalt.get_tinfo(t,ea)
    assert ida_bytes.del_items(ea,ida_bytes.DELIT_SIMPLE,sz)
    assert ida_bytes.create_data(ea,ida_bytes.FF_DWORD if actual==4 else ida_bytes.FF_QWORD,actual,idaapi.BADADDR)
    ida_nalt.set_tinfo(ea,t)
    assert ida_bytes.get_item_size(ea)==actual""")
        assert not split["stderr"] and split.get("data_integrity", {}).get("affected") == 42, str(split)[:1200]
        assert split["data_integrity"]["mismatches"] == 0, str(split)[:1200]
        assert c.call("analysis_wait", timeout_sec=60)["finished"]
        c.python(check)
        blocked = c.call_result("py_eval", code="""ea=0x180851D88
t=ida_typeinf.tinfo_t()
assert ida_nalt.get_tinfo(t,ea)
assert ida_bytes.del_items(ea,ida_bytes.DELIT_SIMPLE,24)
assert ida_bytes.create_data(ea,ida_bytes.FF_DWORD,4,idaapi.BADADDR)
ida_nalt.set_tinfo(ea,t)
assert idc.set_cmt(ea+12,'preserve this annotation',0)""")
        assert blocked["data_integrity"]["mismatches"] == 1 and not blocked["ok"], blocked
        assert c.python("print(idc.get_cmt(0x180851d94,0))") == "preserve this annotation"


@pytest.mark.parametrize("persistent", [False, True])
def test_truncated_snapshot_diagnostic(copy_case, persistent):
    import pytest
    from test_decomp_scan_gui import HEADLESS, IdalibManager, InstanceRegistry
    if not HEADLESS:
        pytest.skip("Requires a disposable idalib worker")
    path = copy_case("ad_verify_nodigest")
    with path.open("r+b") as f:
        f.truncate(128)
    manager = IdalibManager(InstanceRegistry())
    result = manager.spawn_session(str(path), unsafe=True, timeout=30, persistent=persistent)
    if "instance_id" in result:
        manager.close_session(result["instance_id"])
    assert "returned 4" in result.get("error", "") and "truncated_section" in result["error"], result
    assert result["native_status"] == 4 and result["attempts"] == 1
    assert result["open_evidence"]["before"]["reason"] == "truncated_section"
    assert result["reason"] == result["native_open"]["reason"] == "truncated_section"
    assert result["native_open"]["version"] and result["native_open"]["pid"] > 0


def test_sdk_initialize_and_call_on_report_database(copy_case, tmp_path):
    import asyncio
    import subprocess
    import sys
    import pytest
    mcp = pytest.importorskip("mcp")
    from mcp.client.stdio import stdio_client
    from test_stdio_startup import startup_fault
    events, injected = startup_fault(tmp_path)
    with live_session(copy_case("stdio_init_connection_closed"), load_exports=False) as c:
        config = str(c.server.registry.registry_path)
        descriptor = str(tmp_path / "host.json")
        cmd = [sys.executable, "-B", "-m", "ida_auto_mcp"]
        async def execute(args):
            opts = mcp.StdioServerParameters(command=sys.executable, args=cmd[1:] + args,
                 env=dict(PYTHONPATH=injected, IDA_AUTO_MCP_DISABLE_DISCOVERY="1"))
            async with stdio_client(opts) as (read, write):
                async with mcp.ClientSession(read, write) as session:
                    assert (await session.initialize()).serverInfo.name == "ida-auto-mcp"
                    out = await session.call_tool("py_eval", dict(
                        instance_id=c.instance, code="print(mcp_data[0], mcp_data[1])",
                        data=[1, "?ReinitializeObjectFrom@"], timeout_sec=300, max_output_chars=0))
                    assert not out.isError and out.structuredContent["stdout"].strip() == "1 ?ReinitializeObjectFrom@", out
        with subprocess.Popen(cmd + ["--registry", config, "--shared", descriptor], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            try:
                for args in (["--connect", descriptor], ["--registry", config], ["--connect", descriptor]):
                    asyncio.run(asyncio.wait_for(execute(args), timeout=30))
            finally:
                _, err = proc.communicate(b"stop\n", timeout=10)
                assert proc.returncode == 0, err
        assert events.read_text().splitlines() == ["start", "initialize", "start"]


def test_dynamic_local_scan_after_review_and_save(copy_case):
    # A later snapshot of the same 6754-function input. The original
    # unnamed bindings have already changed. Compare all diagnostics and
    # both ctrees around a review/save without changing either function.
    with live_session(copy_case("dynml_before_lvar_transfer"), load_exports=False) as c:
        assert c.python("print(ida_funcs.get_func_qty())") == "6754"
        addrs = ["0x1803a47c0", "0x1803a5200"]
        args = dict(addrs=addrs, include_reviewed=True, limit=500, max_output_chars=0)
        first = c.scan(**args)
        row = next(r for r in first["findings"] if r["rule"] == "callback_prototype")
        assert c.call("review_batch", items=[dict(row, note="disposable stability review")],
                      verbose=True, timeout_sec=300)["saved"] == 1
        assert c.call("idb_save")["ok"]
        second = c.scan(**args)
        assert not first["unstable_functions"] and not second["unstable_functions"]
        assert set(first["ctree_digests"]) == set(addrs) and first["ctree_digests"] == second["ctree_digests"]
        def evidence(page):
            assert not page["next_finding_offset"]
            return [(r["function"], r.get("ea"), r["rule"], r.get("subject"), r["evidence"]) for r in page["findings"]]
        assert evidence(first) == evidence(second)


@pytest.mark.parametrize("module,sites", [
    ("cache", [0x18005B666]), ("report", [0x18004F514, 0x180029E5B]),
    ("sandbox", [0x1800186EC, 0x180083252]), ("edr", [0x180059EC4, 0x18000D29B]),
    ("actions", [0x18004D554]), ("remediation", [0x18001DD23]),
])
def test_reviewed_pointer_roles(module, sites, tmp_path, monkeypatch):
    dest = _backup_copy(module, tmp_path, monkeypatch)
    with live_session(dest, load_exports=False) as c:
        for site in sites:
            addr = c.python(f"print(hex(ida_funcs.get_func({site}).start_ea))")
            for remnants in (False, True):
                page = c.scan(addrs=[addr], kinds="type_conflict" if remnants else "layout", include_reviewed=True,
                              include_remnants=remnants, limit=500, max_output_chars=0, timeout_sec=300)
                assert not page["errors"] and not page["partial"] and addr in page["ctree_digests"]
                matches = [r for r in page["findings"] if r["ea"] == hex(site) and r["rule"] == "type_conflict"]
                if not remnants or site == 0x180029E5B:
                    assert not matches, matches
                else:
                    row, = matches
                    assert row["status"] == "remnant", row
                    label = {0x180083252: "Tail link", 0x18000D29B: "Unrolled"}.get(site, "Indexed accesses")
                    assert row["evidence"].startswith(label), row


@pytest.mark.parametrize("damaged", [False, True])
def test_six_idat_opens_then_idalib(copy_case, tmp_path, damaged):
    import subprocess
    from test_decomp_scan_gui import HEADLESS
    from ida_auto_mcp.tools import database

    if not HEADLESS:
        pytest.skip("Checks headless startup")
    path = copy_case("stdio_init_connection_closed")
    script = tmp_path / "inspect.py"
    import json
    import hashlib
    import time
    from ida_auto_mcp.identity import open_evidence, snapshot_stamp, EMPTY_SNAPSHOT_BACKOFF
    from pathlib import Path
    code = "import sys\nsys.path.insert(0, " + repr(str(Path(database.__file__).resolve().parents[2])) + ")\n" + database._VERIFY_SCRIPT
    request = tmp_path / "request.json"
    request.write_text('{"sample": [], "decompilation": null}', encoding="utf-8")
    exe = database._executable("", False)
    profile = tmp_path / "isolated"
    profile.mkdir()
    for i in range(5 if damaged else 6):
        for attempt in range(3):
            log = tmp_path / f"open-{i+1}-{attempt}.log"
            report = log.with_suffix(".json")
            before = snapshot_stamp(path)
            digest = hashlib.sha256(path.read_bytes()).digest()
            env = database._child_environment(exe, IDAUSR=str(profile), IDA_VERIFY_RESULT=str(report),
                                              IDA_VERIFY_SAMPLE=str(request))
            injected = i == 4 and attempt == 0
            if injected:
                # Override only root reads in the fifth disposable idat. Keep
                # native function and segment enumeration, packing and exit.
                failed_reads = 'stage = "initial"\nida_nalt.get_root_filename=lambda: None\nread_input_fingerprint=lambda: None'
                script.write_text(code.replace('stage = "initial"', failed_reads), encoding="utf-8")
            else:
                script.write_text(code, encoding="utf-8")
            result = subprocess.run([str(exe), "-A", "-L"+str(log), "-S" + str(script), str(path)], cwd=tmp_path,
                                    env=env, capture_output=True, timeout=120,
                                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            assert not result.returncode, dict(open_number=i+1, status=result.returncode, stdout=result.stdout[-500:],
                stderr=result.stderr[-500:], log=log.read_text(errors="replace")[-1200:] if log.exists() else None,
                evidence=open_evidence(path), unchanged=path.exists() and before==snapshot_stamp(path))
            data = json.loads(report.read_text(encoding="utf-8"))
            if injected:
                assert not data["module"] and not data["input_fingerprint"]
                assert data["functions"] == 14110 and data["segments"] == 5
            if data.get("module") and data.get("input_fingerprint") and data.get("stable_metadata"):
                assert data["functions"] and data["segments"]
                break
            assert data["discard_requested"] and hashlib.sha256(path.read_bytes()).digest()==digest, data
            time.sleep(EMPTY_SNAPSHOT_BACKOFF)
        else:
            pytest.fail(f"Missing root after retries on open {i+1}: {data}")
    if damaged:
        # The actual c1.i64 was deleted. Inject known damage between opens
        # five and six and require matching evidence from both native tools.
        from test_decomp_scan_gui import IdalibManager, InstanceRegistry
        with path.open("r+b") as f:
            f.truncate(128)
        sixth = database._verify(None, path, exe, 60, None)
        assert not sixth["ok"] and sixth["reason"] == "initialization_failed", sixth
        assert sixth["open_evidence"]["source"]["reason"] == "truncated_section"
        manager = IdalibManager(InstanceRegistry())
        result = manager.spawn_session(str(path), persistent=True, timeout=30)
        if "instance_id" in result:
            manager.close_session(result["instance_id"])
        assert result["native_status"] == 4 and result["native_open"]["reason"] == "truncated_section",result
        return
    with live_session(path, load_exports=False) as c:
        assert c.call("analysis_status")["function_count"] > 0


def test_all_snapshot_decompilations(copy_case):
    from ida_auto_mcp.tools import database
    path = copy_case("scan_nondet_pass3_vs_pass4")
    target = path.with_name("chk.i64")
    with live_session(path, load_exports=False) as c:
        saved = c.call_result("idb_save", path=str(target), timeout_sec=3600)
        assert saved["ok"], str(saved)[:1600]
        assert saved["verification"]["opens"] == 2
        assert saved["verification"]["first_decompilation"]["compared"] == 3904
        audit = saved["verification"]["decompilation"]
        assert audit["compared"] == audit["total"] == 3904 and not audit["mismatches"]
        second = database.dispatch(c.server.router, "idb_verify", dict(
            path=str(target), instance_id=c.instance, timeout=240))
        assert second["ok"] and second["functions"] == 3904


def test_status4_isolated_probe_after_two_native_failures(copy_case, monkeypatch):
    import os
    from test_decomp_scan_gui import HEADLESS, IdalibManager, InstanceRegistry
    from ida_auto_mcp import idalib_manager
    from ida_auto_mcp.identity import snapshot_stamp
    from unittest.mock import Mock
    if not HEADLESS:
        pytest.skip("Checks headless startup")
    path = copy_case("stdio_init_connection_closed")
    manager = IdalibManager(InstanceRegistry())
    before = snapshot_stamp(path)
    monkeypatch.setattr(idalib_manager, "EMPTY_SNAPSHOT_BACKOFF", 0)
    version = os.path.basename(os.environ["IDADIR"].rstrip("/\\")).split()[-1]
    monkeypatch.delenv("ProgramFiles", raising=False)
    native = Mock(side_effect=lambda *a: dict(error="native status 4", _packed_open=True, native_open=dict(version=version+".260101")))
    monkeypatch.setattr(manager, "_spawn_worker", native)
    result = manager.spawn_session(str(path), timeout=120)
    assert native.call_count == 2 and result["reason"] == "packed_copy_opens", result
    assert result["first_attempt"]["native_status"] == result["native_status"] == 4
    assert result["attempts"] == 2 and "after" in result["first_attempt"]["open_evidence"]
    assert result["probe"]["ok"] and result["probe"]["version"].startswith(version) and "instance_id" not in result
    assert snapshot_stamp(path) == before


@pytest.mark.parametrize("stock_client", [True, False])
def test_sdk_restart_before_first_idalib_open(copy_case, tmp_path, stock_client):
    import asyncio
    import os
    import sys
    from test_decomp_scan_gui import HEADLESS
    from ida_auto_mcp.client import initialized_stdio
    if not HEADLESS:
        pytest.skip("Checks the headless SDK startup path")
    mcp = pytest.importorskip("mcp")
    path = copy_case("stdio_init_connection_closed")
    attempts = tmp_path / "starts"
    launcher = """
import sys
from pathlib import Path
attempts = Path(sys.argv[1])
with attempts.open("a") as out:
    out.write("x")
if attempts.stat().st_size == 1:
    sys.stdin.buffer.readline()
    sys.exit(1)
from ida_auto_mcp.server import serve
serve()
"""
    env = {k: os.environ[k] for k in ("PYTHONPATH", "IDA_AUTO_MCP_DISABLE_DISCOVERY",
           "IDA_AUTO_MCP_REGISTRY_PATH", "TEMP", "TMP", "APPDATA", "IDADIR", "PYTHONDONTWRITEBYTECODE")
           if k in os.environ}
    params = mcp.StdioServerParameters(command=sys.executable, args=["-B", "-c", launcher, str(attempts)], env=env)
    if stock_client:
        from contextlib import asynccontextmanager
        from mcp.client.stdio import stdio_client
        from test_stdio_startup import startup_fault
        events, env["PYTHONPATH"] = startup_fault(tmp_path)
        params = mcp.StdioServerParameters(command=sys.executable, args=["-B", "-m", "ida_auto_mcp"], env=env)

        @asynccontextmanager
        async def stock(parameters):
            async with stdio_client(parameters) as (read, write):
                async with mcp.ClientSession(read, write) as session:
                    await session.initialize()
                    yield session

    async def once():
        async with (stock(params) if stock_client else initialized_stdio(params)) as session:
            result = await session.call_tool("idalib_open", dict(input_path=str(path), unsafe=True, timeout=900))
            assert not result.isError, result
            iid = result.structuredContent["instance_id"]
            try:
                status = await session.call_tool("analysis_status", dict(instance_id=iid))
                assert status.structuredContent["function_count"] > 0
            finally:
                assert not (await session.call_tool("idalib_close", dict(instance_id=iid))).isError
    asyncio.run(asyncio.wait_for(once(), 120))
    if stock_client:
        assert events.read_text().splitlines() == ["start", "initialize", "start"]
    else:
        assert attempts.read_text() == "xx"


def _backup_copy(module, tmp_path, monkeypatch):
    import os
    from pathlib import Path
    import shutil

    root = os.getenv("IDA_MCP_BACKUPS")
    if not root:
        pytest.skip("Set IDA_MCP_BACKUPS for the archived module databases")
    monkeypatch.setenv("IDA_AUTO_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    src = Path(root) / ("backup_libctc_" + module + ".dll.i64")
    before = src.stat()
    dest = tmp_path / "testcase.i64"
    shutil.copyfile(src, dest)
    assert src.stat().st_mtime_ns == before.st_mtime_ns and dest.stat().st_size == before.st_size
    return dest


def test_dynamic_callbacks_before_and_after_review(tmp_path, monkeypatch):
    dest = _backup_copy("dynamic_ml", tmp_path, monkeypatch)
    with live_session(dest, load_exports=False) as c:
        addrs = ["0x1803a47c0", "0x1803a5200"]
        names = ["v28", "v33"]
        def rename(old, new):
            changes = [dict(func_addr=a, old=x, new=y) for a, x, y in zip(addrs, old, new)]
            result = c.call("rename", batch=dict(local=changes))["local"]
            assert all(v["ok"] and v["local_id"].endswith(":s20") for v in result), result
            return [v["name_after"] for v in result]

        assert rename(["elementDtor"] * 2, [""] * 2) == names
        args = dict(addrs=addrs, include_reviewed=True, limit=500, max_output_chars=0)
        first = c.scan(**args)
        assert not first["partial"] and not first["errors"]
        for addr, name in zip(addrs, names):
            rows = [r for r in first["findings"] if r["function"] == addr]
            assert any(r["rule"] == "local_name" and r["evidence"] == f"{name}: void (*)(void *)" for r in rows)
            assert any(r["rule"] == "uninitialized_local" and name in r["evidence"] for r in rows)
            assert any(r["rule"] == "callback_prototype" and r.get("subject") == "local " + name for r in rows)
        row = next(r for r in first["findings"] if r["rule"] == "local_name")
        assert c.call("review_batch", items=[dict(row, note="callback review on test copy")],
                      verbose=True, timeout_sec=300)["saved"] == 1
        assert c.call("idb_save")["ok"]
        def evidence(page):
            assert not page["partial"] and not page["errors"]
            return [(r["function"], r["ea"], r["rule"], r.get("subject"), r["evidence"]) for r in page["findings"]]
        stamp = None
        for _ in range(2):
            after = c.scan(**args, expected_page_digest=stamp or "")
            assert not after["changed_findings"]
            assert first["page_digest"] != after["page_digest"]
            stamp = after["page_digest"]
            assert first["ctree_digests"] == after["ctree_digests"]
            assert evidence(first) == evidence(after)
        assert rename(names, ["elementDtor"] * 2) == ["elementDtor"] * 2
        updated = c.scan(**args)
        assert not updated["partial"] and not updated["errors"]
        assert not any(r["rule"] == "local_name" and r.get("subject") in {"lvar 28", "lvar 33"}
                       for r in updated["findings"])
        for addr in addrs:
            assert any(r["rule"] == "uninitialized_local" and "elementDtor" in r["evidence"]
                       and r["function"] == addr for r in updated["findings"])


def test_derived_local_names(copy_case):
    with live_session(copy_case("derived_names"), load_exports=False) as c:
        addr = "0x180014980"

        def locals_page():
            return {v["position"]: v for v in c.call("list_locals", addr=addr, max_output_chars=0)["locals"]}

        def rename(*pairs):
            return c.call("rename", batch=dict(local=[dict(func_addr=addr, old=old, new=new)
                          for old, new in pairs]), max_output_chars=0)["local"]

        before = locals_page()
        saved = c.call("saved_local_names", addr=addr, max_output_chars=0)["names"]
        assert set(saved.values()) == {"dtorFlags", "success", "genericHash", "buffer4", "line"}
        assert {v["local_id"] for v in before.values() if v.get("name_storage") == "lvar"} == set(saved)
        assert all(v["name_source"] == "user" for v in before.values() if v["local_id"] in saved)
        assert before[0]["argument"] and before[0]["name_source"] == "default"
        assert before[1]["name_storage"] == "prototype"
        assert before[4]["name_source"] == "default"
        for pos, name in [(12, "BufferSize"), (13, "a3"), (16, "buffer2"), (19, "a4"),
                          (24, "a2"), (25, "logValue22")]:
            var = before[pos]
            assert var["name"] == name and var["name_source"] == "derived" and not var["argument"], var
        assert c.python("""f=ida_hexrays.decompile(0x180014980)
f.get_pseudocode()
print(all(f.get_lvars()[i].has_user_name for i in [12,13,16,19,24,25]))""") == "True"
        scan = c.call("decomp_scan", addrs=addr, kinds="argument_name,local_name",
                      include_reviewed=True, max_output_chars=0)
        rules = {f["subject"]: f["rule"] for f in scan["findings"]}
        assert rules["lvar 0"] == "argument_name" and scan["counts"]["argument_name"] == 1
        assert all(rules[f"lvar {i}"] == "local_name" for i in [13, 19, 24])
        stale, = rename(("v24", "shouldNotApply"))
        assert not stale["ok"]
        candidate = stale["candidates"][0]
        assert candidate["position"] == 24 and candidate["name_source"] == "derived"
        assert candidate["type"] == before[24]["type"] and candidate["local_id"] == before[24]["local_id"]
        assert not candidate["argument"]
        def pick(i):
            return dict(position=i, expected_type=before[i]["type"])
        rejected = rename((pick(20), "overwrite"), (pick(1), "replaceArgument"),
                          (dict(position=13, expected_type="char"), "wrongType"),
                          (dict(position=-1, expected_type="int"), "negative"),
                          (dict(position=True, expected_type="void *"), "boolean"),
                          (dict(position=13), "incomplete"))
        assert all(not r["ok"] and r.get("error") for r in rejected), rejected
        assert c.call("saved_local_names", addr=addr)["names"] == saved
        changed = rename((pick(13), "firstSlot"), (pick(24), "secondSlot"), (pick(16), "inputBuffer"))
        assert all(row["ok"] for row in changed), changed
        after = locals_page()
        for pos, item in zip((13, 24, 16), changed):
            assert item["local_id"] == before[pos]["local_id"] == after[pos]["local_id"]
            assert after[pos]["name_source"] == "user" and after[pos]["name"] == item["new"]
        assert saved.items() <= c.call("saved_local_names", addr=addr)["names"].items()
        # The copy also contains later fixes to the three other reported bindings.
        for fn, pos, hint in [("0x180698380", 16, "headerGen"), ("0x18072d8c0", 15, "dest"),
                              ("0x180717b70", 5, "v5")]:
            v, = c.call("list_locals", addr=fn, offset=pos, count=1)["locals"]
            assert v["name_source"] == "user" and v["position"] == pos
            denied, = c.call("rename", batch=dict(local=dict(func_addr=fn, new="overwrite",
                                  old=dict(position=pos, expected_type=v["type"]))))["local"]
            assert not denied["ok"]
            cleared, = c.call("rename", batch=dict(local=dict(func_addr=fn, old=v["local_id"], new="")))["local"]
            assert cleared["ok"] and cleared["name_after"] == hint
            current, = c.call("list_locals", addr=fn, offset=pos, count=1)["locals"]
            assert current["name_source"] == ("default" if hint == "v5" else "derived")
            restored, = c.call("rename", batch=dict(local=dict(func_addr=fn, new=v["name"],
                                    old=dict(position=pos, expected_type=v["type"]))))["local"]
            assert restored["ok"] and restored["local_id"] == v["local_id"]


@pytest.mark.parametrize("operation", ["rename", "set_type"])
def test_sibling_argument_overrides(copy_case, operation):
    from ida_auto_mcp.tools import database

    path = copy_case("libctc_db_repro_argname_proto")
    with live_session(path, load_exports=False) as c:
        addr = "0x1802f2780"
        def args():
            return [r for r in c.call("list_locals", addr=addr)["locals"] if r["argument"]]
        before = args()
        assert [r["name"] for r in before] == ["guard", "unusedArg2", "source"]
        assert all(r["name_storage"] == "lvar" for r in before)
        if operation == "rename":
            row, = c.call("rename", batch=dict(local=[dict(func_addr=addr, old="source", new="dataSource")]))["local"]
            before[2]["name"] = "dataSource"
        else:
            row, = c.call("set_type", edits=dict(addr=addr, kind="local", variable="source", ty="void *"))
            before[2]["type"] = "void *"
        assert row["ok"] and row["prototype_synced"], row
        def bindings(rows):
            return [(v["local_id"], v["name"], v["type"]) for v in rows]
        assert bindings(args()) == bindings(before)
        signature = c.python(f"print(idc.get_type({addr}))")
        assert all(v["name"] in signature for v in before), signature
        target = path.with_name("backup.i64")
        assert c.call("idb_save", path=str(target), verify_decompilation="sample")["ok"]
        expected = [dict(addr=addr, prototype=signature, locals=[dict(local_id=key, name=name, type=ty)
                                          for key, name, ty in bindings(before)])]
        result = database.dispatch(c.server.router, "idb_verify", dict(
            path=str(target), instance_id=c.instance, expected=expected, timeout=240))
        assert result["ok"] and result["checked"] == 1, result


def test_preserve_stored_names_and_mixed_rename(copy_case):
    from ida_auto_mcp.tools import database

    path = copy_case("derived_names")
    with live_session(path, load_exports=False) as c:
        addr = "0x180014980"
        saved = c.call("saved_local_names", addr=addr, max_output_chars=0)["names"]
        edit = dict(addr=addr, kind="function", preserve_locals=True, caller_limit=0,
                    signature="__int64 __fastcall f(__int64 a1, void *thisCopy)")
        row, = c.call("set_type", edits=edit, max_output_chars=0)
        assert row["ok"], row
        assert {r["local_id"]: r["expected"] for r in row["preserved_locals"]} == saved
        assert c.call("saved_local_names", addr=addr)["names"] == saved
        mixed = c.call("rename", batch=dict(local=[dict(func_addr=addr, old="a1", new="entryHandle"),
                                                   dict(func_addr=addr, old="a3", new="objectPair")]))["local"]
        assert len(mixed) == 2 and all(r["ok"] and r["name_after"] == r["new"] for r in mixed), mixed
        assert mixed[0]["prototype_synced"]
        target = path.with_name("mixed.i64")
        assert c.call("idb_save", path=str(target), verify_decompilation="sample")["ok"]
        expected = [dict(addr=addr, locals=[dict(local_id=r["local_id"], name=r["new"]) for r in mixed])]
        result = database.dispatch(c.server.router, "idb_verify", dict(
            path=str(target), instance_id=c.instance, expected=expected, timeout=240))
        assert result["ok"] and result["checked"] == 1, result


THUNK_PROTOTYPES = {
    "0x1802a32f2": "const char *__fastcall fn(Gambit::Hashes::CRC64 *this, void *context, unsigned int contextSize, bool unusedFlag)",
    "0x1802a3328": "bool __fastcall fn(Gambit::Utils::String *this, const char *other, bool ignoreCase)",
    "0x1802a332e": "bool __fastcall fn(Gambit::Utils::String *this, const Gambit::Utils::String *other, bool ignoreCase)",
    "0x1802a337c": "bool __fastcall fn(const char *text, const char *substring, bool ignoreCase)",
    "0x1802a338e": "const char *__fastcall fn(const char *path, const char *defaultValue, bool includeDot)",
    "0x1802a33ac": "bool __fastcall fn(Gambit::Utils::String *this, const char *text, int textLength)",
    "0x1802a33d6": "bool __fastcall fn(const char *text, const char *prefix, bool ignoreCase)",
    "0x1802a33dc": "bool __fastcall fn(const unsigned __int16 *source, char *destination, unsigned int destinationSize, int sourceLength, unsigned int destinationOffset)",
}


def test_protected_thunk_batch(copy_case):
    import time
    from concurrent.futures import ThreadPoolExecutor
    from ida_auto_mcp.router import InstanceRouter
    with live_session(copy_case("settype_timeout"), load_exports=False) as c:
        edits = [dict(kind="function", addr=a, signature=s, preserve_locals=True,
                      verify_locals=True, allow_rename=True) for a, s in THUNK_PROTOTYPES.items()]
        def signature():
            return c.python("print([idc.get_type(a) for a in [" + ",".join(THUNK_PROTOTYPES) + "]])")
        before = signature()
        started = time.monotonic()
        result = c.call("set_type", edits=edits, timeout_sec=1, max_output_chars=0)
        assert time.monotonic() - started < 2.5, "Deadline exceeded even with allowance for undo"
        assert len(result) == 8 and all(r.get("timed_out") and r.get("rolled_back")
                                        and r.get("applied") is False for r in result), str(result)[:800]
        assert result[result[0]["timeout_at"]]["status"] == "timeout"
        assert all(r["total"] == 8 and r["applied_count"] == 0 for r in result)
        assert len({r["operation_id"] for r in result}) == 1
        assert signature() == before
        with ThreadPoolExecutor(1) as pool:
            future = pool.submit(c.call, "set_type", edits=edits, timeout_sec=300, max_output_chars=0)
            second = InstanceRouter(c.server.registry)
            progress = []
            for _ in range(60):
                if future.done():
                    break
                time.sleep(.15)
                status = c.call("operation_status")
                progress += [r for r in status["operations"] if r.get("tool") == "set_type" and r.get("functions_total")]
                if progress:
                    break
            if progress:
                busy = second.route_request("tools/call", dict(name="server_health", arguments=dict(instance_id=c.instance)))
                assert busy["reason"] == "instance_busy" and busy["operation_id"] == progress[0]["operation_id"], busy
            rows = future.result(timeout=365)
        assert len(rows) == 8 and all(r["ok"] for r in rows), [(r.get("error"), r.get("edit")) for r in rows]
        assert any(len(r["local_comparison"]) >= 30 for r in rows)
        assert progress and progress[0]["phase"] in ("capture", "compare", "preserve")
        after = signature()
        assert "unusedFlag" in after and "destinationOffset" in after and "includeDot" in after
        time.sleep(1.2)
        assert c.call("operation_status")["main_thread"]["state"] in ("responding", "idle")


@pytest.mark.parametrize("aliases", [False, True])
def test_this_13_members(copy_case, aliases):
    path = copy_case("rua_calls_uncertain")
    target = path.with_name("callback_names.i64")
    with live_session(path, load_exports=False) as c:
        iface = "Gambit::Collections::DB::ISearchInterface"
        table = iface + "_vtbl"
        c.declare(f"struct {iface} {{ struct {table} *vtbl; }};")
        members = ["Search"] + [f"Search{i}" for i in range(2, 14)]
        fields = [f"  __int64 (__fastcall *{m})(struct {iface} *this, __int64 key, void *entries);" for m in members]
        decl = f"struct {table}\n{{\n" + "\n".join(fields) + "\n};"
        if aliases:
            prefix = "#define CALLCONV __fastcall\n#if 0\n#undef CALLCONV\n#define CALLCONV BAD\n#endif\n#define OTHER_CC CALLCONV\n"
            decl = prefix + decl.replace("__fastcall", "OTHER_CC")
        row, = c.call("declare_type", decls=decl, expected_layouts=dict(
            name=table, size=104, offsets={m: i * 8 for i, m in enumerate(members)}))
        assert row["ok"], row
        assert row["quoted_this_lines"] == list(range(9, 22) if aliases else range(3, 16))
        assert row["callback_names"] == [dict(record=table, verified=13)]
        verify = f"""import ida_idp
t=ida_typeinf.get_idati().get_named_type('{table}')
assert t.get_size() == 104
for m in t.iter_udt():
    args=ida_typeinf.func_type_data_t()
    assert m.type.get_pointed_object().get_func_details(args)
    assert str(args.rettype) == '__int64'
    assert [str(a.type) for a in args] == ['{iface} *','__int64','void *']
    assert [a.name for a in args] == ['this','key','entries']
    assert [ida_idp.get_reg_name(a.argloc.reg1(),8) for a in args] == ['rcx','rdx','r8']"""
        c.python(verify)
        assert c.call("idb_save", path=str(target), verify_decompilation="sample")["ok"]
    with live_session(target, load_exports=False) as reopened:
        reopened.python(verify)


def test_interprocedural_unused_arguments(copy_case):
    with live_session(copy_case("rua_calls_uncertain"), load_exports=False) as c:
        addr = "0x180638120"
        items = [dict(addr=addr, indices=[1, 2])]
        base = c.call("remove_unused_arguments", items=items, preview=True)["rows"][0]
        assert all(r["uncertain"] == ["0x18063812c"] and not r["removable"] for r in base["liveness"][1:])
        traced = c.call("remove_unused_arguments", items=items, preview=True, interprocedural=True)["rows"][0]
        assert "proposed" in traced, traced["liveness"]
        for r in traced["liveness"][1:]:
            assert r["removable"] and r["interprocedural"] and not r["reads"] and not r["uncertain"]
            assert [(e["addr"], e["kind"]) for e in r["call_evidence"] if e["target"] == "0x1801b5fa0"] == [
                ("0x18063812c", "call"), ("0x18063813a", "tail")]
        assert any("typed import" in e["reason"] for e in traced["liveness"][2]["call_evidence"])
        denied = c.call("remove_unused_arguments", items=[dict(addr=addr, indices=[0])],
                        preview=False, interprocedural=True)
        assert not denied["applied"] and denied["rows"][0]["liveness"][0]["reads"]
        done = c.call("remove_unused_arguments", items=items, preview=False, interprocedural=True)
        assert done["applied"], done
        assert sum(r["argument"] for r in c.call("list_locals", addr=addr)["locals"]) == 1
        assert c.call("undo_annotations", undo_token=done["undo_token"])["rolled_back"]
        # Remove the explicit declaration of the import on the alternate path.
        c.python("ida_nalt.clr_userti(0x1807b3a88)")
        blocked = c.call("remove_unused_arguments", items=items, interprocedural=True, preview=False)
        last = blocked["rows"][0]["liveness"][2]
        assert not blocked["applied"] and "0x1801b5fbf" in last["uncertain"], last
        assert any(e["target"] == "0x1807b3a88" for e in last["call_evidence"])


def test_cancel_protected_callers(copy_case):
    import time
    from concurrent.futures import ThreadPoolExecutor
    with live_session(copy_case("settype_timeout"), load_exports=False) as c, ThreadPoolExecutor(1) as pool:
        edits = [dict(kind="function", addr=a, signature=s, preserve_locals=True,
                      verify_locals=True, allow_rename=True) for a, s in THUNK_PROTOTYPES.items()]
        def signatures():
            return c.python("print([idc.get_type(a) for a in [" + ",".join(THUNK_PROTOTYPES) + "]])")
        before = signatures()
        f = pool.submit(c.server.router.route_request, "tools/call", dict(name="set_type", arguments=dict(
            instance_id=c.instance, edits=edits, timeout_sec=90)))
        for _ in range(100):
            if f.done():
                break
            active = next((op for op in c.call("operation_status")["operations"]
                           if op["tool"] == "set_type" and op.get("edit_index", 0) > 0), None)
            if active:
                assert c.call("cancel_operation", operation_id=active["operation_id"])["cancel_requested"]
                break
            time.sleep(.075)
        response = f.result(timeout=100)
        assert response.get("isError") and "cancel" in str(response).lower(), str(response)[:500]
        assert signatures() == before
        final = c.call("operation_status")
        assert not final["operations"]
        op=next(r for r in final["recent_type_operations"] if r["operation_id"]==active["operation_id"])
        assert op["cancelled"] and op["rolled_back"] and op["applied"] is False,op


def test_28_timeout(copy_case):
    with live_session(copy_case("rtti_items_split"),load_exports=False) as c:
        c.python("""ea=0x180851D88
t=ida_typeinf.tinfo_t()
assert ida_nalt.get_tinfo(t,ea) and t.get_size()==24
assert ida_bytes.del_items(ea,ida_bytes.DELIT_SIMPLE,24)
assert ida_bytes.create_struct(ea,24,t.get_tid())
ida_nalt.set_tinfo(ea,t)""")
        assert c.call("analysis_wait", timeout_sec=60)["finished"]
        assert c.python("print(idc.get_item_size(0x180851D88))") == "24"
        code="""ea=0x180851D88
t=ida_typeinf.tinfo_t()
assert ida_nalt.get_tinfo(t,ea)
assert ida_bytes.del_items(ea,ida_bytes.DELIT_SIMPLE,24)
assert ida_bytes.create_data(ea,ida_bytes.FF_DWORD,4,idaapi.BADADDR)
ida_nalt.set_tinfo(ea,t)
assert idc.set_cmt(ea+12,'preserve this annotation',0)
end=time.monotonic()+7
while time.monotonic()<end: pass"""
        reply=c.server.server.registry.methods["tools/call"](name="py_eval", arguments=dict(instance_id=c.instance, code=code, timeout_sec=1))
        assert reply["isError"] and "timed out" in str(reply), reply
        status = reply["structuredContent"]
        assert status["partial"] and not status["ok"] and status["data_integrity"]["mismatches"] == 1
        mismatch, = status["data_integrity"]["examples"]
        assert (mismatch["addr"], mismatch["declared"], mismatch["physical"]) == ("0x180851d88", 24, 4)
        assert "data_integrity" in reply["content"][0]["text"]
        last = c.call("operation_status")["last_integrity_failure"]
        assert last["tool"] == "py_eval" and last["operation_id"] and last["data_integrity"] == status["data_integrity"]
        assert c.python("print(idc.get_cmt(0x180851D94,0))") == "preserve this annotation"


def test_52_large_caller_budget(copy_case):
    import time
    with live_session(copy_case("libctc_db_repro_decl"), load_exports=False) as c:
        edit = dict(addr="0x1801bdbb0", kind="function",
                    signature="IAggregator *__fastcall IAggregator::IAggregator(IAggregator *this)",
                    preserve_locals=True, verify_locals=True, caller_limit=10)
        before = c.python("print(idc.get_type(0x1801bdbb0))")
        start = time.monotonic()
        row, = c.call("set_type", edits=[edit], timeout_sec=1)
        assert time.monotonic() - start < 1.5
        assert row["timed_out"] and row["applied"] is False and row["timeout_at"] == 0, row
        assert "33126" in row["error"] and "caller" in row["error"]
        assert before == c.python("print(idc.get_type(0x1801bdbb0))")
        assert not c.call("operation_status")["operations"]


@pytest.mark.parametrize("stage", ["initial", "final", "algorithm"])
def test_verify_root_fault(copy_case, monkeypatch, stage):
    from ida_auto_mcp.tools import database

    path = copy_case("ad_verify_nodigest")
    with live_session(path, load_exports=False) as c:
        target = path.with_name("backup.i64")
        assert c.call("idb_save", path=str(target), verify_decompilation="sample")["ok"]
        marker = path.with_name("one-fault")
        fault = f"""
from pathlib import Path
marker = Path({str(marker)!r})
if not marker.exists() and ida_nalt.get_root_filename() and read_input_fingerprint() and ida_segment.get_segm_qty():
    marker.touch()
    if {stage!r} == "algorithm":
        read_input_fingerprint = lambda: dict(algorithm="md5",digest="11"*16)
    else:
        def fail():
            raise OSError("read failed")
        ida_nalt.get_root_filename = fail
"""
        where = 'stage = "final"' if stage == "final" else 'stage = "initial"'
        monkeypatch.setattr(database, "_VERIFY_SCRIPT", database._VERIFY_SCRIPT.replace(where, where + fault))
        result = database.dispatch(c.server.router, "idb_verify", dict(
            path=str(target), instance_id=c.instance, timeout=120))
        assert result["ok"] and 2 <= result["attempts"] <= 4 and result["functions"] == 4232, result
        attempts = result.get("failed_attempts", [result["first_attempt"]])
        assert len(attempts) == result["attempts"] - 1
        assert marker.exists()
        fault, = [r for r in attempts if r["reason"] not in ("missing_digest", "missing_module", "no_segments")]
        if stage == "algorithm":
            assert fault["reason"] == "digest_algorithm_changed"
        else:
            assert fault["reason"] == "metadata_read_failed" and fault["field"] == "module"
            assert fault["stage"] == stage and fault["segments"] == 5


def test_null_pointer_context_does_not_reopen_layout_reviews(copy_case):
    """These 15 entries reopened 494 extra reviews in GUI despite identical ctrees."""
    from collections import Counter
    expected = {
        "0x180058160": 8, "0x180059560": 23, "0x180059b60": 11,
        "0x18005ac20": 21, "0x18005d630": 22, "0x18005f530": 18,
        "0x180060a80": 7, "0x180061bb0": 117, "0x1800678b0": 36,
        "0x180068420": 5, "0x1800880a0": 3, "0x180092250": 0,
        "0x1800a1bf8": 0, "0x1800a21c0": 0, "0x1800a2244": 0,
    }
    with live_session(copy_case("scan_nondet_pass3_vs_pass4"), load_exports=False) as c:
        page = c.scan(addrs=list(expected), limit=500, max_output_chars=0, timeout_sec=300, strict_legacy=False)
        assert not page["partial"] and set(page["ctree_digests"]) == set(expected)
        counts = Counter(r["function"] for r in page["findings"])
        assert counts == Counter(expected), counts
        assert page["legacy_unverified"] > 0
        strict = c.scan(addrs=list(expected), limit=500, max_output_chars=0, timeout_sec=300)
        assert strict["findings_total"] == page["findings_total"] + page["legacy_unverified"]
        assert not strict["legacy_unverified"] and any(r.get("requires_reconfirmation") for r in strict["findings"])
        assert all(r["changed_components"] == ["legacy review needs verification"] for r in page["findings"])
