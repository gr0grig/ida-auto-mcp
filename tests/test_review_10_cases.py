"""Optional 1.0 report reproductions. All writes target disposable copies."""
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
        c.python("""a=0x180173240
assert ida_bytes.del_items(a, ida_bytes.DELIT_SIMPLE, 152)
for n in range(0, 152, 4):
    assert ida_bytes.create_dword(a+n,4)
assert idc.set_name(a, 'GS_ExceptionRecord')
assert idc.get_item_size(a)==4""")
        row, = c.call("set_type", edits=dict(addr="0x180173240", kind="global", ty="EXCEPTION_RECORD", expected_size=152))
        assert row["ok"] and row["name"] == "GS_ExceptionRecord", row


def test_template_member(copy_case):
    with live_session(copy_case("declare_template_member"), load_exports=False) as c:
        decl = ("struct CTC::Events::RBTMap { Gambit::Collections::RedBlackTree<unsigned __int64, unsigned int> tree; "
                "unsigned __int8 field_50; unsigned __int8 _pad51[3]; int field_54; };")
        row, = c.call("declare_type", decls=decl, expected_layouts=dict(name="CTC::Events::RBTMap",size=88,
                                                                       offsets=dict(field_50=80, field_54=84)))
        assert row["ok"], row


def test_index2(copy_case):
    with live_session(copy_case("rename_index2_1800dfa40"), load_exports=False) as c:
        row, = c.call("rename", batch=dict(local=[dict(func_addr="0x1800dfa40", old="v33", new="index2")]))["local"]
        assert row["ok"] or ("Observed" in row["error"] and "observed_name" in row), row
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
        after = c.call("remove_unused_arguments", items=pair, trust_callee_types=True)["rows"][1]["liveness"][1]
        assert len(after["uncertain"]) < len(before["uncertain"]), (before,after)
        assert any(e["reason"] == "not a declared input" for e in after["call_evidence"]), after


def test_store_after_cursor_advance(copy_case):
    with live_session(copy_case("bdnext_unrolled_copy_type_conflict"), load_exports=False) as c:
        page = c.scan(addrs=["0x180012198"], kinds="type_conflict", include_remnants=True,
                      include_reviewed=True, max_output_chars=0)
        for site in ("0x18001226e", "0x1800122d6"):
            row = next(v for v in page["findings"] if v["ea"] == site)
            assert row["status"] == "remnant" and "[-16]" in row["evidence"], row


def test_stability_on_saved_copy(copy_case):
    with live_session(copy_case("scan_nondet_pass3_vs_pass4"), load_exports=False) as c:
        args = dict(addrs=["0x18006fe20", "0x180070180", "0x18007fbd0", "0x1800a18f4"],
                    verify_stability=True, max_output_chars=0, limit=500, timeout_sec=900)
        pages = [c.scan(**args) for _ in range(2)]
        for page in pages:
            assert set(page["ctree_digests"]) == set(args["addrs"]), page["errors"]
        assert pages[0]["ctree_digests"] == pages[1]["ctree_digests"] or any(
            page["unstable_functions"] for page in pages)


def test_idat_digest(copy_case):
    from ida_auto_mcp.tools import database

    path = copy_case("ad_verify_nodigest")
    for _ in range(2):
        result = database.dispatch(None, "idb_verify", dict(path=str(path), timeout=240))
        assert result.get("ok") and result["functions"] == 4232 and result["segments"] > 0, result


def test_review_id_and_legacy_snapshot(copy_case):
    with live_session(copy_case("libctc_db_repro_unstable"), load_exports=False) as c:
        args = dict(addrs=["0x1802ebc50"], kinds="local_name", include_reviewed=True,
                    verify_stability=True, max_output_chars=0)
        page = c.scan(**args)
        row = next(r for r in page["findings"] if r.get("subject") == "lvar 6")
        assert c.call("review_batch", items=[dict(row, note="check local type stability")],
                      verbose=True, partial=True, timeout_sec=600)["saved"] == 1
        check = c.scan(**args)
        current = next(r for r in check["findings"] if r.get("subject") == "lvar 6")
        assert current["review_state"] == "reviewed" or current.get("decompiler_variation"), current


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
        saved = c.call("idb_save", path=str(tmp_path / "verified.i64"))
        assert saved["ok"] and saved["data_integrity"]["complete"], saved
        assert saved["data_integrity"]["mismatches"] >= 42, saved["data_integrity"]


def _merge_checked(c, addr, offset, name, ty, size):
    args = dict(addr=addr, offset=offset, name=name, ty=ty, clear_saved=True)
    plan = c.call("merge_stack_locals", **args)
    assert plan["size"] == size and plan["saved_overrides"] and not plan["applied"]
    done = c.call("merge_stack_locals", **args, preview=False)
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
        assert not result["ok"] and result["rolled_back"], result
        assert "unsigned int[3]" in result["error"] and "s54" in result["error"]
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


def test_widened_stack_array_rollback(copy_case):
    with live_session(copy_case("settype_local_array3"), load_exports=False) as c:
        addr = "0x1805d4ae0"
        original = _frame_slice(c, addr, 84, 97)
        assert "'unsigned int[3]', 12" in original
        row, = c.call("set_type", edits=dict(addr=addr, kind="local", variable="tokenLength", ty="unsigned int"))
        assert not row["ok"] and row["rolled_back"] and "0x54" in row["error"], row
        assert _stack_rows(c, addr, 84, 96)[0][1:4] == ("tokenLength", "unsigned int[3]", 12)
        assert _frame_slice(c, addr, 84, 97) == original
