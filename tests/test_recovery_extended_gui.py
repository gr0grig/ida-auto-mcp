"""Synthetic recovery regression cases in isolated IDA processes."""

# ruff: noqa: F401, F811
from test_gui_exit import database, build, pytestmark
from test_recovery_tools_gui import exports


def test_checkpoint(build):
    with database(build("decomp_callsite"), create=True) as (c, _):
        ctx = c.call("py_context", action="create")["context_id"]
        c.call("py_eval", context_id=ctx, code="done=[]")
        kw = dict(
            context_id=ctx, code="done.append(mcp_item*2)", data=[1, 2, 3], checkpoint="items", batch_size=2
        )
        r = c.call("py_eval", **kw)
        assert not r["complete"] and r["next_index"] == 2, r
        assert "changed" in c.call("py_eval", **dict(kw, data=[9]))["stderr"]
        assert c.call("py_eval", **kw)["complete"]
        assert c.call("py_eval", **kw)["processed"] == 0
        assert c.call("py_eval", context_id=ctx, code="print(done)")["stdout"].strip() == "[2, 4, 6]"
        r = c.call("py_eval", **dict(kw, checkpoint="failed", code="1/(mcp_item-2)"))
        assert r["next_index"] == 1 and "ZeroDivision" in r["stderr"]
        assert (
            c.call("py_context", action="inspect", context_id=ctx)["checkpoints"]["failed"]["next_index"] == 1
        )
        assert not c.call("py_context", action="reset", context_id=ctx).get("checkpoints")


def test_preserved_plan(build):
    with database(build("decomp_workflow", optimization="/Od"), create=True) as (c, _):
        a = exports(c)
        addr = a["reader"]
        v = next(r for r in c.call("list_locals", addr=addr)["locals"] if not r["argument"] and r["name"])
        assert c.call("rename", batch={"local": dict(func_addr=addr, old=v["local_id"], new="savedResult")})[
            "local"
        ][0]["ok"]
        kw = dict(
            dry_run=False,
            on_conflict="overwrite",
            undo_on_error=True,
            items=[
                dict(
                    addr=a["limit_value"],
                    signature="int __cdecl sample(void *obj);",
                    preserve_locals=True,
                    caller_limit=100,
                    func_comment="preserve",
                )
            ],
        )
        r = c.call("apply_annotations", **kw)
        assert r["ok"], r["results"][0].get("error")
        assert r["ok"] and any(
            x["expected"] == "savedResult" for x in r["results"][0]["type_result"]["preserved_locals"]
        ), r
        repeat = c.call("apply_annotations", **kw)
        assert repeat["ok"] and repeat["results"][0]["changes"] == {}, repeat
        c.declare("struct tagSample { int x; };", "typedef struct tagSample SampleAlias;")
        row = c.call("declare_type", decls="struct Broken { SampleAlias a; UnknownAlias b; };")[0]
        assert any(
            x["alias"] == "SampleAlias" and x["explicit_tag"] == "struct tagSample"
            for x in row["typedef_hints"]
        ), row


def test_library_metadata(build, tmp_path, monkeypatch):
    import shutil

    monkeypatch.setenv("IDA_AUTO_MCP_LIBRARY_DIR", str(tmp_path / "library"))
    binary = build("decomp_extended", optimization="/Od")
    other = tmp_path / "other.dll"
    shutil.copyfile(binary, other)
    with database(binary, create=True) as (c, _):
        a = exports(c)["read_index"]
        g = c.python(
            f"print(hex(next(r for i in idautils.FuncItems({a}) for r in idautils.DataRefsFrom(i) if ida_bytes.get_item_size(r)==4)))"
        )
        c.declare("enum Choice { CHOOSE = 19 };", "struct Ledger { unsigned count; };")
        c.edit("set_type", edits=dict(addr=g, kind="global", ty="Choice"))
        c.python(f"assert ida_name.set_name({g},'globalChoice',ida_name.SN_NOWARN)")
        v = next(r for r in c.call("list_locals", addr=a)["locals"] if not r["argument"] and r["name"])
        c.edit("set_type", edits=dict(addr=a, kind="local", local_id=v["local_id"], ty="unsigned int"))
        assert c.call("rename", batch={"local": dict(func_addr=a, old=v["local_id"], new="savedCount")})[
            "local"
        ][0]["ok"]
        kw = dict(library="snapshot", addrs=a, metadata=True)
        assert c.call("name_library", action="export", types=["Ledger", "Choice"], **kw)["exported"] == 1
    with database(other, create=True) as (c, _):
        plan = c.call("name_library", action="preview", **kw)
        changes = plan["candidates"][0]["metadata"]
        assert changes["types"]["Ledger"] == "pending" and changes["types"]["Choice"] == "pending", plan
        r = c.call("name_library", action="import", token=plan["token"], **kw)
        item = r["candidates"][0]
        assert item["result"]["ok"], item
        assert c.python(f"print(ida_name.get_name({g}),idc.get_type({g}))") == "globalChoice Choice", item
        assert "savedCount" in c.call("decompile", addr=a)["code"], item
        again = c.call("name_library", action="preview", **kw)
        assert again["token"] != plan["token"] and "pending" not in str(again["candidates"][0]["metadata"]), (
            again
        )


def test_raw_pointer(build):
    with database(build("decomp_coverage"), create=True) as (c, _):
        a = exports(c)["padded"]
        c.call("segments", action="create", start="0x50000000", end="0x50002000", name="pool", preview=False)
        c.python(
            f"target=list(idautils.FuncItems({a}))[-1];ida_bytes.patch_dword(0x50000020,target);ida_bytes.patch_dword(0x50000024,{a})"
        )
        page = c.call("decomp_scan", kinds="raw_code_pointer", global_start="0x50000000", count=1)
        assert page["next_global_start"] == "0x50001000", page
        (row,) = page["findings"]
        assert row["ea"] == "0x50000020"
        assert c.call("review_batch", items=[dict(row, note="Synthetic pointer")])["reviews"]
        assert not c.call("decomp_scan", kinds="raw_code_pointer", global_start="0x50000000", count=1)[
            "findings"
        ]


def test_spoils(build):
    with database(build("decomp_workflow"), create=True) as (c, _):
        addr = exports(c)["no_result"]
        c.edit("set_type", edits=dict(addr=addr, kind="function", signature="void __cdecl empty(void)"))
        plan = c.call("register_evidence", addrs=addr, spoils="preview")
        assert "__spoils<ecx>" in plan["rows"][0]["after"], plan
        r = c.call("register_evidence", addrs=addr, spoils="apply")
        assert r["applied"] and "__spoils<ecx>" in c.python(f"print(idc.get_type({addr}))"), r
        assert c.call("undo_annotations", undo_token=r["undo_token"])["rolled_back"]


def test_convention(build):
    with database(build("decomp_extended", optimization="/Od"), create=True) as (c, _):
        a = exports(c)["dispatch"]
        c.declare(
            "struct Record { int count; int limit; };", "struct Ops { int (__cdecl *jump)(Record *p); };"
        )
        c.edit(
            "set_type",
            edits=dict(addr=a, kind="function", signature="int __cdecl dispatch(Ops **ops, Record *p)"),
        )
        site = c.call("call_arguments", addr=a, mode="outgoing")["calls"][0]["site"]
        r = c.call("apply_call_types", addrs=a, sites=[site], convention="cdecl")
        assert r["evidence"] and r["evidence"][0]["origin"] == "Ops.jump" and r["results"][0]["ok"], r
        assert not c.scan(addrs=a, kinds="calling_convention")["findings"]
        kw = dict(addrs=a, sites=[site], preview=False)
        assert c.call("apply_call_types", **kw, convention="stdcall")["results"][0]["applied"]
        r = c.scan(addrs=a, kinds="calling_convention")
        assert "declared cdecl, effective stdcall" in r["findings"][0]["evidence"], r
        assert not c.call("apply_call_types", **kw, convention="cdecl")["results"]
        r = c.call("apply_call_types", **kw, convention="cdecl", replace_override=True)
        assert r["results"][0]["applied"] and not c.scan(addrs=a, kinds="calling_convention")["findings"], r


def test_split_success(build):
    with database(build("decomp_extended"), create=True) as (c, _):
        a = exports(c)
        addr = a["arg_slot"]
        v = c.call("list_locals", addr=addr)["locals"][0]["local_id"]
        for mode, delta in [("argument_home", 0x12), ("constructor", 0x19)]:
            args = dict(addr=addr, at=hex(int(addr, 16) + delta), local=v, preview=True, boundary=mode)
            r = c.call("split_stack_local", **args)
            assert r["ok"] and r["new"]["local_id"] != v, r
        assert c.call("split_stack_local", **dict(args, preview=False))["ok"]
        addr = a["branch"]
        site = c.python(f"""
import ida_hexrays as h
ea={addr}
cf=h.decompile(ea,None,h.DECOMP_NO_CACHE)
cf.get_pseudocode()
x,y=[h.lvar_locator_t(v.location,v.defea) for v in cf.get_lvars() if v.name and v.is_reg1()][:2]
u=h.lvar_uservec_t()
h.restore_user_lvar_settings(u,ea)
h.lvar_mapping_insert(u.lmaps,y,x)
h.save_user_lvar_settings(ea,u)
h.mark_cfunc_dirty(ea)
print(hex(ida_bytes.get_item_head(y.defea)))
""")

        def regs():
            return [
                r for r in c.call("list_locals", addr=addr)["locals"] if ":r" in r["local_id"] and r["name"]
            ]

        before = regs()
        assert len(before) == 1, before
        kw = dict(local=before[0]["local_id"], addr=addr, at=site)
        r = c.call("split_register_local", **kw)
        assert r["ok"] and regs() == before, r
        r = c.call("split_register_local", preview=False, **kw)
        assert r["ok"] and len(regs()) == 2, r


def test_combined_stores(build):
    import os

    with database(build("decomp_extended"), create=True) as (c, _):
        a = exports(c)["store_chunks"]
        decode = os.getenv("IDA_TEST_CAPSTONE") == "1"
        result = c.call("constant_stores", addrs=a, combine=True, decode=decode)
        assert len(result["runs"]) == 1 and result["runs"][0]["data"] == "669090", result
        if decode:
            assert not result["runs"][0]["undecoded"] and len(result["runs"][0]["instructions"]) == 2, result


def test_alias_path(build):
    with database(build("decomp_extended", optimization="/Od"), create=True) as (c, _):
        a = c.exports = exports(c)
        c.declare(
            "struct Record { int count; int limit; };", "struct Ops { int (__cdecl *jump)(Record *record); };"
        )
        c.types(
            chain="int __cdecl chain(Record *p)",
            forward="int __cdecl forward(Record *p)",
            bump="int __cdecl bump(Record *p)",
            dispatch="int __cdecl dispatch(Ops **table, void *p)",
        )
        kw = dict(addrs=a["chain"], argument=0, field="count", writes_only=True)
        assert not c.call("field_accesses", **kw, depth=1)["rows"]
        found = c.call("field_accesses", **kw, depth=2)
        assert (
            found["rows"] and len(found["rows"][0]["path"]) == 2 and found["rows"][0]["function"] == a["bump"]
        ), found
        r = c.call("propagate_types", addrs=a["dispatch"], names=True)
        assert any("Record" in x.get("ty", "") and x["votes"] == 1 for x in r["proposals"]), r
        c.types(dispatch="int __cdecl dispatch(Ops **table, Ops *p)")
        assert not c.call("propagate_types", addrs=a["dispatch"], names=True)["proposals"]


def test_secondary_receiver(build):
    with database(build("decomp_workflow", optimization="/Od"), create=True) as (c, _):
        c.exports = exports(c)
        c.declare(
            "struct Common { int count; int limit; };",
            "struct Record { int count; int limit; int extra; };",
            "struct Owner { int head; Common part; };",
            "struct Slots { int (__cdecl *get)(Common *self, int i); };",
            "struct Combo { Slots first; Slots second; };",
        )
        kw = dict(base="Combo", derived="Owner", name="OwnerSlots", receiver_offset=4)
        r = c.call("derive_vtable", **kw, preview=False)
        assert r["applied"] and [v["offset"] for v in r["slots"]] == [0, 4], r
        assert "__shifted" in r["slots"][1]["type"], r
        assert "Common" in c.call("derive_vtable", **dict(kw, name="OtherSlots"))["slots"][0]["type"]
        c.types(limit_value="int __cdecl limit_value(Record *p)")
        r = c.call(
            "narrow_parameter",
            addr=c.exports["limit_value"],
            argument=0,
            base="Common",
            parent_type="Owner",
            receiver_offset=4,
            preview=False,
        )
        assert r["applied"] and "__shifted" in r["proposed"], r


def test_missing_store(build):
    with database(build("decomp_extended"), create=True) as (c, _):
        c.exports = exports(c)
        addr = c.exports["recover_store"]
        c.declare("struct Inner { short low; short high; };", "struct Pair { Inner first; int second; };")
        assert c.call("merge_stack_locals", addr=addr, offset=0, ty="Pair", name="pair", preview=False)[
            "applied"
        ]
        plan = c.call("reconstruct_stack_store", addr=addr)
        row = plan["rows"][0]
        assert row["assignments"] == ["pair.first.low = 0x7;", "pair.first.high = 0x0;"], plan
        r = c.scan(addrs=addr, kinds="stack_offset_conflict")
        assert any(f["ea"] == row["site"] for f in r["findings"]), r
        args = dict(addr=addr, sites=[row["site"]], preview=False)
        out = c.call("reconstruct_stack_store", **args)
        assert out["applied"] and row["comment"] in c.code("recover_store"), out
        assert c.call("reconstruct_stack_store", **args)["unchanged"]
        assert c.call("undo_annotations", undo_token=out["undo_token"])["rolled_back"]
        assert row["comment"] not in c.code("recover_store")


def test_string_table(build):
    with database(build("decomp_extended"), create=True) as (c, _):
        c.exports = a = exports(c)
        c.types(call_table="int __cdecl call_table(const void *p, int count, int size)")
        addr = a["blob"]
        c.python(
            f"ea={addr}; ida_bytes.del_items(ea,0,3); ida_bytes.patch_bytes(ea,b'Hi\\x00'); assert ida_bytes.create_strlit(ea,3,0)"
        )
        r = c.scan(addrs=a["table_caller"], kinds="table_argument")
        assert any("128 bytes" in v["evidence"] for v in r["findings"]), r


def test_session_and_queries(build):
    with database(build("decomp_extended"), create=True) as (c, _):
        a = exports(c)
        addr = a["bump"]
        assert c.call("server_warmup")["ok"]
        assert c.call("analysis_step")["finished"]
        assert c.call("analysis_status")["queue_empty"]
        assert c.call("refresh_caches")["functions"] > 5
        assert c.call("list_funcs", queries=dict(count=1))[0]["data"]
        assert c.call("list_globals", queries=dict(count=1))[0]["data"]
        assert c.call("lookup_funcs", queries=addr)[0]["fn"]["name"] == "bump"
        assert not c.call("find", type="immediate", targets=1)[0].get("error")
        assert "matches" in c.call("find_regex", pattern="bump")
        assert c.call("int_convert", inputs=dict(text="0x10"))[0]["result"]["decimal"] == "16"
        assert (
            c.call("imports", offset=0, count=1)["data"]
            == c.call("imports_query", queries=dict(count=1))[0]["data"]
        )
        assert c.call("xrefs_to", addrs=addr)[0]["xrefs"]
        assert c.call("xrefs_from", addrs=addr)[0]["xrefs"]
        assert c.call("xref_query", queries=dict(addr=addr))[0]["data"]
        assert c.call("trace_data_flow", addr=addr, direction="backward")["edges"]
        assert c.call("basic_blocks", addrs=addr)[0]["blocks"][0]["start"] == addr
        assert c.call("func_tokens", addrs=addr)["tokens"][addr]
        assert c.call("func_features", addrs=addr)["functions"][0]["addr"] == addr
        assert c.call("analyze_batch", addrs=addr)[0]["decompiled"]
        row = next(r for r in c.call("transfer_features")["rows"] if r["addr"] == addr)
        guard = dict(
            addr=addr,
            input_hash=c.python("import ida_nalt;print(ida_nalt.retrieve_input_file_sha256().hex())"),
            digest=row["digest"],
        )
        assert c.call("transfer_annotations", **guard)["values"]["name"] == "bump"
        assert c.call("transfer_instruction_window", **guard)["chunks"]
        ctx = c.call("py_context", action="create")["context_id"]
        assert c.call("analysis_snapshot", context_id=ctx, action="capture", addrs=addr)["captured"]
        assert c.call("analysis_snapshot", context_id=ctx, action="compare")["changed"] == []
        c.declare("struct Record { int count; int limit; };")
        assert c.call("xrefs_to_field", queries=dict(struct="Record", field="limit"))[0]["xrefs"] == []


def test_synthetic_items(build):
    with database(build("decomp_extended"), create=True) as (c, _):
        a = exports(c)
        frame = a["recover_store"]
        local = c.call("stack_frame", addrs=frame)[0]["vars"][0]["name"]
        assert c.call("delete_stack", items=dict(addr=frame, name=local))[0]["ok"]
        assert local not in [r["name"] for r in c.call("stack_frame", addrs=frame)[0]["vars"]]
        addr = a["blob"]
        assert c.call("undefine", items=dict(addr=addr, size=2))[0]["size"] == 2
        assert c.call("put_int", items=dict(addr=addr, ty="u8", value="144"))[0]["ok"]
        assert c.python(f"print(ida_bytes.get_byte({addr}))") == "144"
        assert c.call("patch_asm", items=dict(addr=addr, asm="ret"))[0]["ok"]
        assert c.python(f"print(ida_bytes.get_byte({addr}))") == "195"
        assert c.call("define_code", items=dict(addr=addr))[0]["length"] == 1
        end = hex(int(addr, 0) + 1)
        assert c.call("define_func", items=dict(addr=addr, end=end))[0]["end"] == end
        assert c.call("lookup_funcs", queries=addr)[0]["fn"]["addr"] == addr


def test_repeat_annotations_preserve_reviews(build):
    with database(build("decomp_extended"), create=True) as (c, _):
        a = exports(c)
        addrs = [a[k] for k in ("bump", "chain", "forward", "dispatch", "read_index", "zero", "table_caller")]
        for i, addr in enumerate(addrs):
            c.python(f"assert ida_name.set_name({addr}, 'unknown_libname_{i + 1}')")
        r = c.scan(addrs=addrs, kinds="placeholder_name")
        assert len(r["findings"]) == len(addrs)
        assert len(
            c.call("review_batch", items=[dict(f, note="Synthetic") for f in r["findings"]])["reviews"]
        ) == len(addrs)
        kw = dict(
            items=[dict(addr=addr, func_comment="Notes on a synthetic fixture") for addr in addrs],
            dry_run=False,
            on_conflict="overwrite",
        )
        assert c.call("apply_annotations", **kw)["ok"]
        repeat = c.call("apply_annotations", **kw)
        assert repeat["ok"] and all(not row["changes"] for row in repeat["results"]), repeat
        assert not c.scan(addrs=addrs, kinds="placeholder_name")["findings"]


def test_management_headless(build, tmp_path, monkeypatch):
    import shutil
    import pytest
    from test_decomp_scan_gui import HEADLESS

    if not HEADLESS:
        pytest.skip("IDL and non-interactive process checks")
    from ida_multi_mcp.tools import database as db

    first = build("decomp_extended")
    second = tmp_path / "other.dll"
    shutil.copyfile(first, second)
    with database(first, create=True) as (c, path), database(second, create=True) as (d, other):
        call = c.server.server.registry.methods["tools/call"]

        def run(name, **args):
            r = call(name, args)
            assert not r["isError"], r
            return r["structuredContent"]

        assert run("refresh_tools")["refreshed"]
        assert run("get_instructions")["text"]
        assert "entries" in run("list_cached_outputs")
        assert call("get_cached_output", dict(cache_id="absent"))["isError"]
        sample = exports(c)["recover_store"]
        assert c.call("disasm", addr=sample)["asm"]["name"] == "recover_store"
        truncated = call("disasm", dict(instance_id=c.instance, addr=sample, max_output_chars=100))
        assert "TRUNCATED" in truncated["content"][0]["text"]
        entry = next(
            e
            for e in run("list_cached_outputs")["entries"]
            if e["instance_id"] == c.instance and e["tool_name"] == "disasm"
        )
        full = run("get_cached_output", cache_id=entry["cache_id"], size=entry["total_chars"])
        assert full["remaining_chars"] == 0 and "recover_store" in full["chunk"]
        assert run("list_instances")["count"] >= 2
        assert run("compare_binaries", instance_id_a=c.instance, instance_id_b=d.instance)["entrypoints"][
            "common"
        ]
        assert run("index_functions", instance_id=c.instance, background=False)["function_count"]
        assert run("index_status", instance_id=c.instance)["indexed"]
        addr = exports(c)["bump"]
        assert run("similar_functions", instance_id=c.instance, func=addr)["gallery_size"]
        score = run(
            "compare_functions",
            a=dict(instance_id=c.instance, func=addr),
            b=dict(instance_id=d.instance, func=addr),
        )
        assert score["score"] > 0.95
        assert call("instance_register", {})["isError"]
        assert call("ida_close", dict(instance_id=c.instance, expected_path=str(path)))["isError"]
        monkeypatch.setattr(db, "_open", lambda *a: pytest.fail("Unexpected attempt to open a GUI"))
        assert call("gui_open", dict(path="invalid"))["isError"]
        snapshot = tmp_path / "проверка.i64"
        assert c.call("idb_save", path=str(snapshot))["ok"]
        version = c.call("server_health")["ida_version"]
        assert db._executable(version, False).stem == "idat"
        report = c.call("idb_verify", path=str(snapshot), version=version)
        assert (
            report["compared"] and report["ok"] and report["functions"] > 0 and report["version"] == version
        ), report
        iid = run("idalib_open", input_path=str(snapshot))["instance_id"]
        try:
            assert run("idalib_list")["count"] >= 1
            assert iid in str(run("idalib_status", instance_id=iid))
        finally:
            assert run("idalib_close", instance_id=iid)["ok"]
