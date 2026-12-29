"""Live workflow regression tests. Every test owns a disposable database."""

# ruff: noqa: F401, F811  (shared pytest fixtures)
import shutil

from test_gui_exit import database, build, pytestmark
from test_recovery_tools_gui import exports


def test_sequential_library(build, tmp_path, monkeypatch):
    monkeypatch.setenv("IDA_AUTO_MCP_LIBRARY_DIR", str(tmp_path / "libraries"))
    first = build("decomp_callsite")
    other = tmp_path / "second.dll"
    shutil.copyfile(first, other)
    with database(first, create=True) as (c, path):
        addr = exports(c)["one_value"]
        args = dict(addrs=addr, library="sample")
        assert c.call(
            "apply_annotations",
            items=[dict(addr=addr, name="read_record", signature="int __cdecl read_record(int index)")],
            dry_run=False,
            on_conflict="overwrite",
        )["ok"]
        assert c.call("name_library", action="export", **args)["exported"] == 1
    with database(other, create=True) as (c, path):
        c.python(f"assert ida_name.set_name({addr}, 'unknown_libname_3')")
        preview = c.call("name_library", action="preview", **args)
        assert preview["candidates"][0]["item"]["name"] == "read_record"
        assert c.python(f"print(ida_name.get_ea_name({addr}))") == "unknown_libname_3"
        applied = c.call("name_library", action="import", token=preview["token"], **args)
        assert applied["candidates"][0]["result"]["ok"], applied
        assert c.python(f"print(ida_name.get_ea_name({addr}))") == "read_record"
        assert "index" in c.python(f"print(idc.get_type({addr}))")
        assert not c.call("name_library", action="preview", **args)["candidates"]


def test_stats_and_reconfirm(build):
    with database(build("decomp_callsite"), create=True) as (c, path):
        addr = exports(c)["one_value"]
        c.python(f"assert ida_name.set_name({addr}, 'unknown_libname_7')")
        page = c.call("recovery_stats", whole=True, count=3, examples=4)
        assert page["complete"] and len(page["coverage"]) == 7 and page["pages"] > 3, page
        functions, data, code, audit, data_audit, hidden, pointers = page["coverage"]
        assert pointers["kinds"]=="raw_code_pointer" and pointers["code_spans_scanned"]
        assert [x["kinds"] for x in (audit, data_audit, hidden)] == ["audit", "data_audit", "hidden_function"]
        assert audit["functions_scanned"] and data_audit["data_items_scanned"] and hidden["code_spans_scanned"]
        assert len(c.call("recovery_stats", whole=True, extended=False)["coverage"]) == 3
        assert functions["functions_total"] == functions["functions_scanned"]
        assert not page["errors"], page
        for kind in ("function_name", "argument_name", "local_name", "function_prototype"):
            assert functions["counts"][kind] > 0 and functions["examples"][kind], functions
        assert data["counts"]["global_name"] and audit["counts"]["placeholder_name"]
        assert data["data_items_scanned"] and code["code_spans_scanned"]
        (row,) = c.scan(addrs=addr, kinds="placeholder_name")["findings"]
        decision = c.call("review_batch", items=[dict(row, note="Reviewed example")])["reviews"][0]
        c.edit(
            "set_type", edits={"kind": "function", "addr": addr, "signature": "int __cdecl sample(int test)"}
        )
        (reopened,) = c.scan(addrs=addr, kinds="placeholder_name")["findings"]
        assert reopened["review_state"] == "reopened"
        confirmed = c.call("review_batch", reconfirm=[decision["review_id"]], verbose=True)
        assert confirmed["reviews"][0]["note"] == "Reviewed example"
        assert not c.scan(addrs=addr, kinds="placeholder_name")["findings"]


def test_guarded_file_edits(build, monkeypatch, tmp_path):
    import json

    monkeypatch.setenv("IDA_AUTO_MCP_SCRIPT_DIR", str(tmp_path))
    with database(build("decomp_callsite"), create=True) as (c, path):
        symbols = exports(c)
        addr = symbols["one_value"]
        old = c.python(f"print(ida_name.get_ea_name({addr}))")
        item = dict(addr=addr, name="checked_name", func_comment="note")
        (tmp_path / "edit.json").write_text(json.dumps([item]), encoding="utf-8")
        args = dict(on_conflict="overwrite", undo_on_error=True, dry_run=False)
        out = c.call("apply_annotations", input_file="edit.json", **args)
        assert out["ok"] and out["undo_token"], out
        assert c.python(f"print(ida_funcs.get_func_cmt(ida_funcs.get_func({addr}),False))") == "note"
        assert c.call("undo_annotations", undo_token=out["undo_token"])["rolled_back"]
        assert c.python(f"print(ida_name.get_ea_name({addr}))") == old
        failed = c.call("apply_annotations", items=[item, dict(item, addr="0")], **args)
        assert failed["rolled_back"], failed
        assert c.python(f"print(ida_name.get_ea_name({addr}))") == old
        rows = c.call(
            "rename",
            batch={
                "func": [dict(addr=addr, name="fixture"), dict(addr=symbols["raw_value"], name="fixture")]
            },
            suffix_conflicts=True,
        )["func"]
        assert rows[1]["name"] == "fixture_2" and rows[1]["ok"]
        code = (
            "class Uses(ida_hexrays.ctree_visitor_t):\n"
            " def visit_expr(self, e):\n  return 0\n"
            "print(Uses(ida_hexrays.CV_FAST).apply_to(ida_hexrays.decompile(" + addr + ").body,None))"
        )
        assert c.python(code) == "0"


def test_selections_and_tables(build, tmp_path):
    with database(build("decomp_callsite"), create=True) as (c, path):
        symbols = exports(c)
        caller = symbols["separate_caller"]
        selected = c.call("select_functions", roots=[caller], depth=1)
        assert not selected["truncated"] and len(selected["addrs"]) == 2, selected
        output = tmp_path / "out"
        info = c.call(
            "decompile_to_file",
            addrs=[caller],
            depth=1,
            output_dir=str(output),
            allow_outside_cwd=True,
            compact=True,
        )
        assert info["success"] == 2 and len(list(output.glob("*.c"))) == 2
        args = dict(start="0x50000000", end="0x50001000")
        c.call("segments", action="create", name="fixture_data", preview=False, **args)
        c.python(
            f"for n in range(3):\n p=0x50000000+n*4\n ida_bytes.patch_dword(p, {caller})\n assert ida_bytes.create_dword(p,4)\n ida_bytes.patch_dword(0x50000040+n*8,3)\n ida_bytes.patch_dword(0x50000044+n*8,0x50000080)\nida_bytes.patch_bytes(0x50000080,b'abc')"
        )
        assert c.call("data_items", count=2, **args)["next_start"] == "0x50000008"
        assert c.call("find_tables", max_bytes=4, **args)["tables"][0]["count"] == 3
        assert c.call("find_tables", layout="length_ptr", **args)["tables"][0]["addr"] == "0x50000040"


def test_struct_and_header(build):
    with database(build("decomp_callsite"), create=True) as (c, path):
        symbols = exports(c)
        args = dict(
            name="FixtureSparse",
            fields=[dict(name="tag", offset=0, ty="char"), dict(name="ptr", offset=5, ty="int *")],
            size=20,
        )
        assert not c.call("build_struct", **args)["applied"]
        assert c.call("build_struct", preview=False, **args)["applied"]
        assert (
            c.python(
                "f=ida_typeinf.tinfo_t(); assert f.get_named_type(None,'FixtureSparse'); print(f.get_size(), f.get_udm('ptr')[1].offset)"
            )
            == "20 40"
        )
        prototype = "int __cdecl one_value(int count);"
        report = c.call("apply_header", header=prototype + "\ninvalid_decl;", preview=False, overwrite=True)
        assert report["results"][0]["changes"][0]["status"] == "applied", report
        assert report["results"][1]["error"] and report["results"][1]["line"] == 2
        report = c.call(
            "apply_import_prototypes",
            items=[dict(addr=symbols["active_kernel"], signature=prototype)],
            preview=False,
            overwrite=True,
        )
        assert report["results"][0]["status"] == "applied", report


def test_apply_switch(build):
    with database(build("decomp_switch_labels", optimization="/Od"), create=True) as (c, path):
        addr = exports(c)["integer_codes"]
        c.declare("enum SelectedCases { ExampleCase=65, CaseB=66 };")
        site = c.python(
            f"cf=ida_hexrays.decompile({addr}); cf.get_pseudocode()\nprint(hex(next(i.ea for i in cf.treeitems if i.op==ida_hexrays.cit_switch)))"
        )
        args = dict(addr=site, enum_name="SelectedCases")
        before = c.call("preview_switch_enum", **args)
        assert "ExampleCase" not in c.call("decompile", addr=addr)["code"]
        assert c.call("apply_switch_enum", **args)["cases"] == before["cases"]
        assert "ExampleCase" in c.call("decompile", addr=addr)["code"]


def test_fields_and_propagation(build):
    with database(build("decomp_workflow", optimization="/Od"), create=True) as (c, path):
        c.exports = s = exports(c)
        c.declare("struct Record { int count; int limit; };")
        c.types(
            writer="int __cdecl writer(Record *p, int value)",
            limit_value="int __cdecl limit_value(Record *record)",
        )
        accesses = c.call("field_accesses", addrs=s["writer"], struct="Record", argument=0, writes_only=True)
        assert any(row["field"] == "count" and row["value"] == "value" for row in accesses["rows"]), accesses
        assert c.call("call_arguments", addr=s["limit_value"], arg_index=0)["groups"]
        info = c.call("propagate_types", addrs=s["reader"], names=True)
        assert info["proposals"], info
        changed = c.call("propagate_types", addrs=s["reader"], preview=False, names=True)
        assert changed["proposals"][0]["result"]["ok"], changed
        suggestions = c.call("auto_rename_locals", addrs=[s["reader"], s["indexed"]])
        assert suggestions["suggestions"], suggestions
        applied = c.call("auto_rename_locals", addrs=[s["reader"], s["indexed"]], preview=False)
        assert all(r["ok"] for r in applied["results"]), applied


def test_merge_frame_and_restore(build):
    with database(build("decomp_stack_lifetimes"), create=True) as (c, path):
        addr = exports(c)["reused"]
        args = dict(addr=addr, offset=0, name="record", ty="int[2]")
        rows = c.call("list_locals", addr=addr)["locals"]
        slot = next(v for v in rows if v["local_id"].endswith(":s4"))
        c.edit("set_type", edits=dict(addr=addr, kind="local", local_id=slot["local_id"], ty="unsigned int"))
        plan = c.call("merge_stack_locals", **args)
        assert plan["saved_overrides"] and len(plan["before"]) == 2, plan
        merged = c.call("merge_stack_locals", **args, preview=False, clear_saved=True)
        assert merged["applied"] and merged["local"]["width"] == 8, merged
        assert c.call("undo_annotations", undo_token=merged["undo_token"])["rolled_back"]
        assert len(c.call("merge_stack_locals", **args)["before"]) == 2
        reg = next(v for v in rows if ":r" in v["local_id"])
        old = c.call("list_locals", addr=addr)
        trial = c.call("split_register_local", addr=addr, local=reg["local_id"], at=addr)
        assert not trial["ok"] and old == c.call("list_locals", addr=addr)


def test_derived_table_and_preserve(build):
    with database(build("decomp_workflow", optimization="/Od"), create=True) as (c, path):
        s = exports(c)
        c.declare(
            "struct Base { int tag; };",
            "struct Child { int tag; int extra; };",
            "struct BaseSlots { int (__cdecl *get)(Base *self, int i); };",
        )
        out = c.call("derive_vtable", base="BaseSlots", derived="Child", name="ChildSlots", preview=False)
        assert "Child" in out["slots"][0]["type"]
        addr = s["reader"]
        v = next(r for r in c.call("list_locals", addr=addr)["locals"] if not r["argument"] and r["name"])
        changed = c.call(
            "rename", batch={"local": dict(func_addr=addr, old=v["local_id"], new="savedResult")}
        )
        assert changed["local"][0]["ok"]
        (row,) = c.call(
            "set_type",
            edits=dict(
                kind="function",
                addr=s["limit_value"],
                preserve_locals=True,
                signature="int __cdecl target(Base *obj)",
                caller_limit=2,
            ),
        )
        assert row["ok"] and any(r["expected"] == "savedResult" for r in row["preserved_locals"]), row
        assert "savedResult" in c.call("decompile", addr=addr)["code"]


def test_reregister(build):
    from test_decomp_scan_gui import HEADLESS
    if HEADLESS:
        import pytest
        pytest.skip("GUI listener registration only")
    from ida_auto_mcp.registry import InstanceRegistry

    with database(build("decomp_callsite"), create=True) as (c, path):
        reg = InstanceRegistry()
        info = reg.get_instance(c.instance)
        register = c.server.server.registry.methods["tools/call"]
        args = {k: info[k] for k in ("pid", "port")}
        res = register("instance_register", args)
        assert res["structuredContent"]["reused"], res
        reg.unregister(c.instance)
        res = register("instance_register", args)
        assert res["structuredContent"]["instance_id"] == c.instance, res
        assert not res["structuredContent"]["reused"]


def test_reconnect_worker(build):
    import os
    import pytest
    from ida_auto_mcp.idalib_manager import IdalibManager
    from ida_auto_mcp.registry import InstanceRegistry

    if not os.getenv("IDA_HEADLESS"):
        pytest.skip("needs idalib")
    import json
    import subprocess
    import sys

    child = (
        "import json,sys; from ida_auto_mcp.idalib_manager import IdalibManager; "
        "from ida_auto_mcp.registry import InstanceRegistry; "
        "m=IdalibManager(InstanceRegistry()); "
        "print(json.dumps(m.spawn_session(sys.argv[1],persistent=True)))"
    )
    output = subprocess.check_output(
        [sys.executable, "-c", child, str(build("decomp_callsite"))],
        timeout=100,
        text=True,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    result = json.loads(output.splitlines()[-1])
    assert "instance_id" in result, result
    iid = result["instance_id"]
    second = IdalibManager(InstanceRegistry())
    try:
        assert second.get_status(iid)["alive"]
        assert any(row["instance_id"] == iid for row in second.list_sessions())
    finally:
        closed = second.close_session(iid)
        assert closed.get("ok"), closed
    assert second.registry.get_instance(iid) is None


def test_switch_metadata(build):
    import json

    with database(build("decomp_workflow", optimization="/Od"), create=True) as (c, path):
        funcs = exports(c)
        args = json.loads(
            c.python(
                f"import ida_nalt,json\ne=next(e for e in idautils.FuncItems({funcs['dispatch_id']}) if ida_nalt.get_switch_info(e));s=ida_nalt.get_switch_info(e)\nprint(json.dumps(dict(addr=hex(e),jumps=hex(s.jumps),count=s.ncases,start=hex(s.startea),default=hex(s.defjump),width=s.get_jtable_element_size())))"
            )
        )
        original = c.call("set_switch", **args)
        assert original["count"] == 10
        # A partial table omits two real destinations. Reject it before undo
        # creation, even when the caller explicitly requests replacement.
        short = dict(args, count=1)
        for preview in (True, False):
            mismatch = c.call("set_switch", **short, preview=preview, replace=True)
            assert not mismatch["applied"] and mismatch["blocked"]
            assert mismatch["removed_count"] == 2 and mismatch["added_count"] == 0
            assert set(mismatch["removed_targets"]) == set(original["targets"][1:3])
            assert mismatch["added_targets"] == []
            assert "undo_token" not in mismatch and "rolled_back" not in mismatch
            assert c.call("set_switch", **args) == original
        assert "blocked" not in original
        result = c.call("set_switch", **args, preview=False, replace=True)
        assert result["applied"] and result["rendered_cases"] == 10, result
        data = c.python("print(hex(idc.get_name_ea_simple('order')))")
        args.update(indices=data, targets=3)
        indexed = c.call("set_switch", **args)
        assert indexed["indexed"] and indexed["targets"] == result["targets"][:3], indexed
        result = c.call("set_switch", **args, preview=False, replace=True)
        assert result["applied"], str(result)


def test_constants(build):
    with database(build("decomp_workflow", optimization="/Od"), create=True) as (c, path):
        addr = exports(c)["flip"]
        c.declare("enum Samples { LetterA=65, Answer=700, Other=933 };")
        args = dict(addrs=addr, enum_name="Samples")
        rows = c.call("apply_constants", **args)["results"]
        assert rows and all(r.get("ok") for r in rows), rows
        row = next(r for r in rows if r["member"] == "LetterA")
        site = dict(addr=row["addr"], operand=row["operand"])
        assert c.call("set_pseudocode_constant", **site, character=True, action="apply")["changed"]
        result = c.call("apply_constants", **args, preview=False)
        assert any(r.get("skipped") for r in result["results"])
        assert any(r.get("changed") for r in result["results"]), result


def test_parser_and_vtable_guard(build):
    with database(build("decomp_workflow", optimization="/Od"), create=True) as (c, path):
        c.declare("struct Protected { int tag; };", "struct Protected_vtbl { void (*call)(void); };")
        (row,) = c.call("declare_type", decls="struct __cppobj Protected { int changed; };")
        assert "Protected" in row["error"] and "replace_cppobj" in row["error"]
        (row,) = c.call(
            "declare_type", decls="typedef int ValidInput;\nstruct BrokenInput { MissingType value; };"
        )
        assert row["suspect_declarations"][0]["line"] == 2, row


def test_pe_metadata(build):
    with database(build("decomp_workflow", "x64", optimization="/Od"), create=True) as (c, path):
        page = c.call("pe_metadata", count=1)
        assert page["rows"][0]["coverage"] == "entry" and page["next_start"], str(page)
        second = c.call("pe_metadata", start=page["next_start"])
        assert second["rows"][0]["addr"] == page["next_start"]
        # 9.5 can already have loader-assigned labels. Remove one in this fixture only.
        first = page["rows"][0]["addr"]
        c.python(f"assert ida_name.set_name({first}, '', ida_name.SN_NOWARN)")
        changed = c.call("pe_metadata", preview=False, materialize=True)
        assert changed["applied"], str(changed)[:650]
        assert "$pdata$" in c.python(f"print(ida_name.get_ea_name({first}))")
        assert c.call("undo_annotations", undo_token=changed["undo_token"])["rolled_back"]
        assert c.call("pe_metadata", directory="exports")["rows"][0]["names"] >= 5


def test_record_definition(build):
    with database(build("decomp_workflow", optimization="/Od"), create=True) as (c, path):
        addr = c.python("print(hex(idc.get_name_ea_simple('order')))")
        c.declare("struct Duo { unsigned char a,b; };")
        args = dict(addr=addr, ty="Duo", count=5)
        row = c.call("define_records", **args)
        assert row["size"] == 10 and not row["blockers"], row
        result = c.call("define_records", **args, preview=False)
        assert result["applied"], str(result)
        assert c.python(f"print(ida_bytes.get_item_size({addr}))") == "10"


def test_parser_tables_and_embedded_image(build):
    import struct

    with database(build("decomp_workflow", optimization="/Od"), create=True) as (c, path):
        addr = int(c.python("print(idc.get_name_ea_simple('fixture_data'))"))

        def install(data):
            c.python(f"ida_bytes.patch_bytes({addr},{data!r})")

        buf = bytearray(256)
        buf[65] = 1
        tables = {"ec": dict(addr=hex(addr), count=256)}
        for name, vec in dict(
            base=[0, 0, 2],
            nxt=[0, 2, 0, 0],
            chk=[1, 1, 2, 2],
            accept=[0, 0, 5],
            translate=[0, 2, 7],
            r1=[0, 1],
            r2=[0, 2],
            **{"def": [0, 0, 0]},
        ).items():
            tables[name] = dict(addr=hex(addr + len(buf)), width=2, count=len(vec))
            buf.extend(struct.pack("<" + "H" * len(vec), *vec))
        install(bytes(buf))
        res = c.call("parser_tables", tables=tables, tokens={"5": 42})
        assert res["rows"][0]["example"] == "A" and res["rows"][0]["token"] == 42
        assert c.call("parser_tables", tables=tables, kind="bison")["rows"][-1]["length"] == 2
        data = bytearray(256)
        struct.pack_into("<8I", data, 0, 0xFEEDFACF, 0x1000007, 3, 2, 2, 96, 0, 0)
        struct.pack_into("<II16s4Q4I", data, 32, 25, 72, b"__TEXT", 0x1000, 256, 0, 256, 7, 5, 0, 0)
        struct.pack_into("<6I", data, 104, 2, 24, 128, 1, 144, 16)
        struct.pack_into("<IBBHQ", data, 128, 1, 15, 1, 0, 0x10C0)
        data[145:149] = b"_run"
        install(bytes(data))
        args = dict(start=hex(addr), end=hex(addr + 256))
        result = c.call("embedded_images", **args)
        assert result["rows"][0]["addr"] == hex(addr + 192) and result["rows"][0]["symbol"] == "_run"
        assert not result["rows"][0]["eligible"]
        assert not c.call("embedded_images", start=hex(addr), end=hex(addr + 160))["images"]


def test_machine_evidence(build):
    with database(build("decomp_workflow", optimization="/Od"), create=True) as (c, path):
        c.exports = s = exports(c)
        c.types(no_result="int __cdecl no_result(void)")
        names = ["via_base", "via_field", "no_result", "reader"]
        addrs = [s[n] for n in names]
        rows = c.call("register_evidence", addrs=addrs)["rows"]
        by_addr = {int(r["addr"], 0): r for r in rows}
        base, field, missing, reader = [by_addr[int(addr, 0)] for addr in addrs]
        assert base["image_offsets"] and not field["image_offsets"], str(rows)[:900]
        assert missing["unassigned_returns"] and missing["consumer"], missing
        assert reader["calls"] and not reader["leaf_complete"]
        result = c.scan(addrs=addrs, kinds="audit")
        rvas = [r for r in result["findings"] if r["rule"] == "image_base_offset"]
        assert {int(r["function"], 0) for r in rvas} == {int(s["via_base"], 0)}, rvas
        assert any(
            r["rule"] == "unused_return" and "Direct caller" in r["evidence"] for r in result["findings"]
        )
        item = base["image_offsets"][0]
        if not item["formatted"]:
            row = c.call("register_evidence", addrs=s["via_base"], sites=[item["addr"]], offsets="preview")[
                "rows"
            ][0]
            assert "result" in row["image_offsets"][0], row


def test_narrow_and_stores(build):
    with database(build("decomp_workflow", optimization="/Od"), create=True) as (c, path):
        c.exports = s = exports(c)
        c.declare(
            "struct Record { int count; int limit; int extra; };",
            "struct Common { int count; int limit; };",
            "struct TooSmall { int count; };",
        )
        c.types(limit_value="int __cdecl limit_value(Record *p)")
        args = dict(addr=s["limit_value"], argument=0)
        assert c.call("narrow_parameter", **args, base="TooSmall")["rejected"]
        result = c.call("narrow_parameter", **args, base="Common", preview=False)
        assert result["applied"] and result["uses"][0]["base_member"] == "limit", str(result)
        row = c.call("constant_stores", addrs=s["write_marker"])["rows"][0]
        assert row["data"] == "90909090"
        if __import__("os").environ.get("IDA_TEST_CAPSTONE") == "1":
            decoded = c.call("constant_stores", addrs=s["write_marker"], decode=True)
            assert decoded["rows"][0]["instructions"] == ["nop"] * 4


def test_method_and_selector(build):
    with database(build("decomp_workflow", optimization="/Od"), create=True) as (c, path):
        c.exports = s = exports(c)
        c.declare(
            "struct Table { int (__cdecl *callback)(int arg); };",
            "typedef int (__cdecl *Command)(int code, int value);",
        )
        c.types(
            indirect_use="int __cdecl indirect_use(Table *ops, int i)",
            tagged_dispatch="int __cdecl tagged_dispatch(int code,int v)",
        )
        for args in [
            dict(addrs=s["indirect_use"]),
            dict(addrs=s["pass_tag"], callee=s["tagged_dispatch"], by_value={"1234": "Command"}),
        ]:
            preview = c.call("apply_call_types", **args)
            assert preview["evidence"] and preview["results"][0]["ok"], str(preview)
            res = c.call("apply_call_types", preview=False, **args)
            assert res["results"][0]["ok"], str(res)


def test_guarded_propagation(build):
    with database(build("decomp_workflow", optimization="/Od"), create=True) as (c, path):
        c.exports = s = exports(c)
        c.declare("struct Record { int count; int limit; };")
        c.types(limit_value="int __cdecl limit_value(Record *record)")
        result = c.call("propagate_types", addrs=[s["upstream"], s["reader"]], preview=False, rounds=5)
        assert result["applied"] and result["stable"], str(result)
        assert "Record" in c.call("decompile", addr=s["upstream"])["code"], str(result)
        assert c.call("undo_annotations", undo_token=result["undo_token"])["rolled_back"]


def test_flag_types(build):
    with database(build("decomp_workflow", optimization="/Od"), create=True) as (c, path):
        c.exports = s = exports(c)
        c.declare("enum Modes { Slow=1, Fast=64 };")
        c.types(masked_flags="int __cdecl masked_flags(Modes k)")
        args = dict(addrs=s["masked_flags"], bitwise=True)
        result = c.call("apply_constants", **args)
        assert result["total"] == 1 and result["results"][0]["member"] == "Fast", str(result)
        (row,) = c.call(
            "set_type",
            edits=dict(
                kind="function", addr=s["no_result"], signature="void __spoils<ecx> __cdecl no_result(void)"
            ),
        )
        assert "__spoils<ecx>" in row["stored_signature"]


def test_external_records(build):
    with database(build("decomp_workflow", optimization="/Od"), create=True) as (c, path):
        c.declare("struct Entry { int tag; int index; };")
        addr = "0x50000000"
        c.call(
            "segments",
            action="create",
            start=addr,
            end="0x50001000",
            segment_class="XTRN",
            name="fixture_external",
            preview=False,
        )
        c.python(f"import ida_segment\nassert ida_segment.getseg({addr}).type == ida_segment.SEG_XTRN")
        edited = c.call("define_records", addr=addr, ty="Entry", count=4, preview=False)
        assert edited["applied"], edited
        c.python(f"assert ida_bytes.get_item_size({addr}) == 32")
        assert c.call("undo_annotations", undo_token=edited["undo_token"])["rolled_back"]
        c.python(f"assert ida_bytes.get_item_size({addr}) == 1")


def test_narrow_virtual_receiver(build):
    with database(build("decomp_workflow", optimization="/Od"), create=True) as (c, path):
        c.exports = s = exports(c)
        c.declare(
            "struct Owner; struct BaseObject; struct BadBase;",
            "struct DerivedMethods { int (__cdecl *get)(Owner *, int); };",
            "struct BaseMethods { int (__cdecl *read)(BaseObject *, int); };",
            "struct WrongMethods { int (__cdecl *read)(BadBase *, float); };",
            "struct Owner { DerivedMethods *methods; int state; };",
            "struct BaseObject { BaseMethods *methods; };",
            "struct BadBase { WrongMethods *methods; };",
        )
        c.types(use_method="int __cdecl use_method(Owner *p, int i)")
        args = dict(addr=s["use_method"], argument=0)
        assert c.call("narrow_parameter", **args, base="BadBase")["rejected"]
        result = c.call("narrow_parameter", **args, base="BaseObject", preview=False)
        assert result["applied"] and result["uses"][0]["base_method"] == "read", str(result)
        assert "->read(" in c.call("decompile", addr=s["use_method"])["code"]
