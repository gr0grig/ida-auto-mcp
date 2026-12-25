"""Live workflow regression tests. Every test owns a disposable database."""
import shutil

from test_gui_exit import gui, build, pytestmark
from test_recovery_tools_gui import exports


def test_sequential_library(build, tmp_path, monkeypatch):
    monkeypatch.setenv("IDA_AUTO_MCP_LIBRARY_DIR", str(tmp_path / "libraries"))
    first = build("decomp_callsite")
    other = tmp_path / "second.dll"
    shutil.copyfile(first, other)
    with gui(first, create=True) as (c, path):
        addr = exports(c)["one_value"]
        args = dict(addrs=addr, library="sample")
        assert c.call("apply_annotations", items=[dict(addr=addr, name="read_record",
                      signature="int __cdecl read_record(int index)")], dry_run=False, on_conflict="overwrite")["ok"]
        assert c.call("name_library", action="export", **args)["exported"] == 1
    with gui(other, create=True) as (c, path):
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
    with gui(build("decomp_callsite"), create=True) as (c, path):
        addr = exports(c)["one_value"]
        c.python(f"assert ida_name.set_name({addr}, 'unknown_libname_7')")
        page = c.call("recovery_stats", whole=True, count=3, examples=4)
        assert page["complete"] and len(page["coverage"]) == 3 and page["pages"] > 3, page
        functions, data, code = page["coverage"]
        assert functions["functions_total"] == functions["functions_scanned"]
        assert data["data_items_scanned"] and code["code_spans_scanned"]
        row, = c.scan(addrs=addr, kinds="placeholder_name")["findings"]
        decision = c.call("review_batch", items=[dict(row, note="Reviewed example")])["reviews"][0]
        c.edit("set_type", edits={"kind":"function","addr":addr,"signature":"int __cdecl sample(int test)"})
        reopened, = c.scan(addrs=addr, kinds="placeholder_name")["findings"]
        assert reopened["review_state"] == "reopened"
        confirmed = c.call("review_batch", reconfirm=[decision["review_id"]])
        assert confirmed["reviews"][0]["note"] == "Reviewed example"
        assert not c.scan(addrs=addr, kinds="placeholder_name")["findings"]


def test_guarded_file_edits(build, monkeypatch, tmp_path):
    import json
    monkeypatch.setenv("IDA_AUTO_MCP_SCRIPT_DIR", str(tmp_path))
    with gui(build("decomp_callsite"), create=True) as (c, path):
        symbols = exports(c)
        addr = symbols["one_value"]
        old = c.python(f"print(ida_name.get_ea_name({addr}))")
        item = dict(addr=addr, name="checked_name", func_comment="note")
        (tmp_path/"edit.json").write_text(json.dumps([item]), encoding="utf-8")
        args = dict(on_conflict="overwrite", undo_on_error=True, dry_run=False)
        out = c.call("apply_annotations", input_file="edit.json", **args)
        assert out["ok"] and out["undo_token"], out
        assert c.python(f"print(ida_funcs.get_func_cmt(ida_funcs.get_func({addr}),False))") == "note"
        assert c.call("undo_annotations", undo_token=out["undo_token"])["rolled_back"]
        assert c.python(f"print(ida_name.get_ea_name({addr}))") == old
        failed = c.call("apply_annotations", items=[item,dict(item, addr="0")], **args)
        assert failed["rolled_back"], failed
        assert c.python(f"print(ida_name.get_ea_name({addr}))") == old
        rows = c.call("rename", batch={"func":[dict(addr=addr,name="fixture"),dict(addr=symbols["raw_value"],name="fixture")]},
                      suffix_conflicts=True)["func"]
        assert rows[1]["name"] == "fixture_2" and rows[1]["ok"]
        code = ("class Uses(ida_hexrays.ctree_visitor_t):\n"
                " def visit_expr(self, e):\n  return 0\n"
                "print(Uses(ida_hexrays.CV_FAST).apply_to(ida_hexrays.decompile(" + addr + ").body,None))")
        assert c.python(code) == "0"


def test_selections_and_tables(build, tmp_path):
    with gui(build("decomp_callsite"), create=True) as (c, path):
        symbols = exports(c)
        caller = symbols["separate_caller"]
        selected = c.call("select_functions", roots=[caller], depth=1)
        assert not selected["truncated"] and len(selected["addrs"]) == 2, selected
        output = tmp_path / "out"
        info = c.call("decompile_to_file", addrs=[caller], depth=1, output_dir=str(output),
                      allow_outside_cwd=True, compact=True)
        assert info["success"] == 2 and len(list(output.glob("*.c"))) == 2
        args = dict(start="0x50000000", end="0x50001000")
        c.call("segments", action="create", name="fixture_data", preview=False, **args)
        c.python(f"for n in range(3):\n p=0x50000000+n*4\n ida_bytes.patch_dword(p, {caller})\n assert ida_bytes.create_dword(p,4)\n ida_bytes.patch_dword(0x50000040+n*8,3)\n ida_bytes.patch_dword(0x50000044+n*8,0x50000080)\nida_bytes.patch_bytes(0x50000080,b'abc')")
        assert c.call("data_items", count=2, **args)["next_start"] == "0x50000008"
        assert c.call("find_tables", max_bytes=4, **args)["tables"][0]["count"] == 3
        assert c.call("find_tables", layout="length_ptr", **args)["tables"][0]["addr"] == "0x50000040"


def test_struct_and_header(build):
    with gui(build("decomp_callsite"), create=True) as (c, path):
        symbols = exports(c)
        args = dict(name="FixtureSparse", fields=[dict(name="tag", offset=0, ty="char"),
                    dict(name="ptr", offset=5, ty="int *")], size=20)
        assert not c.call("build_struct", **args)["applied"]
        assert c.call("build_struct", preview=False, **args)["applied"]
        assert c.python("f=ida_typeinf.tinfo_t(); assert f.get_named_type(None,'FixtureSparse'); print(f.get_size(), f.get_udm('ptr')[1].offset)") == "20 40"
        prototype = "int __cdecl one_value(int count);"
        report = c.call("apply_header", header=prototype+"\ninvalid_decl;", preview=False, overwrite=True)
        assert report["results"][0]["changes"][0]["status"] == "applied", report
        assert report["results"][1]["error"] and report["results"][1]["line"] == 2
        report = c.call("apply_import_prototypes", items=[dict(addr=symbols["active_kernel"],signature=prototype)],
                        preview=False, overwrite=True)
        assert report["results"][0]["status"] == "applied", report


def test_apply_switch(build):
    with gui(build("decomp_switch_labels", optimization="/Od"), create=True) as (c, path):
        addr = exports(c)["integer_codes"]
        c.declare("enum SelectedCases { ExampleCase=65, CaseB=66 };")
        site = c.python(f"cf=ida_hexrays.decompile({addr}); cf.get_pseudocode()\nprint(hex(next(i.ea for i in cf.treeitems if i.op==ida_hexrays.cit_switch)))")
        args = dict(addr=site,enum_name="SelectedCases")
        before = c.call("preview_switch_enum", **args)
        assert "ExampleCase" not in c.call("decompile",addr=addr)["code"]
        assert c.call("apply_switch_enum", **args)["cases"] == before["cases"]
        assert "ExampleCase" in c.call("decompile",addr=addr)["code"]


def test_fields_and_propagation(build):
    with gui(build("decomp_workflow", optimization="/Od"), create=True) as (c, path):
        c.exports = s = exports(c)
        c.declare("struct Record { int count; int limit; };")
        c.types(writer="int __cdecl writer(Record *p, int value)", limit_value="int __cdecl limit_value(Record *record)")
        accesses = c.call("field_accesses", addrs=s["writer"], struct="Record", argument=0, writes_only=True)
        assert any(row["field"] == "count" and row["value"] == "value" for row in accesses["rows"]), accesses
        assert c.call("call_arguments", addr=s["limit_value"], arg_index=0)["groups"]
        info = c.call("propagate_types", addrs=s["reader"], names=True)
        assert info["proposals"], info
        changed = c.call("propagate_types", addrs=s["reader"], preview=False, names=True)
        assert changed["proposals"][0]["result"]["ok"], changed
        suggestions = c.call("auto_rename_locals", addrs=[s["reader"],s["indexed"]])
        assert suggestions["suggestions"], suggestions
        applied = c.call("auto_rename_locals", addrs=[s["reader"],s["indexed"]], preview=False)
        assert all(r["ok"] for r in applied["results"]), applied
