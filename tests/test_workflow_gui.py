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
