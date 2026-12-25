"""Synthetic recovery regression cases in isolated IDA processes."""

# ruff: noqa: F401, F811
from test_gui_exit import gui, build, pytestmark
from test_recovery_tools_gui import exports


def test_checkpoint(build):
    with gui(build("decomp_callsite"), create=True) as (c, _):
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
    with gui(build("decomp_workflow", optimization="/Od"), create=True) as (c, _):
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
    with gui(binary, create=True) as (c, _):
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
    with gui(other, create=True) as (c, _):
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
