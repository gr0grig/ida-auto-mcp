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
        assert not c.scan(addrs=a, kinds="calling_convention")["errors"]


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
