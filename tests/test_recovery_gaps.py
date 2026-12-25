"""Headless regressions from the second recovery audit."""

# ruff: noqa: F401, F811
import re
import pytest
from test_original_cases import assemble, database, exports, build, sample, pytestmark


def test_22_duplicate_across_pages(build, tmp_path, monkeypatch):
    monkeypatch.setenv("IDA_AUTO_MCP_LIBRARY_DIR", str(tmp_path / "lib"))
    with sample(build, "x86", "scenarios") as c:
        a = c.exports
        s, t = a["action_10"], a["action_11"]
        kw = dict(library="demo")
        assert c.call("name_library", action="export", addrs=s, **kw)["exported"] == 1
        c.python(
            f"import ida_name as nm, ida_funcs as f\ns,t={s},{t}\nsize=f.get_func(s).end_ea-s\nassert size==f.get_func(t).end_ea-t\nida_bytes.patch_bytes(t,ida_bytes.get_bytes(s,size))\nfor x in (s,t): assert nm.set_name(x,'')\nprint(nm.get_ea_name(s),nm.get_ea_name(t))"
        )
        for selection in ([s, t], [t, s]):
            for count, offset in [(2, 0), (1, 0), (1, 1)]:
                options = dict(kw, count=count, offset=offset, addrs=selection)
                result = c.call("name_library", action="preview", **options)
                assert not result["candidate_count"] and len(result["conflicts"]) == count, result
                assert all(x["reason"] == "ambiguous target" for x in result["conflicts"])
                applied = c.call("name_library", action="import", token=result["token"], **options)
                assert not applied["ok_count"]
        assert (
            c.python(f"import ida_name as nm\nprint([nm.get_ea_name(x) for x in ({s},{t})])").find(
                "action_10"
            )
            == -1
        )


def test_108_name_only_propagation(build):
    with sample(build, fixture="scenarios") as c:
        a = c.exports
        c.declare("struct Entry { int kind; int amount; };")
        c.types(layer0="int __cdecl layer0(Entry *record)", layer1="int __cdecl layer1(Entry *)")
        options = dict(addrs=[a["layer1"], a["layer0"]], names=True, direction="both", until_stable=True)
        assert not c.call("propagate_types", **dict(options, names=False))["proposals"]
        c.call("propagate_types", preview=False, **options)
        assert "record" in c.code("layer1"), c.code("layer1")
        assert not c.call("propagate_types", **options)["proposals"]
        c.types(layer0="int __cdecl layer0(Entry *other)")
        c.call("propagate_types", preview=False, **options)
        assert "record" in c.code("layer1")


def test_152_generated_string_name(build):
    with sample(build, fixture="scenarios") as c:
        a = c.exports
        addr = int(a["weights"], 0) + 256
        c.python(
            f"import ida_xref as xr, ida_name as nm\np={addr}\nida_bytes.del_items(p,0,10)\nida_bytes.patch_bytes(p,b'Hi there!\\0')\nassert ida_bytes.create_strlit(p,10,0)\nassert xr.add_dref({a['label']},p,xr.dr_R|xr.XREF_USER)\nassert nm.set_name(p,'asc_%X'%p, nm.SN_AUTO|nm.SN_NOCHECK)\nprint(nm.get_ea_name(p))"
        )
        audit = c.call("decomp_scan", kinds="data_audit", global_start=hex(addr), count=1)
        assert audit["counts"].get("global_auto_name") == 1
        g = c.call("decomp_scan", kinds="globals", global_start=hex(addr), count=1)
        assert g["data_items_scanned"] == 1
        assert g["findings_total"] == 1, g

        def visible():
            return c.call("decomp_scan", kinds="globals", global_start=hex(addr), count=1)["findings_total"]

        c.python(f"import ida_name as nm\nassert nm.set_name({addr},'meaningfulGreeting')")
        assert visible() == 0
        c.python(
            f"import ida_name as nm, ida_xref as xr\nassert nm.set_name({addr},'asc_%X'%{addr},nm.SN_AUTO|nm.SN_NOCHECK)\nxr.del_dref({a['label']},{addr})"
        )
        assert visible() == 0


@pytest.mark.parametrize("check", ["writers_35", "compact_32"])
def test_dataflow_and_export(build, tmp_path, check):
    f = tmp_path / "ways.c"
    f.write_text("""#define API __declspec(dllexport) __declspec(noinline)
    typedef struct Obj {int id; int value;} Obj;
    API void setValue(Obj *p, int v) {p->value=v;}
    API void routeA(Obj *p) {setValue(p, 14);}
    API void routeB(Obj *p) {setValue(p, 25);}
    API void joinRoutes(Obj *p, int a) { if(a) routeA(p); else routeB(p); }
    API void dynamic(Obj *p,int n){setValue(p,n);}\n    API int inspectObj(Obj *p){ Obj t=*p; int v=t.value; setValue(&t,v); return t.id+v; }
    """)
    with sample(build, "x86", str(f)) as c:
        a = c.exports

        c.declare("struct Obj {int id; int value; };")
        c.types(
            setValue="void __cdecl setValue(Obj *p,int v)",
            routeA="void __cdecl routeA(Obj *p)",
            routeB="void __cdecl routeB(Obj *p)",
            joinRoutes="void __cdecl joinRoutes(Obj *p, int a)",
            dynamic="void __cdecl dynamic(Obj *p,int n)",
            inspectObj="int __cdecl inspectObj(Obj *p)",
        )

        if check == "writers_35":

            def read(fn):
                return c.call(
                    "field_accesses", addrs=a[fn], argument=0, depth=2, field="value", writes_only=True
                )

            assert all(len(read(fn)["rows"]) == 1 for fn in ["routeA", "routeB"])
            assert read("dynamic")["rows"][0]["value_known"] is False
            result = read("joinRoutes")
            assert not result["truncated"] and not result["errors"]
            assert len(result["rows"]) == 2 and {r["value"] for r in result["rows"]} == {"14", "25"}, result
        else:
            dest = tmp_path / "view"
            out = c.call(
                "decompile_to_file",
                addrs=[a["inspectObj"]],
                compact=True,
                output_dir=str(dest),
                allow_outside_cwd=True,
            )
            assert out["success"] == 1, out
            compact = next(dest.glob("*.c")).read_text(encoding="utf-8")
            inline = c.call("decompile", addr=a["inspectObj"], compact=True)["code"]
            assert inline.strip() in compact
            assert "setValue(" in compact and "return " in compact
            assert not re.search(r"^\s*(Obj|int) v\d+;", compact, re.M), compact


def test_149_index_before_image_base(build, tmp_path):
    dll = assemble(
        tmp_path,
        ".data\nvalues dq 7,9,10,11\n.code\ngetA proc\n  mov rax,180000000h\n  lea rdx,[rcx*8+3000h]\n  add rax,rdx\n  ret\ngetA endp\ngetB proc\n  mov rax,180000000h\n  lea rax,[rax+rcx*8+3000h]\n  ret\ngetB endp\ngetC proc\n lea rdx,[rcx*8+3000h]\n add rax,rdx\n ret\ngetC endp",
        "getA getB getC",
    )
    with database(dll, create=True) as (c, _):
        a = c.exports = exports(c)
        assert c.python("import ida_nalt\nprint(hex(ida_nalt.get_imagebase()))") == "0x180000000"

        def inspect(fn):
            return c.call("decomp_scan", kinds="image_base_offset", addrs=a[fn])["findings"]

        assert not inspect("getC")
        assert inspect("getB")
        assert inspect("getA"), c.code("getA")


def test_184_prototypes_from_bodies(build):
    with sample(build, fixture="scenarios") as c:
        a = c.exports

        def names(s):
            rows = c.call("apply_header", header=s, bindings=dict(tagValue=a["tagValue"], callA=a["callA"]))[
                "results"
            ]
            return {r.get("name") for r in rows if r.get("changes")}

        assert names("int tagValue(int x); int callA(void);") == {"tagValue", "callA"}
        assert names("int tagValue(int x){return x*2;}\nint callA(void){return tagValue(7);}") == {
            "tagValue",
            "callA",
        }

        rows = c.call(
            "apply_header",
            header="int tagValue(int selector){return selector*2;}\nnot_a_type bad(void){return 9;}\nint callA(void){return tagValue(7);}",
            bindings=dict(tagValue=a["tagValue"], callA=a["callA"]),
            preview=False,
            overwrite=True,
        )["results"]
        assert len(rows) == 3 and rows[1].get("error"), rows
        assert all(r["changes"][0]["status"] in ("applied", "unchanged") for r in rows[::2]), rows
        assert "selector" in c.code("tagValue")
        assert "callA" in c.code("callA")


def test_148_unreferenced_entry_without_padding(build):
    with sample(build, fixture="scenarios") as c:
        assert c.call(
            "segments",
            action="create",
            start="0x50000000",
            end="0x50001000",
            segment_class="CODE",
            name="leaves",
            permissions="rx",
            preview=False,
        )["ok"]
        c.python(
            "import ida_idaapi\nleaf=bytes.fromhex('8b44240483c00183c10283e0ffc3')\nfor j in [0x50000010,0x50000050]:\n    p=j-16\n    data=bytes([0x41 if j==0x50000010 else 0xcc]*16)+leaf+bytes([0x41]*16)\n    ida_bytes.patch_bytes(p,data)\n    assert ida_bytes.create_data(p,ida_bytes.FF_BYTE,len(data),ida_idaapi.BADADDR)\nprint(len(leaf))"
        )
        c.python(
            "import ida_idaapi, ida_ua\nleaf=bytes.fromhex('8b44240483c00183c10283e0ffc3')\np=0x50000090\nida_bytes.patch_bytes(p,leaf+b'00')\nassert ida_bytes.create_data(p,ida_bytes.FF_DWORD,16,ida_idaapi.BADADDR)\np=0x500000cf\nida_bytes.patch_bytes(p,b'\\xb8'+leaf)\nassert ida_ua.create_insn(p)"
        )
        hits = c.call("decomp_scan", kinds="hidden_function", count=1, code_start="0x50000000")["findings"]
        addresses = {int(x["ea"], 0) for x in hits}
        assert addresses.isdisjoint({0x50000090, 0x500000D0})
        assert 0x50000050 in addresses
        assert 0x50000010 in addresses, hits


def test_16_cumulative_summary(build):
    with sample(build, fixture="decomp_callsite") as c:
        options = dict(whole=True, count=3, examples=3)
        expected = c.call("recovery_stats", **options)
        result = c.call("recovery_stats", max_pages=1, **options)
        assert not result["complete"] and result["page_limit"] and not result["timed_out"]
        for _ in range(expected["pages"]):
            if not result["resume"]:
                break
            result = c.call("recovery_stats", resume=result["resume"], max_pages=5, **options)
        assert result == expected and result["complete"], result
        data, code = result["coverage"][1:3]
        assert data["data_items_scanned"] and code["code_spans_scanned"]
        assert not data["functions_scanned"] and not code["functions_scanned"]
        addr = c.exports["one_value"]
        skipped = [dict(addr=addr, error="timeout")]
        result = c.call("recovery_stats", addrs=[addr], skip_failed=skipped, whole=True)
        assert not result["complete"] and result["errors"] == skipped
        assert result["coverage"][0]["functions_skipped"] == 1


def test_18_call_groups(build):
    with sample(build, fixture="scenarios") as c:
        a = c.exports
        opts = dict(addr=a["tagValue"], arg_index=0, count=1)
        c.types(tagValue="int __cdecl tagValue(int value)")
        page = c.call("call_arguments", **opts)
        assert page["next_offset"] == 1

        def groups():
            result = c.call("call_arguments", whole=True, **opts)
            assert result["next_offset"] is None
            return {k: len(v) for k, v in result["groups"].items()}

        assert groups() == {"7": 2, "12": 1}
        c.declare("enum Selector { SEVEN=7, TWELVE=12 };")
        c.types(tagValue="int __cdecl tagValue(Selector value)")
        assert groups() == {"SEVEN": 2, "TWELVE": 1}
        c.python(
            f"import ida_xref as xr\nassert xr.add_cref({a['layer0']},{a['tagValue']},xr.fl_CN | xr.XREF_USER)"
        )
        result = c.call("call_arguments", whole=True, **opts)
        assert result["unresolved"][0]["site"] == a["layer0"]


@pytest.mark.parametrize("as_list", [True, False])
def test_111_interrupted_writes(build, as_list):
    with sample(build, fixture="scenarios") as c:
        ctx = c.call("py_context", action="create")["context_id"]
        c.call("py_eval", context_id=ctx, code="done=[]")
        code = "done.append(mcp_item)\nif mcp_item==2: raise ValueError('partial')"
        opts = dict(context_id=ctx, code=code, checkpoint="edit", data=[1, 2, 3])
        if not as_list:
            opts.pop("data")
            opts["code"] = "for mcp_item in [1,2,3]:\n    " + code.replace("\n", "\n    ")
        r = c.call("py_eval", **opts)
        assert r["next_index"] == 1 and r["interrupted"] and "partial" in r["stderr"], r
        blocked = c.call("py_eval", **opts)
        assert blocked["interrupted"] and "resume" not in blocked["actions"]
        r = c.call("py_eval", checkpoint_action="skip", **opts)
        assert r["complete"] and r["skipped"] == [1] and r["next_index"] == 3, r
        assert c.call("py_eval", context_id=ctx, code="done")["result"] == "[1, 2, 3]"
        r = c.call("py_eval", checkpoint_action="restart", **opts)
        assert r["interrupted"] and r["next_index"] == 1
        assert c.call("py_eval", context_id=ctx, code="done")["result"] == "[1, 2, 3, 1, 2]"


def test_20_prebound_dialogs(build):
    with sample(build, fixture="scenarios") as c:
        ctx = c.call("py_context", action="create")["context_id"]

        def run(code):
            return c.call("py_eval", context_id=ctx, code=code)

        assert not run(
            "import ida_kernwin as k\nnk=k._ida_kernwin\nalias=k.ask_yn\nnative=nk.ask_yn\nwarn=k.warning"
        )["stderr"]
        for fn in ["alias", "native", "k.ask_yn", "nk.ask_yn"]:
            result = run(f"{fn}(0,'Test')")
            assert "Interactive IDA request suppressed" in result["stderr"], result
        assert "Suppressed IDA warning" in run("warn('Test')")["stdout"]
        assert not run("assert alias is k.ask_yn and native is nk.ask_yn")["stderr"]


def test_33_induction_only(build, tmp_path):
    source = tmp_path / "induction.c"
    source.write_text("""__declspec(dllexport) int scan(int *values,int n) {
        int refs=1, sum=0;
        for(int i=0;i<n;++i) {
            if(values[i]) ++refs;
            sum+=values[i];
        }
        return sum+refs;
    }""")
    with sample(build, "x86", str(source)) as c:
        changes = c.call("auto_rename_locals", addrs=c.exports["scan"])["suggestions"]
        indices = [x for x in changes if x["new"].startswith("index")]
        assert len(indices) == 1, (changes, c.code("scan"))
        assert re.search(r"\b" + indices[0]["current"] + r"\s*<", c.code("scan")), c.code("scan")
