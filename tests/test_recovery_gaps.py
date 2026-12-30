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
            clipped = c.call(
                "field_accesses", addrs=a["joinRoutes"], argument=0, depth=1, field="value", writes_only=True
            )
            assert clipped["truncated"] and not clipped["rows"], clipped
            result = read("joinRoutes")
            assert not result["truncated"] and not result["errors"]
            assert len({r["path"][0]["site"] for r in result["rows"]}) == 2
            assert len(result["rows"]) == 2 and {r["value"] for r in result["rows"]} == {"14", "25"}, result
        else:
            # First decompilation may enqueue frame and local-name updates.
            # Compare both renderers against the same settled IDB state.
            c.code("inspectObj")
            assert c.call("analysis_wait")["finished"]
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
        for name in ("getA", "getB"):
            findings = inspect(name)
            assert len(findings) == 1 and "target 0x180003000" in findings[0]["evidence"], findings


def test_184_prototypes_from_bodies(build, tmp_path, monkeypatch):
    monkeypatch.setenv("IDA_AUTO_MCP_SCRIPT_DIR", str(tmp_path))
    source = tmp_path / "definitions.c"
    source.write_text(
        "int tagValue(int selector){return selector*2;}\nnot_a_type bad(void){return 9;}\nint callA(void){return tagValue(7);}",
        encoding="utf-8",
    )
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
            input_file=source.name,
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
            "import ida_idaapi, ida_ua\nleaf=bytes.fromhex('8b44240483c00183c10283e0ffc3')\np=0x50000090\nida_bytes.del_items(p,0,16)\nida_bytes.patch_bytes(p,leaf+b'00')\nassert ida_bytes.create_data(p,ida_bytes.FF_DWORD,16,ida_idaapi.BADADDR)\np=0x500000cf\nida_bytes.del_items(p,0,15)\nida_bytes.patch_bytes(p,b'\\xb8'+leaf)\nassert ida_ua.create_insn(p)"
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
        # The uninterrupted scan creates the history used by the resumed
        # scan. Check both baselines before comparing all remaining fields.
        assert expected.pop("history_compared") == 0
        total = 0
        for before, after in zip(expected["coverage"], result["coverage"]):
            if "history_compared" in before:
                assert before.pop("history_compared") == 0
                n = before["functions_scanned"]
                assert after.pop("history_compared") == n
                total += n
        assert total > 0 and result.pop("history_compared") == total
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


def test_105_condition_paths(build, tmp_path):
    def body(name, prefix, change):
        return f"""
{name} proc
  {prefix}
  test edx,edx
  jz short join_{name}
  {change}
join_{name}:
  cmp ecx,7
  sete al
  ret
{name} endp"""

    dll = assemble(
        tmp_path,
        ".code"
        + body("same", "cmp ecx,7", "mov eax,5")
        + body("writePath", "cmp ecx,7", "inc ecx")
        + body("bypass", "nop", "cmp ecx,7")
        + body("sharedWrite", "inc ecx", "mov eax,5"),
        "same writePath bypass sharedWrite",
    )
    with database(dll, create=True) as (c, _):
        a = c.exports = exports(c)
        for name, status in [
            ("same", "all_paths_unchanged"),
            ("writePath", "input_written"),
            ("bypass", "unknown"),
            ("sharedWrite", "input_written"),
        ]:
            site = c.python(
                f"import idautils,idc\nprint(hex(max(e for e in idautils.FuncItems({a[name]}) if idc.print_insn_mnem(e)=='cmp')))"
            )
            row = c.call("register_evidence", addrs=a[name], conditions=[site])["rows"][0]["conditions"][0]
            assert row["status"] == status, row
            if name == "sharedWrite":
                assert len(row["writes"]) == 1 and not row["comparisons"], row
            else:
                assert row["comparisons"], row
                assert bool(row["writes"]) == (name == "writePath"), row


def test_130_register_indirect(build, tmp_path):
    dll = assemble(
        tmp_path,
        """
public sourceSlot,mutableSlot
.const
sourceSlot dq offset source
.data
mutableSlot dq offset source
.code
source proc
  mov r10,rcx
  ret
source endp
readBack proc frame
  sub rsp,28h
  .allocstack 28h
  .endprolog
  mov r11,sourceSlot
  call r11
  add eax,4
  add rsp,28h
  ret
readBack endp
overrideSlot proc frame
  sub rsp,28h
  .allocstack 28h
  .endprolog
  mov r11,mutableSlot
  mov r11,rdx
  call r11
  add rsp,28h
  ret
overrideSlot endp""",
        "source sourceSlot mutableSlot readBack overrideSlot",
    )
    with database(dll, create=True) as (c, _):
        a = c.exports = exports(c)
        c.types(
            source="__int64 __fastcall source(void)",
            readBack="int __fastcall readBack(void)",
            overrideSlot="void __fastcall overrideSlot(void)",
        )

        def report():
            return c.call("register_evidence", addrs=a["source"])["rows"][0]

        row = report()
        assert row["consumer"] and row["caller_search"]["status"] == "observed", row
        assert list(row["caller_search"]["indirect_slots"].values()) == [a["sourceSlot"]]
        plan = c.call("register_evidence", addrs=a["readBack"], spoils="preview")
        assert "r10" in plan["rows"][0]["written"], plan
        with pytest.raises(AssertionError, match="indirect"):
            c.call("register_evidence", addrs=a["overrideSlot"], spoils="preview")
        c.python(f"ida_bytes.patch_qword({a['sourceSlot']},0)")
        assert report()["caller_search"]["status"] == "incomplete"


def test_106_pe_arrays(build):
    import struct

    with sample(build, "x64") as c:
        base = int(c.python("import ida_nalt\nprint(ida_nalt.get_imagebase())"))
        ea = int(c.exports["blob"], 0) + 256
        rva = ea - base
        data = bytearray(112)
        struct.pack_into("<IIHH7I", data, 0, 0, 0, 0, 0, rva + 70, 1, 2, 2, rva + 40, rva + 48, rva + 56)
        struct.pack_into("<4I2H", data, 40, 0x1000, 0x1010, rva + 62, rva + 64, 0, 1)
        data[62:66] = b"a\0b\0"
        data[70:74] = b"lib\0"
        struct.pack_into("<IIHH", data, 96, 0x1000, 12, 0xA008, 0xA010)
        c.python(f"""import ida_netnode
p={ea}
node=ida_netnode.netnode("$ PE header")
header=bytearray(node.valobj())
header[120:128]={struct.pack("<II", rva, 80)!r}
header[160:168]={struct.pack("<II", rva + 96, 12)!r}
assert node.set(bytes(header))
ida_bytes.del_items(p,0,112)
ida_bytes.patch_bytes(p,{bytes(data)!r})""")
        for directory, offsets in [("exports", [(40, 8), (48, 8), (56, 4)]), ("reloc", [(104, 4)])]:
            opts = dict(directory=directory, materialize=True)
            result = c.call("pe_metadata", **opts, preview=False)
            assert result["applied"], result
            for off, size in offsets:
                c.python(
                    f"import ida_nalt,ida_typeinf as t\nx=t.tinfo_t()\nassert ida_nalt.get_tinfo(x,{ea + off}) and x.is_array() and x.get_size()=={size}"
                )
            assert c.call("undo_annotations", undo_token=result["undo_token"])["rolled_back"]
            c.python(f"assert not ida_nalt.has_ti({ea + offsets[0][0]})")
        c.python(f"assert ida_name.set_name({ea + 40},'keptEntries')")
        c.python(f"""
p = {ea}
assert ida_bytes.create_dword(p, 4)
assert ida_bytes.create_dword(p+4, 4)
assert ida_bytes.create_word(p+8, 2)
assert ida_bytes.set_cmt(p+4, 'loader comment', False)
assert ida_name.set_name(p+8, 'keptVersion')
""")
        labels = dict(directory="exports", export_fields=True)
        preview = c.call("pe_metadata", **labels)
        fields = preview["rows"][0]["plan"]
        assert fields[hex(ea+4)]["label"] == "peExportTimeDateStamp"
        assert "label" not in fields[hex(ea+8)] and "label" not in fields[hex(ea+40)]
        assert "skipped" in fields[hex(ea+10)]
        assert fields[hex(ea+48)]["label"] == "peExportNamePointerTable"
        result = c.call("pe_metadata", **labels, preview=False)
        assert result["applied"], result
        c.python(f"""
assert ida_name.get_ea_name({ea+4}) == "peExportTimeDateStamp"
assert ida_bytes.get_cmt({ea+4}, False) == "loader comment"
assert ida_name.get_ea_name({ea+8}) == "keptVersion"
assert ida_name.get_ea_name({ea+40}) == "keptEntries"
""")
        assert not c.call("pe_metadata", **labels, preview=False)["applied"]
        assert c.call("undo_annotations", undo_token=result["undo_token"])["rolled_back"]
        c.python(f"assert ida_name.get_ea_name({ea+4}) != 'peExportTimeDateStamp'")
        plan = c.call("pe_metadata", directory="exports", materialize=True)["rows"][0]["plan"]
        assert "array" not in plan[hex(ea + 40)]
        c.python(f"ida_bytes.patch_word({ea + 56},12)")
        invalid = c.call("pe_metadata", directory="exports", materialize=True, preview=False)
        assert not invalid["applied"] and "ordinal" in invalid["rows"][0]["reason"]
        c.python(f"ida_bytes.patch_dword({ea + 100},16)")
        invalid = c.call("pe_metadata", directory="reloc", materialize=True, preview=False)
        assert not invalid["applied"] and "reason" in invalid["rows"][0]


def test_124_dense_and_productions(build, tmp_path):
    source = tmp_path / "dense.c"
    arrays = dict(
        ec=[0] * 256,
        accept=[0, 0, 1, 2, 3],
        nxt=[-1] * 20,
        translate=[0, 2, 1],
        r1=[0, 4, 5],
        r2=[0, 2, 1],
        prhs=[0, 1, 4],
        rhs=[-1, 2, 3, -1, 1, 9],
        rline=[0, 11, 18],
    )
    arrays["ec"][97:100] = [1, 2, 3]
    arrays["nxt"][5:8] = [2, 3, 4]
    source.write_text(
        "\n".join(
            "__declspec(dllexport) short vec_" + k + "[]={" + ",".join(map(str, v)) + "};"
            for k, v in arrays.items()
        )
        + """
    volatile int hits;
    __declspec(dllexport) int scan(int rule,int mode) {
        switch(rule) {
        case 1: hits++; return 321;
        case 2: return mode ? 441: 442;
        case 3: hits=mode; return 323;
        case 4: return 324;
        case 5: return 325;
        case 6: return 326;
        default: return -1;
        }
    }"""
    )
    with sample(build, "x86", str(source)) as c:
        tables = {
            k: dict(addr=c.exports["vec_" + k], count=len(v), width=2, signed=True) for k, v in arrays.items()
        }
        result = c.call("parser_tables", tables=tables, columns=4, action_addr=c.exports["scan"])
        assert [(r["example"], r["token"]) for r in result["rows"]] == [
            ("a", 321),
            ("b", None),
            ("c", 323),
        ], result
        assert result["unresolved"] == [2]
        result = c.call("parser_tables", tables=tables, kind="bison")
        assert result["rows"][-2]["rhs"] == [2, 3] and result["rows"][-2]["line"] == 11
        assert result["unresolved"] == [2]


def test_155_split_stores(build, tmp_path):
    source = tmp_path / "writes.c"
    source.write_text("""__declspec(dllexport) void writes(unsigned int *dst,unsigned int v,int choice){
        dst[0]=(v&65535u)|0x12340000u;
        dst[1]=0x11223344;
        if(choice){dst[2]=0x55555555;dst[3]=0x66666666;}
        else{dst[4]=0x77777777;dst[5]=0x11111111;}
    }""")
    with sample(build, "x86", str(source)) as c:
        c.types(writes="void __cdecl writes(unsigned int *dst,unsigned int v,int choice)")
        opts = dict(addrs=c.exports["writes"], combine=True)
        result = c.call("constant_stores", **opts)
        assert result["unresolved"][0]["data"] == "????3412", result
        assert result["partial_runs"][0]["data"] == "????341244332211"
        assert {x["data"] for x in result["runs"]} == {"5555555566666666", "7777777711111111"}, result
        known = c.call("constant_stores", arguments={"v": 0x5678}, **opts)
        assert not known["unresolved"] and known["runs"][0]["data"] == "7856341244332211"


def test_145_variant_nested_reopen(build):
    check = """import ida_typeinf as ti
for name, size, fields in [('VARIANT',16,{'vt':0,'value':8}), ('NestedVariant',32,{'prefix':0,'object':8,'tail':24})]:
    t=ti.tinfo_t()
    assert t.get_named_type(None,name) and t.get_size()==size,(name,t.get_size())
    for key, offset in fields.items():
        i,m=t.get_udm(key)
        assert i>=0 and m.offset==offset*8,(key,m.offset)
    if name=='NestedVariant':
        field=t.get_udm('object')[1]
        inner=ti.tinfo_t(field.type)
        assert inner.get_final_type_name()=='tagVARIANT' and inner.get_size()==16,(str(inner),inner.get_final_type_name(),inner.get_size())"""
    with database(build("decomp_workflow", "x64", optimization="/Od"), create=True) as (c, path):
        c.declare(
            "struct tagVARIANT { unsigned short vt, wReserved1, wReserved2, wReserved3; union { __int64 llVal; double dblVal; void *byref; } value; };",
            "typedef struct tagVARIANT VARIANT;",
        )
        row = c.call("declare_type", decls="struct BrokenVariant { VARIANT v; MissingAlias other; };")[0]
        assert any(
            r["alias"] == "VARIANT" and r["explicit_tag"] == "struct tagVARIANT" for r in row["typedef_hints"]
        ), row
        c.declare("struct NestedVariant { int prefix; VARIANT object; unsigned char tail; };")
        c.python(check)
        assert c.call("idb_save")["ok"]
    with database(path) as (c, _):
        c.python(check)


def test_164_snapshot_sample(build, tmp_path):
    with database(build("decomp_workflow", "x64", optimization="/Od"), create=True) as (c, _):
        a = c.exports = exports(c)
        ea = a["indexed"]
        version = c.python("print(idaapi.get_kernel_version())")
        old = tmp_path / "old.i64"
        current = tmp_path / "current.i64"
        assert c.call("idb_save", path=str(old))["ok"]
        c.types(indexed="int __fastcall indexed(int *items, int count)")
        c.python(f"assert ida_bytes.set_cmt({ea},'Список',False)\nassert ida_name.set_name({ea},'sumItems')")
        proto = c.python(
            f"import ida_typeinf as t,ida_nalt\ns=t.tinfo_t()\nassert ida_nalt.get_tinfo(s,{ea})\nprint(s)"
        )
        local = next(x for x in c.call("list_locals", addr=ea)["locals"] if x["name"] == "items")
        binding = {k: local[k] for k in ("name", "type", "local_id")}
        expected = [dict(addr=ea, name="sumItems", comment="Список", prototype=proto, locals=[binding])]
        assert c.call("idb_save", path=str(current))["ok"]

        def verify(path):
            return c.call("idb_verify", path=str(path), version=version, expected=expected)

        result = verify(current)
        assert result["ok"] and result["checked"] == 1, result
        reply = c.server.server.registry.dispatch(
            dict(
                jsonrpc="2.0",
                id=2,
                method="tools/call",
                params=dict(
                    name="idb_verify",
                    arguments=dict(path=str(old), version=version, expected=expected, instance_id=c.instance),
                ),
            )
        )
        assert reply["result"]["isError"]
        other = reply["result"]["structuredContent"]
        assert not other["ok"] and other["functions"] == result["functions"], other
        assert {x["field"].split(".")[0] for x in other["mismatches"]} == {
            "locals",
            "name",
            "comment",
            "prototype",
        }


def test_198_many_repairs(build, tmp_path):
    pair = """  mov rax,[rbx+8]
  mov rcx,[rax]
  mov rax,[rcx]
  mov edx,4
  call qword ptr [rax+10h]
  add dword ptr [rbx],eax
"""
    dll = assemble(
        tmp_path,
        """.code
useSlots proc frame
  push rbx
  .pushreg rbx
  sub rsp,20h
  .allocstack 20h
  .endprolog
  mov rbx,rcx
  cmp qword ptr [rbx],0
  jz short skip
"""
        + pair
        + "skip:\n"
        + pair * 10
        + """  add eax,1
  add rsp,20h
  pop rbx
  ret
useSlots endp""",
        "useSlots",
    )
    with database(dll, create=True) as (c, path):
        a = c.exports = exports(c)
        ea = a["useSlots"]
        c.declare(
            "struct Plugin;",
            "struct BaseTable { void *open; void *close; };",
            "struct Plugin { BaseTable *vtbl; };",
            "struct Container { void *pad; Plugin **current; };",
            "struct DerivedTable { BaseTable base; int (__fastcall *init)(Plugin *obj,int arg); };",
            "struct OtherTable { BaseTable base; int (__fastcall *other)(Plugin *obj,int arg); };",
        )
        c.types(useSlots="int __fastcall useSlots(Container *self)")
        sites = c.python(
            f"import idautils,idc\nprint(' '.join(hex(e) for e in idautils.FuncItems({ea}) if idc.print_insn_mnem(e)=='call'))"
        ).split()
        assert len(sites) == 11
        for site in sites:
            c.edit(
                "set_type",
                edits=dict(kind="callsite", addr=site, ty="int (__fastcall *)(Plugin *obj,int arg)"),
            )
        for index, site in enumerate(sites):
            r = c.call(
                "resolve_virtual_call",
                site=site,
                table="OtherTable" if index == 0 else "DerivedTable",
                preview=False,
            )
            assert r["applied"], (index, r.get("reason"), r.get("before"))
            if index == 4:
                status = c.call("repair_status", addrs=ea)["rows"][0]
                assert status["active"] == 5 and status["encoded_bytes"] < 1000, status
        assert c.call("idb_save")["ok"]
    with database(path) as (c, _):

        def status():
            return c.call("repair_status", addrs=ea)["rows"][0]

        r = status()
        assert r["active"] == 11 and r["encoded_bytes"] > 1000 and not r["inactive"], r
        refused = c.call("resolve_virtual_call", site=sites[-1], table="BaseTable", preview=False)
        assert not refused["applied"] and status()["active"] == 11
        code = c.call("decompile", addr=ea)["code"]
        assert code.count("->init(") == 10 and "->other(" in code, code
        c.python("import ida_typeinf as ti\nassert ti.del_named_type(None,'OtherTable',ti.NTF_TYPE)")
        r = status()
        assert r["active"] == 10 and r["inactive"][0]["site"] == sites[0], r
        patch = int(sites[-1], 0) - 4
        c.python(f"assert ida_bytes.get_byte({patch})==4\nida_bytes.patch_byte({patch},5)")
        r = status()
        assert r["active"] == 0 and len(r["inactive"]) == 11 and "bytes" in r["inactive"][0]["reason"]
        c.python(f"ida_bytes.revert_byte({patch})")
        assert status()["active"] == 10


def test_mask_guard_join(build, tmp_path):
    cases = dict(
        bounded=("cmp rcx, 8", "jb", "cmp rcx, 8", 7),
        unrelated=("cmp rdx, 8", "jb", "cmp rcx, 8", 7),
        tooWide=("cmp rcx, 9", "jb", "cmp rcx, 8", 7),
        narrow=("cmp cx, 8", "jb", "cmp rcx, 8", 7),
        signedJump=("cmp rcx, 8", "jl", "cmp rcx, 8", 7),
        clobber=("cmp rcx, 8", "jb", "cmp rcx, 8\n  mov ecx, edx", 7),
        holes=("cmp rcx, 8", "jb", "cmp rcx, 8", 5),
    )
    def body(name, first, jump, second, mask):
        return f"""
{name} proc
  {first}
  {jump} short join_{name}
loop_{name}:
  sub rcx, 8
  {second}
  jae short loop_{name}
join_{name}:
  and ecx, {mask}
  mov eax, ecx
  ret
{name} endp"""
    dll = assemble(tmp_path, ".code" + "".join(body(k, *v) for k, v in cases.items()), " ".join(cases))
    with database(dll, create=True) as (c, _):
        a = c.exports = exports(c)
        for name in cases:
            site = c.python(
                f"import idautils,idc\nprint(hex(next(e for e in idautils.FuncItems({a[name]}) if idc.print_insn_mnem(e)=='and')))"
            )
            row = c.call("register_evidence", addrs=a[name], conditions=[site])["rows"][0]["conditions"][0]
            if name == "bounded":
                assert row["status"] == "bounded_mask" and not row["unresolved"], row
                assert len(row["comparisons"]) == 2 and row["mask"] == 7
            else:
                assert row["status"] == "unknown", row
                if name != "holes":
                    assert len(row["comparisons"]) == len(row["unresolved"]) == 1, row


def test_narrow_stack_byte_table(build, tmp_path):
    body = """
tableLookup proc frame
  sub rsp, 148h
  .allocstack 148h
  .endprolog
  movzx eax, cl
  lea rdx, [rsp+20h]
  mov byte ptr [rdx+rax], 1
  movzx eax, byte ptr [rsp+20h]
  add rsp, 148h
  ret
tableLookup endp
"""
    used = body.replace("tableLookup", "tailRead").replace("[rsp+20h]\n  add", "[rsp+130h]\n  add")
    indexed = body.replace("tableLookup", "indexedRead").replace(
        "movzx eax, byte ptr [rsp+20h]",
        "mov [rsp+140h], rcx\n  cmp rcx, 4\n  jb short noIndex\n  movzx eax, byte ptr [rsp+rcx+13Ch]\nnoIndex:\n  add rax, [rsp+140h]")
    dll = assemble(tmp_path, ".code" + body + used + indexed, "tableLookup tailRead indexedRead")
    with database(dll, create=True) as (c, _):
        names = exports(c)
        addr = names["tableLookup"]
        def prepare(addr):
            c.python(f"""
import ida_funcs as f, ida_frame as fr, ida_hexrays as h, ida_typeinf as ti
fn=f.get_func({addr})
assert fn.frsize==328,fn.frsize
t=ti.tinfo_t()
assert ti.parse_decl(t,None,'unsigned char buf[288];',ti.PT_SIL)
fr.delete_frame_members(fn,32,328)
assert fr.add_frame_member(fn,'neighbor',320,ti.tinfo_t(ti.BTF_INT64))
assert fr.add_frame_member(fn,'lookup',32,t)
h.mark_cfunc_dirty({addr})
""")
        prepare(addr)

        def frame():
            return c.python(f"""
import ida_frame as fr,ida_typeinf as ti,ida_funcs as f
t=ti.tinfo_t()
assert fr.get_func_frame(t,f.get_func({addr}))
print([(m.offset//8,m.size//8,m.name,m.is_gap()) for m in t.iter_udt() if m.offset//8 < 328])
""")
        before = frame()
        def binding():
            data = c.call("list_locals", addr=addr, count=500, max_output_chars=0)["locals"]
            found = [x for x in data if x["name"] == "lookup"]
            assert len(found) == 1, data
            return found[0]
        old = binding()
        assert old["width"] == 288, old
        edit = dict(kind="local", addr=addr, local_id=old["local_id"], ty="unsigned char[256]",
                    expected_type=old["type"], stack_tail_gap=32)
        for changes in (dict(stack_tail_gap=31), dict(expected_type="int"), dict(ty="int[64]")):
            item, = c.call("set_type", edits=[dict(edit, **changes)])
            assert not item["ok"] and frame() == before, item
            if "stack_tail_gap" in changes:
                assert "stack_tail_gap=31" in item["error"] and "288 to 256 bytes" in item["error"]
        preview, = c.call("set_type", edits=[dict(edit, preview=True)])
        assert preview["ok"] and preview["rolled_back"] and frame() == before, preview
        result, = c.call("set_type", edits=[edit])
        assert result["ok"] and result["frame_gap"] == dict(offset=288, size=32), result
        assert 'neighbor' in frame() and binding()["width"] == 256 and "(288, 32, 'gap_120', True)" in frame()
        assert c.call("undo_annotations", undo_token=result["undo_token"])["rolled_back"]
        assert frame() == before and binding()["width"] == 288
        addr = names["tailRead"]
        prepare(addr)
        old = binding()
        before = frame()
        rejected, = c.call("set_type", edits=[dict(edit, addr=addr, local_id=old["local_id"],
                                                   expected_type=old["type"])])
        assert not rejected["ok"] and "overlaps the requested gap" in rejected["error"], rejected
        assert frame() == before and binding()["width"] == 288
        assert "[0x120, 0x140)" in rejected["error"] and "neighbor-0x10" in rejected["error"]
        addr = names["indexedRead"]
        prepare(addr)
        c.python(f"""
import ida_hexrays as h
cf=h.decompile({addr},None,h.DECOMP_NO_CACHE)
cf.get_pseudocode()
v=next(v for v in cf.get_lvars() if v.is_stk_var() and v.get_stkoff()-cf.get_stkoff_delta()==320)
assert h.rename_lvar({addr},v.name,'neighborAlias')
""")
        old = binding()
        before = frame()
        for preview in (True, False):
            rejected, = c.call("set_type", edits=[dict(edit, addr=addr, local_id=old["local_id"],
                                                       expected_type=old["type"], preview=preview)])
            assert not rejected["ok"], rejected
            message = rejected["error"]
            assert "neighbor-0x4" in message and "rcx" in message.lower(), message
            assert "0x13c" in message and "[0x120, 0x140)" in message
            assert "neighborAlias-0x4" in message, message
            assert frame() == before and binding()["width"] == 288


def test_guarded_unsigned_cmov(build, tmp_path):
    cases = {
        "guarded": ("8", "lea r8,[rdx+8]\n mov r9d,8"),
        "weakBound": ("7", "nop"),
        "clobberFlags": ("8", "inc r8"),
        "clobberInput": ("8", "mov ecx,8"),
        "extraEdge": ("8", "mov r9d,8"),
        "indexed": ("8", "mov r9d,8"),
    }
    parts = [".code"]
    for name, (bound, middle) in cases.items():
        bypass = f"test edx,edx\n jz short calc_{name}" if name == "extraEdge" else ""
        base = "rbx+rdx" if name == "indexed" else "rbx"
        parts.append(f"""
{name} proc
  {bypass}
  cmp rbx,{bound}
  jnb short calc_{name}
  ret
calc_{name}:
  lea rcx,[{base}-8]
  mov rdi,-1
  cmp rcx,rdi
  {middle}
  cmovb rdi,rcx
  mov rax,rdi
  ret
{name} endp""")
    dll = assemble(tmp_path, "\n".join(parts), " ".join(cases))
    with database(dll, create=True) as (c, _):
        addresses = exports(c)
        for name in cases:
            entry = addresses[name]
            site = c.python(f"import idautils,idc\nprint(hex(next(e for e in idautils.FuncItems({entry}) if idc.print_insn_mnem(e)=='cmovb')))")
            row = c.call("register_evidence", addrs=entry, conditions=[site])["rows"][0]["conditions"][0]
            if name == "guarded":
                assert row["status"] == "bounded_subtraction" and row["condition_true"]
                assert row["subtract"] == 8 and len(row["comparisons"]) == len(row["writes"]) == 2
            else:
                assert row["status"] == "unknown" and "condition_true" not in row, (name, row)


def test_zero_paths_register_evidence(build, tmp_path):
    def body(name, reg, setup, change="", guard="jnz", tail="jz", extra=""):
        return f"""
{name} proc frame
  push rbx
  .pushreg rbx
  sub rsp,20h
  .allocstack 20h
  .endprolog
  {setup}
  call helper
  test al,al
  jz short join_{name}
  mov {reg},rax
  test {reg},{reg}
  {guard} short exit_{name}
join_{name}:
  {change}
  test {reg},{reg}
  {extra}
  {tail} {'short exit_' + name if tail=='jz' else 'edx,ecx'}
  inc eax
exit_{name}:
  add rsp,20h
  pop rbx
  ret
{name} endp"""
    names = "directZero viaCopy changed highWrite lowClear volatileReg wrongEdge overwrittenFlags selectZero"
    dll = assemble(tmp_path, """.code
helper proc
  mov eax,ecx
  ret
helper endp
""" + body("directZero", "rbx", "xor ebx,ebx")
        + body("viaCopy", "rbx", "xor eax,eax\n  mov ebx,eax")
        + body("changed", "rbx", "xor ebx,ebx", change="inc ebx")
        + body("highWrite", "rbx", "xor ebx,ebx", change="mov bh,1")
        + body("lowClear", "rbx", "xor bx,bx")
        + body("volatileReg", "r10", "xor r10d,r10d")
        + body("wrongEdge", "rbx", "xor ebx,ebx", guard="jz")
        + body("overwrittenFlags", "rbx", "xor ebx,ebx", extra="test eax,eax")
        + body("selectZero", "rbx", "xor ebx,ebx", tail="cmovz", extra="movzx ecx,al"), names)
    with database(dll, create=True) as (c, _):
        a = exports(c)
        entries = [a[n] for n in names.split()]
        sites = c.python(f"""import idautils,idc
for entry in [{','.join(map(str,entries))}]:
 print(hex(max(e for e in idautils.FuncItems(entry) if idc.print_insn_mnem(e) in ('jz','cmovz'))))
""").split()
        args = dict(addrs=entries, conditions=sites, max_output_chars=0, timeout_sec=90)
        full = c.call("register_evidence", **args)
        small = c.call("register_evidence", conditions_only=True, **args)
        assert not small["unmatched"] and small["conditions_only"]
        assert small["rows"] == [dict(addr=r["addr"], conditions=r["conditions"]) for r in full["rows"]]
        for name, row in zip(names.split(), small["rows"], strict=True):
            result, = row["conditions"]
            if name in ("directZero", "viaCopy", "selectZero"):
                paths = result["zero_paths"]
                assert paths["clears"] and paths["zero_edges"] and paths["calls"]
                assert "Win64" in paths["assumption"] and paths["register"] == "rbx"
                assert bool(paths["copies"]) == (name == "viaCopy")
            else:
                assert "zero_paths" not in result, (name, result)
        other = c.call("register_evidence", addrs=entries[0], conditions=sites[:2], conditions_only=True)
        assert other["unmatched"] == sites[1:2]
        repeated = c.call("register_evidence", addrs=entries[0], conditions=sites[:2] * 4,
                          conditions_only=True)
        assert repeated == other


def test_narrow_stack_header_requires_explicit_gap(build, tmp_path):
    body = """
tableLookup proc frame
  sub rsp, 0A8h
  .allocstack 0A8h
  .endprolog
  movzx eax, cl
  and eax, 3Fh
  lea rdx, [rsp+20h]
  mov byte ptr [rdx+rax], 1
  movzx eax, byte ptr [rsp+20h]
  add rsp, 0A8h
  ret
tableLookup endp
"""
    dll = assemble(tmp_path, ".code" + body, "tableLookup")
    with database(dll, create=True) as (c, _):
        names = exports(c)
        addr = names["tableLookup"]
        def prepare(addr):
            c.python(f"""
import ida_funcs as f, ida_frame as fr, ida_hexrays as h, ida_typeinf as ti
fn=f.get_func({addr})
assert fn.frsize==168,fn.frsize
t=ti.tinfo_t()
assert ti.parse_decl(t,None,'unsigned char buf[112];',ti.PT_SIL)
fr.delete_frame_members(fn,32,168)
assert fr.add_frame_member(fn,'neighbor',144,ti.tinfo_t(ti.BTF_INT64))
assert fr.add_frame_member(fn,'lookup',32,t)
h.mark_cfunc_dirty({addr})
""")
        prepare(addr)

        def frame():
            return c.python(f"""
import ida_frame as fr,ida_typeinf as ti,ida_funcs as f
t=ti.tinfo_t()
assert fr.get_func_frame(t,f.get_func({addr}))
print([(m.offset//8,m.size//8,m.name,m.is_gap()) for m in t.iter_udt() if m.offset//8 < 168])
""")
        before = frame()
        def binding():
            data = c.call("list_locals", addr=addr, count=500, max_output_chars=0)["locals"]
            found = [x for x in data if x["name"] == "lookup"]
            assert len(found) == 1, data
            return found[0]
        old = binding()
        assert old["width"] == 112, old
        edit = dict(kind="local", addr=addr, local_id=old["local_id"], ty="unsigned char[100]",
                    expected_type=old["type"], stack_tail_gap=12)

        plain = dict(edit)
        del plain['stack_tail_gap']
        for opts in (dict(plain, preview=True), plain):
            row, = c.call("set_type", edits=[opts])
            assert not row["ok"] and row["rolled_back"] and frame() == before and binding() == old
            assert "112 bytes" in row["error"] and "stack_tail_gap=12" in row["error"]
            assert old["type"] in row["error"] and "preview=true" in row["error"]
        preview, = c.call("set_type", edits=[dict(edit, preview=True)])
        assert preview["ok"] and preview["rolled_back"] and frame() == before and binding() == old
        result, = c.call("set_type", edits=[edit])
        assert result["ok"] and result["frame_gap"] == dict(offset=132, size=12)
        assert binding()["width"] == 100 and "neighbor" in frame()
        assert c.call("undo_annotations", undo_token=result["undo_token"])["rolled_back"]
        assert frame() == before and binding() == old


def test_register_spoils_direct_recursion_checks_rest_of_body(build, tmp_path):
    body = """
walk proc frame
  sub rsp,28h
  .allocstack 28h
  .endprolog
  test ecx,ecx
  jz short done
  dec ecx
  call walk
  call leaf
  mov r9d,eax
done:
  add rsp,28h
  ret
walk endp
"""
    bad = body.replace("walk", "unknownCall").replace("done", "unknownDone").replace("call leaf", "call r11")
    cycle = body.replace("walk", "cycleA").replace("done", "cycleDone").replace("call leaf", "call cycleB")
    dll = assemble(tmp_path, ".code" + body + bad + cycle + """
leaf proc
  mov r8d,ecx
  mov eax,ecx
  ret
leaf endp
cycleB proc
  call cycleA
  ret
cycleB endp
""", "walk leaf unknownCall cycleA cycleB")
    with database(dll, create=True) as (c, _):
        a = c.exports = exports(c)
        c.types(**{n: f"int __fastcall {n}(int count)" for n in ("walk", "unknownCall", "cycleA")})
        for name, message in (("unknownCall", "indirect"), ("cycleA", "Recursive")):
            with pytest.raises(AssertionError, match=message):
                c.call("register_evidence", addrs=a[name], spoils="preview")
        plan = c.call("register_evidence", addrs=a["walk"], spoils="preview")
        written = set(plan["rows"][0]["written"])
        assert {"r8", "r9", "rax", "rcx"} <= written and not written & {"r10", "r11"}
        saved = c.call("register_evidence", addrs=a["walk"], spoils="apply")
        assert saved["applied"] and saved["rows"] == plan["rows"]
        assert c.call("undo_annotations", undo_token=saved["undo_token"])["rolled_back"]
        assert c.call("register_evidence", addrs=a["walk"], spoils="preview") == plan
