"""Cross the actual server/worker boundary using only disposable IDALib databases."""

# ruff: noqa: F401, F811
import hashlib
import json

import pytest

from test_coverage_gui import metadata_fixture
from test_original_cases import assemble, build, database, exports, pytestmark, sample


def rejected(c, tool, message, **kwargs):
    response = c.server.server.registry.dispatch(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": tool, "arguments": dict(instance_id=c.instance, **kwargs)},
        }
    )
    result = response["result"]
    assert result.get("isError") and message in result["content"][0]["text"], result
    assert "Internal Error" not in str(result)


def test_discovery_and_worker(build):
    required = {
        "repair_status": {"addrs"},
        "separate_stores": {"addr", "sites", "preview"},
        "resolve_virtual_call": {"site", "table", "preview"},
        "reconstruct_stack_store": {"addr", "sites", "preview", "insert"},
        "cpp_metadata": {"items", "materialize", "preview"},
        "table_convention": {"struct", "fields", "source", "convention", "preview"},
        "join_string_items": {"start", "end", "require_refs", "preview"},
        "search_structs": {"filter"},
        "audit_vtables": {"tables"},
        "review_drafts": {"items", "templates"},
    }
    with sample(build) as c:
        info = c.call("server_health")
        release = c.python("print(idaapi.get_kernel_version())")
        assert info["ida_version"] == release
        assert info["sdk_adapter"] == "ida-" + ".".join(release.split(".")[:2])
        reply = c.server.server.registry.dispatch(dict(jsonrpc="2.0", id=2, method="tools/list", params={}))
        tools = reply["result"]["tools"]
        for name, fields in required.items():
            (tool,) = [x for x in tools if x["name"] == name]
            schema = tool["inputSchema"]
            assert "instance_id" in schema["required"]
            assert fields <= schema["properties"].keys() and tool["description"]


def test_selective_conventions_and_type_search(build):
    with sample(build) as c:
        c.declare(
            "struct MiniDispatch { unsigned flags; int (__stdcall *read)(int key); "
            "int (__stdcall *write)(int key, int value); int (__cdecl *close)(int key); };",
            "union MiniDispatchValue { int code; float scale; };",
            "enum MiniDispatchMode { mdRead=7 };",
        )
        hits = c.call("search_structs", filter="mINIdisPATCH")
        assert {v["name"]: (v["size"], v["cardinality"], v["is_union"]) for v in hits} == {
            "MiniDispatch": (16, 4, False),
            "MiniDispatchValue": (4, 2, True),
        }
        assert len({v["ordinal"] for v in hits}) == 2
        assert not c.call("search_structs", filter="MiniDispatchMode")

        def signature():
            return c.python("""import ida_typeinf as ti
t=ti.tinfo_t()
assert t.get_named_type(None,'MiniDispatch')
print([(m.name,m.offset,m.size,str(m.type)) for m in t.iter_udt()])""")

        before = signature()
        options = dict(
            struct="MiniDispatch", source="stdcall", convention="fastcall", fields=["write", "close"]
        )
        plan = c.call("table_convention", **options)
        assert not plan["applied"] and signature() == before
        assert [(x["field"], x["offset"]) for x in plan["changes"]] == [("write", 8)]
        for field in ("unknown", "flags"):
            rejected(
                c, "table_convention", "non-callable", **dict(options, fields=["write", field]), preview=False
            )
        assert signature() == before
        result = c.call("table_convention", preview=False, **options)
        assert result["applied"] and result["changes"] == plan["changes"], result
        after = signature()
        assert "__stdcall" in plan["changes"][0]["before"]
        assert "__fastcall" in plan["changes"][0]["after"]
        read, write = before.rsplit("__stdcall", 1)
        assert after == read + "__fastcall" + write, after
        assert not c.call("table_convention", **options)["changes"]
        assert c.call("undo_annotations", undo_token=result["undo_token"])["rolled_back"]
        assert signature() == before


def test_string_boundaries_and_undo(build):
    with sample(build) as c:
        start = int(c.exports["blob"], 0) + 256
        # The third UTF-8 code point straddles the boundary between the two dwords.
        valid = "AЖЯBC".encode() + b"\0"
        assert len(valid) == 8
        data = valid + b"a\xffbadXY\0" + b"ab\0cdef\0" + b"abcdefg\0" + b"ABCDEFG\0" + b"no-null!"
        assert len(data) == 48
        c.python(f"""import ida_xref as xr, ida_name as nm
start={start}
ida_bytes.del_items(start,0,{len(data)})
ida_bytes.patch_bytes(start,{data!r})
for off in range(0,{len(data)},4):
    assert ida_bytes.create_dword(start+off,4)
assert nm.set_name(start+28,'keepFragment')
assert ida_bytes.set_cmt(start+36,'keep comment',True)
assert xr.add_dref({c.exports["read_index"]},start+4,xr.dr_R|xr.XREF_USER)""")
        opts = dict(start=hex(start), end=hex(start + len(data)))
        assert not c.call("join_string_items", start=hex(start), end=hex(start + 7))["rows"]
        plan = c.call("join_string_items", **opts)
        assert plan["rows"] == [
            dict(addr=hex(start), widths=[4, 4], text="AЖЯBC", refs=[c.exports["read_index"]])
        ], plan
        assert c.python(f"print(ida_bytes.get_item_size({start}))") == "4"
        result = c.call("join_string_items", preview=False, require_refs=False, **opts)
        assert result["applied"] and result["rows"] == plan["rows"], result
        c.python(f"""import ida_name
assert ida_bytes.is_strlit(ida_bytes.get_flags({start}))
assert ida_bytes.get_bytes({start},{len(data)})=={data!r}
assert ida_name.get_ea_name({start + 28})=='keepFragment'
assert ida_bytes.get_cmt({start + 36},True)=='keep comment'
assert all(ida_bytes.get_item_size({start}+i)==4 for i in range(8,48,4))""")
        assert not c.call("join_string_items", **opts)["rows"]
        assert c.call("undo_annotations", undo_token=result["undo_token"])["rolled_back"]
        assert c.call("join_string_items", **opts)["rows"] == plan["rows"]


@pytest.mark.parametrize("arch", ["x86", "x64"])
def test_cpp_metadata_protection_and_reopen(build, arch):
    with database(build("decomp_coverage", arch, optimization="/Od"), create=True) as (c, path):
        ea, roots = metadata_fixture(c, arch == "x64")
        # A comment on an interior byte must block materialization of the entire record.
        c.python(f"assert ida_bytes.set_cmt({ea + 4},'retained field comment',False)")
        wrong = dict(kind="x86" if arch == "x64" else "fh3", addr=hex(ea))
        bad = c.call("cpp_metadata", items=[*roots, wrong], materialize=True, preview=False)
        assert not bad["applied"] and "Unsupported" in bad["reason"]
        rejected(c, "cpp_metadata", "1..64", items=roots[:1] * 65)
        plan = c.call("cpp_metadata", items=[*roots, roots[0]], materialize=True)
        assert (
            not plan["applied"]
            and plan["rows"] == c.call("cpp_metadata", items=roots, materialize=True)["rows"]
        )
        header = next(x for x in plan["rows"] if x["addr"] == hex(ea))
        assert header.get("protected") == "protected metadata" and "record" not in header
        result = c.call("cpp_metadata", items=roots, materialize=True, preview=False)
        assert result["applied"], result
        saved = [(int(x["addr"], 0), x["size"]) for x in result["rows"] if "record" in x]
        assert len(saved) > 4 and c.call("idb_save")["ok"]
    with database(path) as (c, _):
        c.python(f"""import ida_nalt,ida_name
assert not ida_nalt.has_ti({ea})
assert ida_bytes.get_cmt({ea + 4},False)=='retained field comment'
assert ida_name.get_ea_name({ea + 64})=='keepThisMap'
for a,n in {saved!r}:
    assert ida_bytes.get_item_size(a)==n and ida_nalt.has_ti(a),(hex(a),n)""")
        repeated = c.call("cpp_metadata", items=roots, materialize=True, preview=False)
        assert not repeated["applied"] and not repeated.get("reason"), repeated


def test_stack_store_batch_is_atomic(build):
    with sample(build, fixture="decomp_extended") as c:
        addr = c.exports["recover_store"]
        c.declare("struct Inner { short low; short high; };", "struct Pair { Inner first; int second; };")
        args = dict(addr=addr, offset=0, ty="Pair", name="pair")
        plan = c.call("merge_stack_locals", **args)
        assert plan["verified"] and plan["rolled_back"] and not plan["applied"]
        merged = c.call("merge_stack_locals", **args, preview=False)
        assert merged["applied"] and merged["verified"]
        assert merged["before"] == plan["before"] and merged["local"] == plan["local"]
        preview = c.call("reconstruct_stack_store", addr=addr, timeout_sec=600)
        row = preview["rows"][0]
        before = c.code("recover_store")
        assert not row["already_visible"] and not preview["applied"]
        rejected(c, "reconstruct_stack_store", "Select 1..100", addr=addr, preview=False)
        opts = dict(addr=addr, preview=False, sites=[row["site"]])
        invalid = [row["site"], hex(int(row["site"], 0) + 1)]
        for insert in (False, True):
            result = c.call("reconstruct_stack_store", **dict(opts, sites=invalid), insert=insert)
            assert not result["applied"] and "unsupported" in result["reason"]
            assert c.call("repair_status", addrs=addr)["rows"][0]["records"] == 0
            assert c.code("recover_store") == before
        c.python(f"assert ida_bytes.set_cmt({row['site']},'manual note',False)")
        for insert in (False, True):
            blocked = c.call("reconstruct_stack_store", **opts, insert=insert)
            assert not blocked["applied"] and blocked["rows"][0]["reason"] == "Existing instruction comment"
            assert c.python(f"print(ida_bytes.get_cmt({row['site']},False))") == "manual note"
        c.python(f"assert ida_bytes.set_cmt({row['site']},'',False)")
        result = c.call("reconstruct_stack_store", **opts, insert=True)
        assert result["applied"], result
        assert "pair.first.low = 7" in c.code("recover_store")
        status = c.call("repair_status", addrs=addr)
        assert status["rows"][0]["active"] == 1 and not status["inactive"]
        assert c.call("undo_annotations", undo_token=result["undo_token"])["rolled_back"]
        assert c.call("repair_status", addrs=addr)["rows"][0]["records"] == 0
        assert c.code("recover_store") == before


def test_virtual_resolution_and_status_isolation(build, tmp_path):
    dll = assemble(
        tmp_path,
        """.code
useSlot proc frame
  sub rsp,28h
  .allocstack 28h
  .endprolog
  mov rax,[rcx+8]
  mov rcx,[rax]
  mov rax,[rcx]
  call qword ptr [rax+10h]
  add eax,1
  add rsp,28h
  ret
useSlot endp
other proc
  mov eax,17
  ret
other endp""",
        "useSlot other",
    )
    with database(dll, create=True) as (c, path):
        a = c.exports = exports(c)
        c.declare(
            "struct Plugin;",
            "struct Prefix { void *open; void *close; };",
            "struct Plugin { Prefix *vtbl; };",
            "struct Container { void *pad; Plugin **current; };",
            "struct Correct { Prefix base; int (__fastcall *start)(Plugin *obj,int arg); };",
            "struct BadReceiver { Prefix base; int (__fastcall *wrong)(Container *obj,int arg); };",
            "struct BadArity { Prefix base; int (__fastcall *wrong)(Plugin *obj); };",
            "struct BadPrefix { void *a; void *b; int (__fastcall *wrong)(Plugin *obj,int arg); };",
        )
        c.types(useSlot="int __fastcall useSlot(Container *self,int arg)")
        site = hex(int(a["useSlot"], 0) + 14)
        c.edit(
            "set_type", edits=dict(kind="callsite", addr=site, ty="int (__fastcall *)(Plugin *obj, int arg)")
        )
        entries = [a["other"], a["useSlot"]]
        before = c.code("useSlot")
        baseline = c.call("repair_status", addrs=entries)
        assert [x["addr"] for x in baseline["rows"]] == entries
        assert all(not x["records"] and not x["encoded_bytes"] for x in baseline["rows"])
        for table in ("BadReceiver", "BadArity", "BadPrefix"):
            invalid = c.call("resolve_virtual_call", site=site, table=table, preview=False)
            assert not invalid["applied"] and "reason" in invalid, invalid
        opts = dict(site=site, table="Correct")
        plan = c.call("resolve_virtual_call", **opts)
        assert plan["offset"] == 16 and plan["slot"] == "start" and not plan["applied"]
        assert c.call("repair_status", addrs=entries) == baseline
        assert c.code("useSlot") == before
        result = c.call("resolve_virtual_call", preview=False, **opts)
        assert result["applied"] and "->start(" in result["after"], result
        active = c.call("repair_status", addrs=entries)
        assert active["rows"][0] == baseline["rows"][0] and active["rows"][1]["active"] == 1
        assert c.call("undo_annotations", undo_token=result["undo_token"])["rolled_back"]
        assert c.call("repair_status", addrs=entries) == baseline
        assert c.code("useSlot") == before
        assert c.call("resolve_virtual_call", preview=False, **opts)["applied"]
        assert c.call("idb_save")["ok"]
    with database(path) as (c, _):
        assert c.call("repair_status", addrs=entries) == active
        c.python(f"ida_bytes.patch_byte({site}+5,2)")
        changed = c.call("repair_status", addrs=entries)
        assert changed["inactive"] == 1 and changed["rows"][0] == baseline["rows"][0]
        record = changed["rows"][1]
        assert record["records"] == 1 and not record["active"]
        assert record["inactive"][0]["kind"] == "virtual" and record["inactive"][0]["site"] == site
        assert "bytes" in record["inactive"][0]["reason"]
        c.python(f"ida_bytes.revert_byte({site}+5)")
        assert c.call("repair_status", addrs=entries) == active


def test_repair_status_input_limits(build):
    with sample(build) as c:
        addr = c.exports["read_index"]
        rejected(c, "repair_status", "1..100", addrs=[])
        rejected(c, "repair_status", "1..100", addrs=[addr] * 101)
        rejected(c, "repair_status", "1..100", addrs="")
        rejected(c, "repair_status", "1..100", addrs=[addr, " "])
        result = c.call("repair_status", addrs=addr)
        assert result == dict(
            inactive=0, rows=[dict(addr=addr, records=0, active=0, inactive=[], encoded_bytes=0)]
        )
        limit = c.call("repair_status", addrs=[addr] * 100)
        assert limit == dict(inactive=0, rows=result["rows"] * 100)


def test_vtable_implementation_evidence(build):
    with sample(build) as c:
        c.declare("struct MiniVtable { void *reserved; int (__cdecl *slot_1)(unsigned *counter); };")
        target = c.exports["read_index"]
        address = int(c.exports["blob"], 0) + 256
        c.python(f"ida_bytes.patch_dword({address + 4},{target})")
        opts = dict(name="MiniVtable", addr=hex(address), expected={"0x4": "read_index"})

        def audit():
            (row,) = c.call("audit_vtables", tables=[opts])["findings"]
            return row

        row = audit()
        assert row["offset"] == 4 and row["generated"] and row["suggested"] == "read_index"
        assert row["sources"] == {"implementation": "read_index", "expected": "read_index"}, row
        opts["expected"]["0x4"] = "another"
        conflict = audit()
        assert conflict["conflict"] and conflict["suggested"] is None
        c.python(f"ida_bytes.patch_dword({address + 4},{target}+1)")
        assert audit()["sources"] == {"expected": "another"}
        assert (
            c.python(
                "import ida_typeinf as t\ns=t.tinfo_t()\nassert s.get_named_type(None,'MiniVtable')\nprint(s.get_udm(1)[1].name)"
            )
            == "slot_1"
        )


def test_review_drafts_reject_stale_and_duplicate_evidence(build):
    with sample(build) as c:
        addr = c.exports["read_index"]
        c.python(f"assert ida_name.set_name({addr},'unknown_libname_130')")
        c.call("set_func_flags", addrs=addr, library=True, preview=False)

        def issues():
            return c.scan(addrs=addr, kinds="placeholder_name")["findings"]

        (issue,) = issues()
        options = dict(
            items=[issue], templates={"library": "fallback", "placeholder_name": "проверь сигнатуру"}
        )
        plan = c.call("review_drafts", **options)
        assert not plan["saved"]
        (draft,) = plan["drafts"]
        assert draft["category"] == "library" and "проверь сигнатуру" in draft["item"]["note"]
        assert "fallback" not in draft["item"]["note"] and issue["evidence"] in draft["item"]["note"]
        rejected(c, "review_drafts", "Duplicate review", items=[issue, issue])
        assert issues() == [issue]
        c.python(f"assert ida_name.set_name({addr},'readCounterIndex')")
        assert not issues()
        rejected(c, "review_drafts", "Matched 0 current findings", **options)
        assert c.call("review_finding", action="list")["total"] == 0


def test_repair_status_detects_damaged_storage(build):
    with sample(build) as c:
        addr = c.exports["read_index"]
        directory = "$ ida_auto_mcp.ctree.v1"
        node = f"ida_netnode.netnode({directory!r},0,True)"
        digest = "0" * 64
        bad_blob = json.dumps({"digest": digest, "registers": []}).encode()
        c.python(f"""import ida_netnode
storage=ida_netnode.netnode({directory!r}+'.'+format({addr},'x'),0,True)
assert storage.setblob({bad_blob!r},0,'B')""")
        store = dict(site=addr, anchor=addr, stack=0, offset=0, width=3, type="int")
        for raw in (
            b"{",
            json.dumps({"bank": "B", "sha256": digest}).encode(),
            json.dumps({"bank": "B", "sha256": hashlib.sha256(bad_blob).hexdigest()}).encode(),
            json.dumps({"digest": digest, "stores": {addr: store}}).encode(),
            json.dumps({"digest": digest, "virtual": {addr: dict(site=addr, table=None)}}).encode(),
            b"[]",
            b'{"stores":{"bad":{}}}',
            json.dumps({"digest": "0" * 64, "calls": {"0x400": "missing"}}).encode(),
        ):
            c.python(f"import ida_netnode\nassert {node}.supset({addr},{raw!r},'R')")
            rejected(c, "repair_status", "Cannot load repairs", addrs=addr)
            c.python(f"import ida_netnode\nassert {node}.supval({addr},'R')=={raw!r}")
            assert c.call("repair_status", addrs=c.exports["recover_store"])["rows"][0]["records"] == 0


@pytest.mark.parametrize("arch", ["x86", "x64"])
def test_callback_names_and_receiver_evidence(build, arch):
    with sample(build, arch) as c:
        c.declare("struct BufferedInput { int size; };",
                  "struct InputOps { int (__fastcall *readByte)(BufferedInput *, int); };")
        target = c.exports["read_index"]
        c.python(f"assert ida_name.set_name({target}, 'BufferedInputReadByte', ida_name.SN_NOWARN)")
        c.types(read_index="int __fastcall BufferedInputReadByte(BufferedInput *input, int offset);")
        slot = int(c.exports["blob"], 0) + 256
        patch = "patch_qword" if arch == "x64" else "patch_dword"
        c.python(f"ida_bytes.{patch}({slot}, {target})")
        inspect = """import ida_typeinf as ti
f=ti.tinfo_t()
assert f.get_named_type(None,'InputOps')
print(f.get_udm('readByte')[1].type)"""
        old = c.python(inspect)
        edit = dict(kind="field", struct="InputOps", field="readByte", expected_type=old,
                    ty="int (__fastcall *)(BufferedInput *input, int offset)")
        prev = c.call("set_type", edits=dict(edit, preview=True), timeout_sec=120)[0]
        assert prev["ok"] and not prev["applied"] and c.python(inspect) == old, prev
        after = prev["changes"]["readByte"]["after"][2]
        assert "*input" in after and "int offset" in after
        applied = c.call("set_type", edits=edit, timeout_sec=120)[0]
        assert applied["ok"] and applied["applied"] and c.python(inspect) == after, applied
        assert not c.call("set_type", edits=edit, timeout_sec=120)[0]["ok"]
        assert not c.call("field_accesses", addrs=[target], struct="InputOps", timeout_sec=120)["errors"]
        rejected(c, "field_accesses", "timeout_sec", addrs=[target], timeout_sec=0)
        opts = dict(name="InputOps", addr=hex(slot))
        report = c.call("audit_vtables", tables=[opts, dict(opts, expected={"0": "seek"})], timeout_sec=120)
        assert report["total"] == 1, report
        row = report["findings"][0]
        assert row["table_index"] == 1 and row["addr"] == hex(slot) and row["conflict"]
        c.python(f"assert ida_name.set_name({target}, 'OtherReadByte', ida_name.SN_NOWARN)")
        row, = c.call("audit_vtables", tables=[opts], timeout_sec=120)["findings"]
        assert row["suggested"] == "OtherReadByte"


def test_scalar_and_fpu_warning_context(build, tmp_path):
    dll = assemble(tmp_path, """.code
scalar proc
  cmpeqss xmm0, dword ptr [rdx]
  ret
scalar endp
wide proc
  cmpeqps xmm0, xmmword ptr [rdx]
  ret
wide endp
multi proc
  cmpeqss xmm0, dword ptr [rdx]
  nop
  ret
multi endp
fpadd proc
  fadd st(0), st(1)
  ret
fpadd endp
""", "scalar wide multi fpadd")
    with database(dll, create=True) as (c, _):
        addrs = exports(c)
        for name, match in (("scalar", "32-bit"), ("wide", "None"), ("multi", "None"), ("fpadd", "x87")):
            note = c.python(f"from ida_auto_mcp.ida_mcp.api_decomp_scan import _leaf_instruction_context as ctx\nprint(ctx(ida_funcs.get_func({addrs[name]})))")
            assert match in note, note
        c.edit("set_type", edits=dict(kind="function", addr=addrs["fpadd"], signature="void __fastcall fpadd(void);"), timeout_sec=120)
        c.call("analysis_wait")
        scan = c.call("decomp_scan", addrs=addrs["fpadd"], kinds="warning", verify_stability=True, timeout_sec=120)
        assert not scan["errors"] and not scan["unstable_functions"]
        assert any("x87" in row.get("instruction_context", "") and row["status"] == "review"
                   for row in scan["findings"]), scan
