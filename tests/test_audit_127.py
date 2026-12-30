"""Follow-up incident checks on private copies of the report databases."""

import pytest

from test_review_10_cases import (
    copy_case as copy_case,
    live_session,
    pytestmark as pytestmark,
)


def test_28_transient_scalar(copy_case):
    path = copy_case("rtti_items_split")
    verify = """ea=0x180851D88
t=ida_typeinf.tinfo_t()
assert ida_nalt.get_tinfo(t,ea) and t.get_size()==24
assert ida_bytes.get_item_size(ea)==24 and ida_bytes.is_struct(ida_bytes.get_flags(ea))
assert str(t)=='RTTICompleteObjectLocator'"""
    with live_session(path, load_exports=False) as c:
        c.python("""ea=0x180851D88
t=ida_typeinf.tinfo_t()
assert ida_nalt.get_tinfo(t,ea) and t.get_size()==24
assert ida_bytes.del_items(ea,ida_bytes.DELIT_SIMPLE,24)
assert ida_bytes.create_struct(ea,24,t.get_tid())
assert ida_nalt.set_tinfo(ea,t)""")
        assert c.call("analysis_wait", timeout_sec=60)["finished"]
        c.python(verify)
        initial = c.call("idb_save")
        before = initial["data_integrity"]["mismatches"]
        assert before and initial["integrity_warning"]
        row = c.call_result(
            "py_eval",
            code="""ea=0x180851D88
orig=ida_typeinf.tinfo_t()
assert ida_nalt.get_tinfo(orig,ea)
assert ida_nalt.set_tinfo(ea,ida_typeinf.tinfo_t(ida_typeinf.BTF_UINT32))
assert ida_bytes.get_item_size(ea)==24
assert ida_bytes.del_items(ea,ida_bytes.DELIT_SIMPLE,24)
assert ida_bytes.create_data(ea,ida_bytes.FF_DWORD,4,idaapi.BADADDR)
assert ida_nalt.set_tinfo(ea,orig)""",
        )
        assert not row.get("stderr") and not row.get("error"), row
        report = row["data_integrity"]
        assert report["complete"] and report["mismatches"] == 0
        (item,) = report["examples"]
        assert item["restored"] and item["addr"] == "0x180851d88"
        c.python(verify)
        saved = c.call("idb_save")
        assert saved["ok"] and saved["data_integrity"]["mismatches"] == before
    with live_session(path, load_exports=False) as c:
        c.python(verify)


@pytest.mark.parametrize("mode", ["clear", "scalar", "same_width", "requested"])
def test_28_lost_metadata_or_consistent_scalar(copy_case, mode):
    with live_session(copy_case("rtti_items_split"), load_exports=False) as c:
        c.python("""ea=0x180851D88
t=ida_typeinf.tinfo_t()
assert ida_nalt.get_tinfo(t,ea) and t.get_size()==24
assert ida_bytes.del_items(ea,ida_bytes.DELIT_SIMPLE,24)
assert ida_bytes.create_struct(ea,24,t.get_tid())
assert ida_nalt.set_tinfo(ea,t)""")
        assert c.call("analysis_wait", timeout_sec=60)["finished"]
        if mode == "requested":
            (row,) = c.call(
                "set_type",
                edits=dict(
                    kind="global",
                    addr="0x180851D88",
                    ty="unsigned int[6]",
                    expected_size=24,
                ),
            )
            assert (
                row["ok"] and row["declaration_verified"] and row["layout_matches"]
            ), row
            return
        code = {
            "clear": "ida_nalt.del_tinfo(ea)",
            "same_width": """t=ida_typeinf.tinfo_t()
assert t.create_array(ida_typeinf.tinfo_t(ida_typeinf.BTF_UINT32),6)
assert ida_nalt.set_tinfo(ea,t)""",
            "scalar": """assert ida_nalt.set_tinfo(ea,ida_typeinf.tinfo_t(ida_typeinf.BTF_UINT32))
assert ida_bytes.del_items(ea,ida_bytes.DELIT_SIMPLE,24)
assert ida_bytes.create_data(ea,ida_bytes.FF_DWORD,4,idaapi.BADADDR)""",
        }[mode]
        row = c.call_result("py_eval", code="ea=0x180851D88\n" + code)
        assert not row.get("stderr"), row
        assert row["status"] == "integrity_failed" and not row["ok"], row
        (loss,) = row["data_integrity"]["examples"]
        assert loss["addr"] == "0x180851d88" and loss["physical"] == (
            4 if mode == "scalar" else 24
        )


def test_7_53_qualified_callbacks(copy_case):
    path = copy_case("rua_calls_uncertain")
    iface = "Gambit::Collections::DB::ISearchInterface"
    table = iface + "_vtbl"
    fields = [
        "*Search",
        "* const Fixed",
        "* volatile Dynamic",
        "*__ptr64 Wide",
        "*Slots[2]",
        "* const Nested[2][3]",
    ]
    verify = f"""import ida_idp
t=ida_typeinf.get_idati().get_named_type('{table}')
assert t.get_size()==96
for m in t.iter_udt():
    ptr=m.type
    dims=[]
    while ptr.is_array():
        dims.append(ptr.get_array_nelems())
        ptr=ptr.get_array_element()
    assert dims==dict(Slots=[2],Nested=[2,3]).get(m.name,[]), (m.name,dims)
    assert ptr.is_const()==(m.name in ('Fixed','Nested')), str(ptr)
    assert ptr.is_volatile()==(m.name=='Dynamic'), str(ptr)
    args=ida_typeinf.func_type_data_t()
    assert ptr.get_pointed_object().get_func_details(args)
    assert [a.name for a in args]==['this','key','entries'], str(ptr)
    assert [ida_idp.get_reg_name(a.argloc.reg1(),8) for a in args]==['rcx','rdx','r8']"""
    with live_session(path, load_exports=False) as c:
        c.declare(f"struct {iface} {{ struct {table} *vtbl; }};")
        body = " ".join(
            f"__int64 (__fastcall {f})(struct {iface} *this, __int64 key, void *entries);"
            for f in fields
        )
        (row,) = c.call("declare_type", decls=f"struct {table} {{ {body} }};")
        assert row["ok"] and not row.get("callback_names_warning"), row
        assert row["callback_names"] == [dict(record=table, verified=len(fields))]
        c.python(verify)
        assert c.call("idb_save")["ok"]
    with live_session(path, load_exports=False) as c:
        c.python(verify)


def test_24_local_conflicting_bindings(copy_case):
    path = copy_case("libctc_db_repro_argname_proto")
    addr = "0x18001b490"
    with live_session(path, load_exports=False) as c:
        arg = next(
            v for v in c.call("list_locals", addr=addr)["locals"] if v["argument"]
        )
        assert arg["name"] == "array"
        first, second = c.call(
            "set_type",
            edits=[
                dict(
                    kind="local",
                    addr=addr,
                    variable="array",
                    ty="Gambit::Collections::Array *",
                ),
                dict(
                    kind="local",
                    addr=addr,
                    local_id=arg["local_id"],
                    ty="const unsigned char *",
                ),
            ],
        )
        assert first["ok"] and first["prototype_synced"]
        assert not second["ok"] and "already selected" in second["error"], second
        assert c.call("idb_save")["ok"]
    with live_session(path, load_exports=False) as c:
        assert "Array *array" in c.python(f"print(idc.get_type({addr}))")


def test_19_out_of_range_cursors(copy_case):
    with live_session(copy_case("scan_nondet_pass3_vs_pass4"), load_exports=False) as c:
        args = dict(
            instance_id=c.instance,
            addrs=["0x180059560", "0x18005f530", "0x180061bb0", "0x1800678b0"],
            limit=500,
            strict_legacy=False,
            max_output_chars=0,
        )
        call = c.server.server.registry.methods["tools/call"]
        page = call(name="decomp_scan", arguments=args)["structuredContent"]
        assert page["functions_scanned"] == 4 and 0 < page["findings_total"] < 500
        strict = call(name="decomp_scan", arguments=dict(args, strict_legacy=True))[
            "structuredContent"
        ]
        assert (
            strict["findings_total"]
            == page["findings_total"] + page["legacy_unverified"]
        )
        assert strict["next_finding_offset"] == 500 and strict["partial"]
        tail = call(
            name="decomp_scan",
            arguments=dict(
                args,
                strict_legacy=True,
                finding_offset=500,
                expected_page_digest=strict["page_digest"],
            ),
        )["structuredContent"]
        assert (
            len(tail["findings"]) + 500 == strict["findings_total"]
            and not tail["partial"]
        )
        for key, value in [
            ("offset", 999),
            ("offset", 4),
            ("finding_offset", 500),
            ("finding_offset", page["findings_total"]),
        ]:
            reply = call(name="decomp_scan", arguments=dict(args, **{key: value}))
            assert reply["isError"] and key in reply["content"][0]["text"], str(reply)[
                :500
            ]
        for kinds in (
            "globals",
            "unowned_code",
            "data_audit",
            "hidden_function",
            "raw_code_pointer",
        ):
            bad = dict(
                instance_id=c.instance, kinds=kinds, count=1, finding_offset=999999
            )
            reply = call(name="decomp_scan", arguments=bad)
            assert (
                reply["isError"] and "finding_offset" in reply["content"][0]["text"]
            ), (kinds, str(reply)[:500])
        page = call(name="decomp_scan", arguments=dict(args, offset=3))[
            "structuredContent"
        ]
        assert page["functions_scanned"] == 1 and not page["partial"]


@pytest.mark.parametrize(
    "hook,reason",
    [
        ("ida_segment.get_segm_qty=lambda: 0", "no_segments"),
        ("ida_nalt.get_root_filename=lambda: None; read_input_fingerprint=lambda: None", "missing_digest"),
        ("ida_nalt.get_root_filename=lambda: '   '", "missing_module"),
        ("read_input_fingerprint=lambda: {'digest':'invalid'}", "missing_digest"),
    ],
)
def test_12_44_discard_incomplete_snapshot(copy_case, monkeypatch, hook, reason):
    from ida_auto_mcp.tools import database
    from hashlib import sha256

    path = copy_case("ad_verify_nodigest")
    digest = sha256(path.read_bytes()).digest()
    marker = path.with_suffix(".seen")
    code = f"""
from pathlib import Path
if not Path({str(marker)!r}).exists():
    Path({str(marker)!r}).touch()
    {hook}
"""
    script = database._VERIFY_SCRIPT.replace(
        "out = metadata()", code + "out = metadata()"
    )
    monkeypatch.setattr(database, "_VERIFY_SCRIPT", script)
    result = database._verify(None, path, database._executable("", False), 120, None)
    assert result["ok"] and result["attempts"] == 2, result
    assert result["first_attempt"]["reason"] == reason
    first = result["first_attempt"]
    assert first["discard_requested"] and first["startup_incomplete"]
    assert first["startup_empty"] is ("lambda: None" in hook)
    assert first["version"] == result["version"]
    assert sha256(path.read_bytes()).digest() == digest


def test_52_preview_does_not_count_as_applied(copy_case):
    from test_review_10_cases import THUNK_PROTOTYPES

    with live_session(copy_case("settype_timeout"), load_exports=False) as c:
        addr, signature = next(iter(THUNK_PROTOTYPES.items()))
        query = "print(idc.get_type(0x180851d88))"
        before = c.python(query)
        commit, preview = c.call(
            "set_type",
            edits=[
                dict(
                    kind="function",
                    addr=addr,
                    signature=signature,
                    preserve_locals=True,
                    verify_locals=True,
                    allow_rename=True,
                    caller_limit=0,
                ),
                dict(
                    kind="global", addr="0x180851d88", ty="unsigned int", preview=True
                ),
            ],
            timeout_sec=120,
            max_output_chars=0,
        )
        assert commit["ok"] and preview["ok"] and preview["applied"] is False, (
            commit,
            preview,
        )
        assert c.python(query) == before
        recent = c.call("operation_status")["recent_type_operations"][0]
        assert (
            recent["total"] == 2 and recent["applied_count"] == 1 and recent["applied"]
        )
