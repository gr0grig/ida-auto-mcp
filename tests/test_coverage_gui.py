"""Disposable synthetic IDBs for follow-up coverage."""

# ruff: noqa: F401, F811
from test_gui_exit import database, build, pytestmark
from test_recovery_tools_gui import exports


def test_infer_record(build):
    with database(build("decomp_coverage", optimization="/Od"), create=True) as (c, path):
        a = exports(c)
        src = [dict(addr=a[n], argument=0) for n in ("read_tag", "write_tag")]
        rows = c.call("infer_record", name="Header", sources=src, names={"8": "tag"}, preview=False)
        assert rows["applied"] and rows["offsets"]["tag"] == 8, str(rows)
        assert rows["accesses"][-1]["count"] == 2 and rows["accesses"][-1]["writes"] == 1
        local = next(v for v in c.call("list_locals", addr=a["increment_arg"])["locals"] if v["argument"])
        sites = [
            dict(addr=a["increment_arg"], local=local["local_id"]),
            dict(addr=a["increment_global"], global_addr=a["record_ptr"]),
        ]
        report = c.call("infer_record", name="Counter", sources=sites)
        (counter,) = report["accesses"]
        assert counter["offset"] == 5 and counter["writes"] == counter["reads"] == 2, report
        src.append(dict(addr=a["read_short"], argument=0))
        result = c.call("infer_record", name="Conflict", sources=src, preview=False)
        assert not result["applied"] and result["conflicts"][0]["offset"] == 8


def test_boundaries_and_alignment(build):
    with database(build("decomp_coverage", optimization="/Od"), create=True) as (c, path):
        a = exports(c)
        ea = a["padded"]
        c.call(
            "segments",
            action="create",
            start="0x50000000",
            end="0x50001000",
            segment_class="CODE",
            name="evidence",
            permissions="rx",
            preview=False,
        )
        c.python(
            f"import ida_xref\nbase=0x50000000\nida_bytes.patch_bytes(base,b'\\xcc\\xcc\\x31\\xc0\\xc3')\nida_bytes.del_items(base,0,80)\nassert ida_bytes.create_byte(base,5)\nida_bytes.patch_bytes(base+40,b'\\x90'*8)\nassert ida_bytes.create_align(base+40,8,4)\nida_bytes.patch_bytes(base+40,b'hello123')\nassert ida_bytes.create_dword(base+64,4)\nx=list(idautils.FuncItems({ea}))[-1];assert ida_xref.add_dref(base+64,x,ida_xref.dr_O|ida_xref.XREF_USER)"
        )
        page = c.scan(kinds="alignment_content", global_start="0x50000028")
        assert any(r["ea"] == "0x50000028" for r in page["findings"]), page
        page = c.scan(kinds="hidden_function", code_start="0x50000000")
        assert any(r["ea"] == "0x50000002" for r in page["findings"]), page
        rows = c.scan(addrs=ea, kinds="function_boundary")["findings"]
        assert any("Data reference" in r["evidence"] for r in rows), rows
        assert any("INT3" in r["evidence"] for r in rows), rows
        false_hits = c.scan(addrs=a["cc_constant"], kinds="function_boundary")["findings"]
        assert not any("INT3" in r["evidence"] for r in false_hits), false_hits


def test_export_and_custom_records(build, tmp_path, monkeypatch):
    import json

    monkeypatch.setenv("IDA_AUTO_MCP_EXPORT_DIR", str(tmp_path))
    with database(build("decomp_coverage", optimization="/Od"), create=True) as (c, path):
        args = dict(start="0x50000000", end="0x50000100")
        c.call("segments", action="create", **args, name="records", preview=False)
        c.python(
            "base=0x50000000\nfor i in range(4):\n p=base+12*i\n ida_bytes.patch_bytes(p,b'\\0'*12)\n ida_bytes.patch_byte(p,7)\n ida_bytes.patch_dword(p+4,base+0x80)\n ida_bytes.patch_word(p+8,3 if i<3 else 2)\n assert ida_bytes.create_dword(p,4)\nida_bytes.patch_bytes(base+0x80,b'abc\\0')"
        )
        match = c.call(
            "find_tables",
            **args,
            stride=12,
            fields=[
                dict(offset=0, width=1, equals=7),
                dict(offset=4, width=4, kind="string", length_at=8, length_width=2),
            ],
        )
        assert match["tables"][0]["count"] == 3, match
        saved = c.call("data_items", **args, count=1, output_file="records.jsonl")
        rows = [
            json.loads(line) for line in (tmp_path / "records.jsonl").read_text(encoding="utf-8").splitlines()
        ]
        assert len(rows) == saved["exported"] and rows == c.call("data_items", **args)["items"]
        assert {hex(0x50000000 + 12 * i) for i in range(4)} <= {r["addr"] for r in rows}


def test_branches_and_arguments(build):
    with database(build("decomp_coverage", optimization="/Od"), create=True) as (c, path):
        c.exports = a = exports(c)
        c.types(
            two_kills="int __fastcall two_kills(int control, int dead)",
            sometimes_read="int __fastcall sometimes_read(int control, int live)",
        )
        hit, miss = c.call("register_evidence", addrs=[a["branch_base"], a["stale_base"]])["rows"]
        assert hit["image_offsets"][0]["target"] == "0x10001000" and not miss["image_offsets"], str(
            (hit, miss)
        )
        assert hit["image_offsets"][0]["target_head"] == "0x10001000"
        c.call(
            "segments",
            action="create",
            start="0x10100000",
            end="0x10101000",
            segment_class="DATA",
            name="dataTable",
            preview=False,
        )
        c.python(
            "for ea in range(0x10100000,0x1010000c,4): assert ida_bytes.create_dword(ea,4)\nassert ida_name.set_name(0x10100000,'tableAnchor')"
        )
        row = c.call("register_evidence", addrs=a["data_base"])["rows"][0]["image_offsets"][0]
        assert row["target_head"] == "0x10100008" and row["target_delta"] == 0, row
        assert row["nearest_named_data"] == dict(addr="0x10100000", name="tableAnchor", delta=8), row
        item = dict(addr=a["two_kills"], indices=[1])
        refused = c.call(
            "remove_unused_arguments",
            items=[item, dict(addr=a["sometimes_read"], indices=[1])],
            preview=False,
        )
        assert not refused["applied"] and refused["rows"][1]["liveness"][1]["reads"], str(refused)
        result = c.call("remove_unused_arguments", items=[item], preview=False)
        assert result["applied"] and len(result["rows"][0]["liveness"][1]["writes"]) == 2, str(result)
        assert "dead" not in c.python(f"print(idc.get_type({a['two_kills']}))")
        assert c.call("undo_annotations", undo_token=result["undo_token"])["rolled_back"]


def test_offset_without_load(build):
    with database(build("decomp_workflow", optimization="/Od"), create=True) as (c, path):
        addr = exports(c)["via_field"]
        site = c.python(
            f"print(hex(next(e for e in idautils.FuncItems({addr}) if idc.get_operand_value(e,1)==4096)))"
        )
        c.call("operand_offset", addr=site, operand=1, action="apply", base="0x10000000", target="0x10001000")
        rows = c.scan(addrs=addr, kinds="offset_without_load")["findings"]
        assert rows and rows[0]["ea"] == site, str(rows)
        report = c.call("register_evidence", addrs=addr)["rows"][0]
        assert not report["image_offsets"] and report["offsets_without_load"][0]["target"] == "0x10001000"


def test_companion_vtable(build):
    with database(build("decomp_coverage", optimization="/Od"), create=True) as (c, path):
        c.declare(
            "struct __cppobj Container { int tag; };",
            "struct Container_vtbl { int (__cdecl *get)(Container *self); };",
            "struct Derived_vtbl { int (__cdecl *slot_0)(Container *self); };",
        )
        report = c.call("audit_vtables", tables=[dict(name="Derived_vtbl", base="Container_vtbl")])
        assert report["findings"][0]["suggested"] == "get"
        ambiguous = c.call(
            "audit_vtables",
            tables=[dict(name="Derived_vtbl", base="Container_vtbl", expected={"0": "another"})],
        )
        assert ambiguous["findings"][0]["conflict"] and ambiguous["findings"][0]["suggested"] is None
        (out,) = c.call(
            "declare_type",
            decls="struct __cppobj Container { int tag; int more; }; struct Container_vtbl { int (*lost)(int); };",
            preserve_vtables=True,
            expected_layouts=dict(name="Container", size=8),
        )
        assert out["ok"] and out["preserved"] == ["Container_vtbl"], str(out)
        assert (
            c.python(
                "t=ida_typeinf.tinfo_t(); t.get_named_type('Container_vtbl'); print(t.get_udm('get')[0])"
            )
            == "0"
        )
        assert c.call("undo_annotations", undo_token=out["undo_token"])["rolled_back"]


def test_lexer_and_drafts(build):
    with database(build("decomp_coverage", optimization="/Od"), create=True) as (c, path):
        import struct

        addr = exports(c)["lexer"]
        base = int(c.python("print(idc.get_name_ea_simple('scratch'))"))
        raw = bytearray(256)
        raw[65:67] = bytes([1, 2])
        tables = {"ec": dict(addr=hex(base), count=256)}
        for key, vec in {
            "base": [0, 0, 3, 6],
            "nxt": [0, 2, 3, 0, 0, 0, 0, 0, 0],
            "chk": [1, 1, 1, 2, 2, 2, 3, 3, 3],
            "accept": [0, 0, 5, 2],
            "def": [0, 0, 0, 0],
        }.items():
            tables[key] = dict(addr=hex(base + len(raw)), count=len(vec))
            raw.extend(struct.pack("<" + "H" * len(vec), *vec))
        c.python(f"ida_bytes.patch_bytes({base},{bytes(raw)!r})")
        result = c.call("parser_tables", tables=tables, action_addr=addr)
        rules = {row["rule"]: row for row in result["rows"]}
        assert rules[5]["token"] == 899 and rules[5]["example"] == "A" and rules[2].get("unresolved"), str(
            result
        )
        conflict = c.call("parser_tables", tables=tables, tokens={"5": 42}, action_addr=addr)
        assert any(row.get("conflict") for row in conflict["rows"])
        c.python(f"assert ida_name.set_name({addr},'unknown_libname_987')")
        c.call("set_func_flags", addrs=addr, library=True, preview=False)
        findings = c.scan(addrs=addr, kinds="placeholder_name")["findings"]
        draft = c.call("review_drafts", items=findings)
        assert not draft["saved"] and draft["drafts"][0]["category"] == "library", draft
        assert c.scan(addrs=addr, kinds="placeholder_name")["findings"] == findings


def metadata_fixture(c, wide):
    import struct

    image = int(c.python("import ida_nalt\nprint(ida_nalt.get_imagebase())"))
    ea = image + 0x100000
    ptr = ea - image if wide else ea
    target = int(exports(c)["read_tag"], 0)
    code = target - image if wide else target
    c.call(
        "segments",
        action="create",
        start=hex(ea),
        end=hex(ea + 4096),
        segment_class="DATA",
        name="extras",
        preview=False,
    )
    buf = bytearray(1024)

    def put(offset, fmt, *values):
        struct.pack_into("<" + fmt, buf, offset, *values)

    put(0, "7I", 0x19930522, 2, ptr + 64, 1, ptr + 96, 1, ptr + 128)
    put(64, "iIiI", -1, 0, 0, code)
    put(96, "iiiII", 0, 0, 1, 1, ptr + 160)
    put(128, "Ii", code, 0)
    put(160, "IIiIi", 0, 0, 0, code, 0)
    put(208, "Q" if wide else "I", ea + 256)
    put(256, "6I", int(wide), 0, 0, ptr + 304, ptr + 352, ptr + 256)
    put(304 + (16 if wide else 8), "14s", b".?AVExample@@\0")
    put(352, "4I", 0, 0, 1, ptr + 384)
    put(384, "I", ptr + 416)
    put(416, "IIiiiI", ptr + 304, 0, 0, -1, 0, 0)
    if wide:
        put(480, "III", code, code + 1, ptr + 496)
        put(496, "III", 9, code, ptr)
        put(512, "BIII", 24, ptr + 544, ptr + 560, ptr + 576)
        put(544, "BB", 2, 8)
        put(560, "BBBBI", 2, 0, 0, 2, ptr + 592)
        put(576, "BBB", 2, 0, 2)
        put(592, "BBI", 2, 0, code)
    c.python(f"ida_bytes.patch_bytes({ea},{bytes(buf)!r})\nassert ida_name.set_name({ea + 64},'keepThisMap')")
    roots = [
        dict(addr=hex(ea), kind="fh3" if wide else "x86"),
        dict(addr=hex(ea + 256), kind="locator"),
        dict(addr=hex(ea + 208 + (8 if wide else 4)), kind="vtable"),
    ]
    if wide:
        roots.extend(
            [dict(addr=hex(ea + 480), kind="pdata"), dict(addr=hex(ea + 512), kind="fh4", start=hex(target))]
        )
    return ea, roots


def check_metadata(build, architecture):
    wide = architecture == "x64"
    with database(build("decomp_coverage", architecture, optimization="/Od"), create=True) as (c, _):
        ea, roots = metadata_fixture(c, wide)
        initial = c.call("cpp_metadata", items=roots, materialize=True)
        layout = {r["kind"]: r["size"] for r in initial["rows"]}
        assert "reason" not in initial, (initial.get("reason"), layout)
        assert layout.get("FuncInfo") == (40 if wide else 36), str(initial)[:800]
        assert layout["UnwindMap"] == 16 and layout["TryBlockMap"] == 20
        assert layout["HandlerMap"] == (20 if wide else 16)
        assert layout["CompleteObjectLocator"] == (24 if wide else 20) and layout["BaseDescriptor"] == 24
        assert len(layout) == len(initial["rows"])
        if wide:
            assert [
                layout[k] for k in ("FuncInfo4", "UnwindMap4", "TryBlockMap4", "HandlerMap4", "IPtoState4")
            ] == [13, 2, 8, 6, 3]
        invalid = c.call(
            "cpp_metadata",
            items=roots + [dict(addr=hex(ea + 720), kind="locator")],
            materialize=True,
            preview=False,
        )
        assert not invalid["applied"] and invalid["reason"]
        assert (
            c.python(
                f"print(ida_bytes.is_unknown(ida_bytes.get_flags({ea})),bool(ida_name.get_ea_name({ea})))"
            )
            == "True False"
        )
        if wide:
            empty = c.call(
                "cpp_metadata",
                items=[dict(kind="fh4", addr=hex(ea + 720), start=roots[-1]["start"])],
                preview=False,
            )
            assert not empty["applied"] and empty["reason"]
        result = c.call("cpp_metadata", items=roots, materialize=True, preview=False)
        assert result["applied"], str(result)[-450:]
        assert all("record" in row for row in result["rows"]), str(result)[:800]
        assert c.python(f"print(ida_name.get_ea_name({ea + 64}))") == "keepThisMap"
        for row in result["rows"]:
            assert (
                c.python(f"print(ida_name.get_ea_name({row['addr']}),ida_bytes.get_item_size({row['addr']}))")
                == f"{row.get('label', 'keepThisMap')} {row['size']}"
            )
        assert c.call("undo_annotations", undo_token=result["undo_token"])["rolled_back"]
        assert (
            c.python(
                f"print(ida_bytes.is_unknown(ida_bytes.get_flags({ea})),bool(ida_name.get_ea_name({ea})))"
            )
            == "True False"
        )
        c.python(f"assert ida_name.set_name({ea + 900},'Mcp_TryBlockMap_100060')")
        failed = c.call("cpp_metadata", items=roots, materialize=True, preview=False)
        assert not failed["applied"] and failed["rolled_back"], str(failed)[-400:]
        assert (
            c.python(
                f"print(ida_bytes.is_unknown(ida_bytes.get_flags({ea})),bool(ida_name.get_ea_name({ea})))"
            )
            == "True False"
        )


def test_metadata32(build):
    check_metadata(build, "x86")


def test_metadata64(build):
    check_metadata(build, "x64")


def test_sdk_adapter(build):
    import re

    with database(build("decomp_coverage", optimization="/Od"), create=True) as (c, _):
        health = c.call("server_health")
        release = c.python("print(idaapi.get_kernel_version())")
        assert health["ida_version"] == release
        version = re.match(r"[0-9]+[.][0-9]+", release)[0]
        assert health["sdk_adapter"] == ("ida-" + version if version in ("9.0", "9.1", "9.2", "9.3", "9.4", "9.5") else "generic")
        addr = exports(c)["read_tag"]
        for signature in ("int __cdecl(int amount, int size)", "int __cdecl read_tag(int amount, int size)"):
            c.edit("set_type", edits=dict(kind="function", addr=addr, signature=signature))
            rendered = c.python(f"print(idc.get_type({addr}))")
            assert "amount" in rendered and "size" in rendered, rendered
