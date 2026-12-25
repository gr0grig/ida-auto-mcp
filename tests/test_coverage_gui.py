"""Disposable synthetic IDBs for follow-up coverage."""

# ruff: noqa: F401, F811
from test_gui_exit import gui, build, pytestmark
from test_recovery_tools_gui import exports


def test_infer_record(build):
    with gui(build("decomp_coverage", optimization="/Od"), create=True) as (c, path):
        a = exports(c)
        src = [dict(addr=a[n], argument=0) for n in ("read_tag", "write_tag")]
        rows = c.call("infer_record", name="Header", sources=src, names={"8": "tag"}, preview=False)
        assert rows["applied"] and rows["offsets"]["tag"] == 8, str(rows)
        assert rows["accesses"][-1]["count"] == 2 and rows["accesses"][-1]["writes"] == 1
        src.append(dict(addr=a["read_short"], argument=0))
        result = c.call("infer_record", name="Conflict", sources=src, preview=False)
        assert not result["applied"] and result["conflicts"][0]["offset"] == 8


def test_boundaries_and_alignment(build):
    with gui(build("decomp_coverage", optimization="/Od"), create=True) as (c, path):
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


def test_export_and_custom_records(build, tmp_path, monkeypatch):
    import json

    monkeypatch.setenv("IDA_AUTO_MCP_EXPORT_DIR", str(tmp_path))
    with gui(build("decomp_coverage", optimization="/Od"), create=True) as (c, path):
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
    with gui(build("decomp_coverage", optimization="/Od"), create=True) as (c, path):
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
    with gui(build("decomp_workflow", optimization="/Od"), create=True) as (c, path):
        addr = exports(c)["via_field"]
        site = c.python(
            f"print(hex(next(e for e in idautils.FuncItems({addr}) if idc.get_operand_value(e,1)==4096)))"
        )
        c.call("operand_offset", addr=site, operand=1, action="apply", base="0x10000000", target="0x10001000")
        rows = c.scan(addrs=addr, kinds="offset_without_load")["findings"]
        assert rows and rows[0]["ea"] == site, str(rows)
        report = c.call("register_evidence", addrs=addr)["rows"][0]
        assert not report["image_offsets"] and report["offsets_without_load"][0]["target"] == "0x10001000"
