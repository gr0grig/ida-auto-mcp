from test_decomp_scan_gui import build as build, live_session, pytestmark as pytestmark


def test_failed_global_resize_reports_both_rows(build):
    with live_session(build("decomp_callsite", "x64")) as c:
        addr=int(c.exports['active_kernel'],16)
        ea=int(c.python(f"""import ida_bytes as b,ida_segment as seg,ida_nalt as n,idc
ea=seg.getseg({addr}).end_ea-64
assert all(not idc.get_name(ea+i) for i in range(32))
b.del_items(ea,0,32)
b.patch_bytes(ea,b"0123456789abcdef0"+bytes(15))
assert b.create_strlit(ea,18,n.STRTYPE_C)
print(ea)"""))
        edits=[dict(kind="global",addr=hex(ea+off),ty=t,allow_resize=True,preview=False) for off,t in [(0,'const char[16]'),(16,'const wchar_t[5]')]]
        rows=c.call("set_type",edits=edits,timeout_sec=120,max_output_chars=0)
        first, second = rows
        assert first["declaration_verified"] and not first["layout_matches"] and not first["ok"]
        assert first["declared_size"] == 16 and first["physical_size"] == 18
        assert not second["ok"] and "inside the item" in second["error"]
        # The next row must also run when it has a valid independent target.
        edits[1]["addr"] = hex(ea + 32)
        first, second = c.call("set_type", edits=edits, timeout_sec=120, max_output_chars=0)
        assert not first["ok"] and second["ok"] and second["physical_size"] == 10
        assert c.python(f"print(idc.get_item_size({ea}))") == "18"
