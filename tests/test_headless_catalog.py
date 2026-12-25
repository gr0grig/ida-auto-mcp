"""Live headless catalogue checks on disposable IDBs only."""

# ruff: noqa: F401, F811
import pytest
from test_decomp_scan_gui import HEADLESS
from test_original_cases import build, pytestmark, sample


def test_search_text_and_read_back(build):
    with sample(build) as c:
        base = int(c.exports["blob"], 0) + 128
        text = "Я,IDА"
        narrow = text.encode("utf-8") + b"\0"
        wide = text.encode("utf-16le") + b"\0\0"
        raw = narrow * 2 + wide
        c.python(f"ida_bytes.patch_bytes({base}, {raw!r})")
        addrs = [hex(base + i * len(narrow)) for i in range(3)]
        quoted = f'"{text}"'
        (first,) = c.call("find_bytes", patterns=quoted, limit=1)
        assert first["matches"] == addrs[:1] and first["cursor"] == {"next": 1}, first
        (last,) = c.call("find_bytes", patterns=quoted, limit=1, offset=first["cursor"]["next"])
        assert last["matches"] == addrs[1:2] and last["cursor"] == {"done": True}, last
        invalid, wildcard, utf16 = c.call(
            "find_bytes", patterns=["ZZ", "D0 ?? 2C 49 44 D0 90 00", "L" + quoted]
        )
        assert invalid["error"] and invalid["matches"] == []
        assert wildcard["matches"] == addrs[:2] and utf16["matches"] == addrs[2:]
        for addr, encoding in zip(addrs, ("utf-8", "utf-8", "utf-16le")):
            (row,) = c.call("get_string", addrs=addr, encoding=encoding)
            assert row["value"] == text
        (row,) = c.call("get_bytes", regions=dict(addr=addrs[0], size=len(raw)))
        assert bytes(int(v, 16) for v in row["data"].split()) == raw
        values = c.call("get_int", queries=[dict(addr=addrs[0], ty=t) for t in ("i16le", "u16be")])
        assert [x["value"] for x in values] == [
            int.from_bytes(raw[:2], "little", signed=True),
            int.from_bytes(raw[:2], "big"),
        ]


@pytest.mark.skipif(not HEADLESS, reason="Checks refusal on managed IDALib sessions")
def test_gui_commands_reject_managed_session(build):
    with sample(build) as c:
        info = c.call("server_health")
        assert c.call_result("instance_dialogs") == {"error": "Requires an IDA GUI"}
        reply = c.server.server.registry.methods["tools/call"](
            "ida_close", dict(instance_id=c.instance, expected_path=info["idb_path"])
        )
        assert reply["isError"] and "ida_close requires a GUI instance" in str(reply), reply
        assert c.call("server_health")["idb_path"] == info["idb_path"]
        assert c.python("print(int(idaapi.is_idaq()))") == "0"


def test_diff_before_after_roundtrip(build):
    with sample(build) as c:
        addr = c.exports["read_index"]

        def rename(name, **options):
            return c.call(
                "diff_before_after", addr=addr, action="rename_func", action_args={"name": name}, **options
            )

        changed = rename("readTableIndex")
        assert changed["changes_detected"] and "read_index(" in changed["before"]
        assert "readTableIndex(" in changed["after"] and "read_index(" not in changed["after"]
        rejected = c.call_result(
            "diff_before_after",
            addr=addr,
            action="rename_func",
            action_args={"name": "unexpected"},
            format="unified",
            context_lines=-1,
        )
        assert "nonnegative" in rejected["error"]
        again = rename("readTableIndex", format="unified", context_lines=0)
        assert not again["changes_detected"] and "diff" not in again
        restored = rename("read_index", format="unified", context_lines=0)
        assert restored["changes_detected"] and "before" not in restored and "after" not in restored
        lines = restored["diff"].splitlines()
        assert lines[:2] == ["--- before", "+++ after"]
        assert any(line.startswith("-") and "readTableIndex(" in line for line in lines)
        assert any(line.startswith("+") and "read_index(" in line for line in lines)
        assert c.python(f"print(ida_name.get_name({addr}))") == "read_index"


def test_candidate_requires_independent_code_entries(build):
    with sample(build) as c:
        table = int(c.exports["blob"], 0) + 128
        c.python(f"""import ida_segment, ida_ua, ida_xref as xr, ida_bytes as b, ida_funcs as f
assert ida_segment.add_segm(0,0x5000,0x5100,'leaf_targets','CODE')
ida_segment.set_segm_addressing(ida_segment.getseg(0x5000),1)
for ea in (0x5000,0x5010):
    b.put_bytes(ea,b'\\x90\\xc3')
    assert ida_ua.create_insn(ea)==1 and ida_ua.create_insn(ea+1)==1
    assert not f.get_func(ea)
for off,target in [(0,0x5000),(4,0x5011)]:
    b.del_items({table}+off,0,4)
    b.patch_dword({table}+off,target)
    assert b.create_dword({table}+off,4)
    assert xr.add_dref({table}+off,target,xr.dr_O|xr.XREF_USER)
assert xr.add_dref({c.exports["read_index"]},{table},xr.dr_O|xr.XREF_USER)""")

        def inspect(candidates=True):
            return c.call("cpp_evidence", addr=hex(table), include_candidates=candidates)

        # IDA 9.0 GUI can create a nullsub for a dref to the RET. Force the
        # same state on other releases, including workers with no GUI.
        c.python("""import ida_funcs as f, ida_bytes as b
if not f.get_func(0x5011):
    assert f.add_func(0x5011, 0x5012)
assert f.get_func(0x5011).start_ea == 0x5011
assert b.is_flow(b.get_flags(0x5011))""")
        result = inspect()
        assert not result["recognized"], result
        c.python(f"""import ida_xref as xr, ida_bytes as b
xr.del_dref({table + 4},0x5011)
b.patch_dword({table + 4},0x5010)""")
        assert not inspect()["recognized"]  # Missing reference from the slot.
        c.python(f"import ida_xref as xr; assert xr.add_dref({table + 4},0x5010,xr.dr_O|xr.XREF_USER)")
        assert not inspect(False)["recognized"]
        table_info = inspect()
        assert table_info["evidence"] == "function_table_candidate", table_info
        assert [(r["target"], r["function_start"]) for r in table_info["slots"][:2]] == [
            ("0x5000", False),
            ("0x5010", False),
        ]
        c.python("assert all(not ida_funcs.get_func(ea) for ea in (0x5000,0x5010))")
