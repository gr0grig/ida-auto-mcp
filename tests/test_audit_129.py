"""Record replacement and metadata cache regressions on private IDA copies."""

import pytest

from test_review_10_cases import (
    copy_case as copy_case,
    live_session,
    pytestmark as pytestmark,
)


def test_9_put_bytes_without_patch_notification(copy_case):
    with live_session(copy_case("declare_fwd_qualified"), load_exports=False) as c:
        c.python("""base=0x50000000
assert ida_segment.add_segm(0,base,base+4096,'testcache','DATA')
ida_bytes.put_bytes(base+128,b'AlphaTestCacheString\\x00')
assert idc.set_name(base+128,'testcache_global')""")
        assert c.call("analysis_wait")["finished"]
        c.call("refresh_caches")

        def matches():
            return c.call("find_regex", pattern="TestCacheString")["matches"]

        def status():
            return c.call("server_health")["metadata_caches"]

        assert matches() == [{"addr": "0x50000080", "string": "AlphaTestCacheString"}]
        assert all(not row["cache_dirty"] for row in status().values())
        # put_bytes bypasses byte_patched. No explicit cache refresh or
        # preliminary health query should be needed to see the new contents.
        c.python("ida_bytes.put_bytes(0x50000080,b'Bravo')")
        assert matches() == [{"addr": "0x50000080", "string": "BravoTestCacheString"}]
        assert not status()["strings"]["cache_dirty"]
        c.python("ida_bytes.put_bytes(0x50000080,b'Gamma')")
        assert all(
            row["cache_dirty"] and row["cache_age_sec"] is None
            for row in status().values()
        )
        assert matches() == [{"addr": "0x50000080", "string": "GammaTestCacheString"}]


@pytest.mark.parametrize("size", [24, 8])
def test_28_record_substitution(copy_case, size):
    with live_session(copy_case("rtti_items_split"), load_exports=False) as c:
        c.declare(f"struct Replacement {{ int x[{size // 4}]; }};")
        c.python("""ea=0x180851D88
t=ida_typeinf.tinfo_t()
assert ida_nalt.get_tinfo(t,ea) and t.get_size()==24
assert ida_bytes.del_items(ea,ida_bytes.DELIT_SIMPLE,24)
assert ida_bytes.create_struct(ea,24,t.get_tid())
assert ida_nalt.set_tinfo(ea,t)""")
        assert c.call("analysis_wait")["finished"]
        row = c.call_result(
            "py_eval",
            code=f"""ea=0x180851D88
t=ida_typeinf.get_idati().get_named_type('Replacement')
assert ida_bytes.del_items(ea,ida_bytes.DELIT_SIMPLE,24)
assert ida_bytes.create_struct(ea,t.get_size(),t.get_tid())
assert ida_nalt.set_tinfo(ea,t)
assert ida_bytes.get_item_size(ea)=={size} and idc.get_type(ea)=='Replacement'""",
        )
        assert not row["stderr"] and row.get("status") == "integrity_failed", row
        report = row["data_integrity"]
        assert report["complete"] and report["affected"] == report["mismatches"] == 1
        (ex,) = report["examples"]
        assert (
            ex["type"] == "RTTICompleteObjectLocator"
            and ex["current_type"] == "Replacement"
        )
        assert (
            ex["addr"] == "0x180851d88"
            and ex["declared"] == 24
            and ex["physical"] == size
        )
        # A verified request at the same head is intentional.
        (edited,) = c.call(
            "set_type",
            edits=dict(
                kind="global",
                addr=ex["addr"],
                ty="RTTICompleteObjectLocator",
                expected_size=24,
            ),
        )
        assert (
            edited["ok"]
            and edited["stored_type"].removeprefix("struct ")
            == "RTTICompleteObjectLocator"
        ), edited
        assert edited["layout_matches"] and edited["declaration_verified"]
        c.python("""ea=0x180851D88
t=ida_typeinf.tinfo_t()
assert ida_nalt.get_tinfo(t,ea) and t.get_size()==24
assert ida_bytes.get_item_size(ea)==24 and ida_bytes.is_struct(ida_bytes.get_flags(ea))
assert t.equals_to(ida_typeinf.get_idati().get_named_type('RTTICompleteObjectLocator'))""")


def test_44_short_payload_after_valid_header(copy_case, monkeypatch):
    from ida_auto_mcp.identity import open_evidence
    from ida_auto_mcp.tools import database, idalib
    from test_decomp_scan_gui import HEADLESS, IdalibManager, InstanceRegistry

    if not HEADLESS:
        pytest.skip("Checks headless startup")
    path = copy_case("ad_verify_nodigest")
    assert open_evidence(path)["reason"] == "undetermined"
    with path.open("r+b") as output:
        output.truncate(1024 * 1024)
    manager = IdalibManager(InstanceRegistry())
    monkeypatch.setattr(idalib, "_get_manager", lambda: manager)
    monkeypatch.setattr(
        manager, "_spawn_worker", lambda *a: pytest.fail("Started worker")
    )
    result = idalib.idalib_open(dict(input_path=str(path), persistent=True))
    assert result["attempts"] == 0 and "native_status" not in result, result
    assert (
        result["reason"]
        == result["open_evidence"]["before"]["reason"]
        == "truncated_payload"
    )
    assert "1048576" in result["error"]
    verify = database.dispatch(None, "idb_verify", dict(path=str(path)))
    assert (
        not verify["ok"]
        and verify["opens"] == 0
        and verify["reason"] == result["reason"]
    ), verify
    assert verify["open_evidence"]["source"] == result["open_evidence"]["before"]
    assert path.stat().st_size == 1024 * 1024


def test_28_physical_layout_without_explicit_type(copy_case):
    with live_session(copy_case("rtti_items_split"), load_exports=False) as c:
        c.declare("struct FirstLayout { int x[6]; }; struct NextLayout { int y[6]; };")
        c.python(
            "assert ida_segment.add_segm(0,0x50000000,0x50001000,'layouts','DATA')"
        )
        assert c.call("analysis_wait")["finished"]

        def write(name):
            result = c.call_result(
                "py_eval",
                code=f"""ea=0x50000080
tid=ida_typeinf.get_named_type_tid('{name}')
assert ida_bytes.del_items(ea,ida_bytes.DELIT_SIMPLE,24)
assert ida_bytes.create_struct(ea,24,tid)
ida_nalt.del_tinfo(ea)
assert not ida_nalt.get_tinfo(ida_typeinf.tinfo_t(),ea)
assert ida_nalt.get_strid(ea)==tid and ida_bytes.get_item_size(ea)==24""",
            )
            assert not result["stderr"], result
            return result

        assert not write("FirstLayout").get("error")
        changed = write("NextLayout")
        assert changed.get("status") == "integrity_failed", changed
        (loss,) = changed["data_integrity"]["examples"]
        assert loss["type"] == "FirstLayout" and loss["declaration_lost"]
        assert not write("NextLayout").get("error")
