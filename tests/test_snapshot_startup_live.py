"""Verify real idat startup loss, corruption and comparison failures on disposable snapshots."""
import pytest

from test_decomp_scan_gui import build as build, check_strict_save, live_session, pytestmark as pytestmark


@pytest.mark.parametrize("fault", ["empty", "partial", "permanent", "comparison", "changed", "after_recovery"])
def test_second_startup(build, tmp_path, fault):
    target = tmp_path / "original.i64"
    target.write_bytes(b"previous")
    with live_session(build("decomp_callsite")) as c:
        version = str(c.call("server_health")["ida_version"])
        affected = version.startswith(("9.4", "9.5"))
        # Instrument the private verifier only, never the IDA session being saved.
        # It must keep using the same repacked IDB across all launches.
        hook = f'''from pathlib import Path
marker = Path(os.environ["IDA_VERIFY_RESULT"]).with_name("launch_index")
launch = int(marker.read_text()) + 1 if marker.exists() else 1
marker.write_text(str(launch))
fault = {fault!r}
if launch == 2 or (launch > 2 and fault == "permanent"):
    if fault != "comparison":
        read_input_fingerprint = lambda: None
        if fault != "partial":
            ida_nalt.get_root_filename = lambda: None
    if fault == "changed":
        # Simulate another writer touching the packed file before discard.
        import idc
        os.utime(idc.get_idb_path(), (1000000000, 1000000000))
stage = "initial"'''
        compare = '''out["decompilation"]=compare_decompilations(expected, observed)'''
        drift = compare + '''
        if (fault == "comparison" and launch == 2) or (fault == "after_recovery" and launch == 4):
            out["decompilation"]["ok"] = False'''
        c.python(f'''from ida_auto_mcp.tools import database as d
d._VERIFY_SCRIPT = d._VERIFY_SCRIPT.replace('stage = "initial"', {hook!r}).replace({compare!r}, {drift!r})''')
        result = c.call_result("idb_save", path=str(target), verify_decompilation="all", timeout_sec=180)
        proof = result["verification"]
        if fault == "empty" and affected:
            check_strict_save(result)
            assert proof["discarded_startups"] == [2]
            assert proof["launches"] == 4 and proof["verified_launches"] == [3, 4]
            assert target.read_bytes() != b"previous"
        else:
            assert not result["ok"] and proof["reason"] == "second_open_failed", result
            assert proof["opens"] == (4 if affected and fault in ("after_recovery", "permanent") else 2), result
            assert target.read_bytes() == b"previous"
            if fault == "comparison" or (affected and fault == "after_recovery"):
                assert proof["second_reason"] == "decompilation_mismatch", proof
        assert not list(tmp_path.glob(".ida-save-*"))
