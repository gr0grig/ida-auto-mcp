"""End-to-end signature recognition across closed IDBs."""
from test_decomp_scan_gui import build as build, live_session, pytestmark as pytestmark
from test_reuse_bench import source
from test_bulk_evidence_live import reject


def hide(c,entries):
    c.python("import ida_name\nfor ea in "+repr([int(a,16) for a in entries])+":\n assert ida_name.set_name(ea,'',ida_name.SN_NOWARN)")
    c.call("analysis_wait")


def test_recognizer(build,tmp_path,monkeypatch):
    monkeypatch.setenv("IDA_AUTO_MCP_REUSE_DIR",str(tmp_path/"local"))
    monkeypatch.setenv("IDA_AUTO_MCP_LIBRARY_DIR",str(tmp_path/"old"))
    args = dict(collection="ref")
    with live_session(source(build,tmp_path,"A")) as c:
        entries = [c.exports[f"record{i}"] for i in range(48)]
        assert c.call("name_library",action="export",library="ref",addrs=entries)["exported"]==48
        assert c.call("knowledge_store",**args,addrs=entries,reviewer="test",metadata=False,
                      retain_material=True)["stored"] == 48
        assert c.call("knowledge_control",**args,action="export",filename="portable")["records"]==48
        assert c.call("knowledge_stats",**args)["retained"]==48
    with live_session(source(build,tmp_path,"B")) as c:
        entries = [c.exports[f"record{i}"] for i in range(48)]
        hide(c,entries)
        assert c.call("knowledge_index",**args,addrs=entries)["changed"]==entries
        assert c.call("knowledge_index",**args,addrs=entries)["unchanged"]==48
        page = c.call("knowledge_restore",**args,summary=True)
        assert page["totals"]["exact"] == 48, page
        result = c.call("knowledge_restore",**args,addrs=entries,count=3)
        assert result["next_offset"]==3 and result["totals"]=={"exact":48}
        assert [r["name"] for r in result["rows"].values()] == ["record0","record1","record2"]
        addr = entries[0]
        legacy = c.call("knowledge_restore",**args,addrs=addr,legacy=True)
        assert legacy["rows"][addr]["legacy_names"]==["record0"]
        c.call("knowledge_control",collection="hints",action="import",filename="portable")
        reject(c,"knowledge_lookup",collection="hints",addrs=addr)
        key = c.call("knowledge_control",collection="hints",action="trust")["checksum"]
        c.call("knowledge_control",collection="hints",action="trust",confirm=key)
        assert c.call("knowledge_lookup",collection="hints",addrs=addr)["rows"][addr]["status"]=="review"
        c.python(f"assert ida_bytes.patch_byte({addr}+6, ida_bytes.get_byte({addr}+6)^1)")
        c.call("analysis_wait")
        assert c.call("knowledge_index",**args,addrs=entries)["changed"]==[addr]
        assert c.call("knowledge_lookup",**args,addrs=addr)["rows"][addr]["status"]=="unknown"


def wrappers(build,tmp_path,variant):
    path = tmp_path / (variant+".c")
    pad = "" if variant=="A" else "__declspec(dllexport) int extra(int x){return x*5;}"
    label = "different" if variant=="C" else "helper"
    path.write_text(f"""
__declspec(dllexport) __declspec(noinline) int {label}(int v) {{ return v*11 + 12; }}
{pad}
__declspec(dllexport) int outer(int x) {{ return {label}(x+7)+1; }}
""",encoding="ascii")
    return build(str(path),optimization="/Od")


def test_reference_binding(build,tmp_path,monkeypatch):
    monkeypatch.setenv("IDA_AUTO_MCP_REUSE_DIR",str(tmp_path/"local"))
    with live_session(wrappers(build,tmp_path,"A")) as c:
        assert c.call("knowledge_store",collection="lib",reviewer="owner",retain_material=True,
                      metadata=False,addrs=c.exports["outer"])["stored"]==1
    for variant in ["B","C"]:
        with live_session(wrappers(build,tmp_path,variant)) as c:
            addr = c.exports["outer"]
            row = c.call("knowledge_lookup",collection="lib",addrs=addr,details=True)["rows"][addr]
            if variant=="C":
                assert row["status"]=="review" and "references" in row["reason"]
            else:
                assert row["status"]=="normalized",row
