"""End-to-end signature recognition across closed IDBs."""

from test_decomp_scan_gui import build as build, live_session, pytestmark as pytestmark
from test_reuse_bench import source
from test_bulk_evidence_live import reject


def hide(c, entries):
    c.python(
        "import ida_name\nfor ea in "
        + repr([int(a, 16) for a in entries])
        + ":\n assert ida_name.set_name(ea,'',ida_name.SN_NOWARN)"
    )
    c.call("analysis_wait")


def test_recognizer(build, tmp_path, monkeypatch):
    monkeypatch.setenv("IDA_AUTO_MCP_REUSE_DIR", str(tmp_path / "local"))
    monkeypatch.setenv("IDA_AUTO_MCP_LIBRARY_DIR", str(tmp_path / "old"))
    args = dict(collection="ref")
    with live_session(source(build, tmp_path, "A")) as c:
        entries = [c.exports[f"record{i}"] for i in range(48)]
        assert c.call("name_library", action="export", library="ref", addrs=entries)["exported"] == 48
        assert (
            c.call(
                "knowledge_store",
                **args,
                addrs=entries,
                reviewer="test",
                metadata=False,
                retain_material=True,
            )["stored"]
            == 48
        )
        assert c.call("knowledge_control", **args, action="export", filename="portable")["records"] == 48
        assert c.call("knowledge_control", action="list")["technology"] == "IMPRINT"
        assert (
            c.call(
                "knowledge_store",
                collection="from_legacy",
                legacy="ref",
                reviewer="owner",
                addrs=entries[:2],
                metadata=False,
            )["stored"]
            == 2
        )
        assert c.call("knowledge_stats", **args)["retained"] == 48
    with live_session(source(build, tmp_path, "B")) as c:
        entries = [c.exports[f"record{i}"] for i in range(48)]
        hide(c, entries)
        assert c.call("knowledge_index", **args, addrs=entries)["changed"] == entries
        assert c.call("knowledge_index", **args, addrs=entries)["unchanged"] == 48
        page = c.call("knowledge_restore", **args, summary=True)
        assert page["totals"]["exact"] == 48, page
        result = c.call("knowledge_restore", **args, addrs=entries, count=3)
        assert result["next_offset"] == 3 and result["totals"] == {"exact": 48}
        assert [r["name"] for r in result["rows"].values()] == ["record0", "record1", "record2"]
        addr = entries[0]
        legacy = c.call("knowledge_restore", **args, addrs=addr, legacy=True)
        assert legacy["rows"][addr]["legacy_names"] == ["record0"]
        c.call("knowledge_control", collection="hints", action="import", filename="portable")
        reject(c, "knowledge_lookup", collection="hints", addrs=addr)
        key = c.call("knowledge_control", collection="hints", action="trust")["checksum"]
        c.call("knowledge_control", collection="hints", action="trust", confirm=key)
        assert c.call("knowledge_lookup", collection="hints", addrs=addr)["rows"][addr]["status"] == "review"
        first = c.call("knowledge_lookup", collection="hints", addrs=entries, hints=True, max_output_chars=0)
        assert list(first["rows"]) == entries[:16] and first["next_offset"] == 16
        candidate = first["rows"][addr]
        assert candidate["status"] == "review" and candidate["hints"][candidate["evidence"]]["review_only"]
        assert "material" not in candidate["hints"][candidate["evidence"]]
        second = c.call(
            "knowledge_lookup",
            collection="hints",
            addrs=entries,
            hints=True,
            offset=first["next_offset"],
            max_output_chars=0,
        )
        assert list(second["rows"]) == entries[16:32]
        reject(c, "knowledge_apply", collection="hints", addrs=addr, fields=["name"])
        c.python(f"assert ida_bytes.patch_byte({addr}+6, ida_bytes.get_byte({addr}+6)^1)")
        c.call("analysis_wait")
        assert c.call("knowledge_index", **args, addrs=entries)["changed"] == [addr]
        assert c.call("knowledge_lookup", **args, addrs=addr)["rows"][addr]["status"] == "unknown"


def wrappers(build, tmp_path, variant):
    path = tmp_path / (variant + ".c")
    pad = "" if variant == "A" else "__declspec(dllexport) int extra(int x){return x*5;}"
    label = "different" if variant == "C" else "helper"
    path.write_text(
        f"""
__declspec(dllexport) __declspec(noinline) int {label}(int v) {{ return v*11 + 12; }}
{pad}
__declspec(dllexport) int outer(int x) {{ return {label}(x+7)+1; }}
""",
        encoding="ascii",
    )
    return build(str(path), optimization="/Od")


def test_reference_binding(build, tmp_path, monkeypatch):
    monkeypatch.setenv("IDA_AUTO_MCP_REUSE_DIR", str(tmp_path / "local"))
    with live_session(wrappers(build, tmp_path, "A")) as c:
        assert (
            c.call(
                "knowledge_store",
                collection="lib",
                reviewer="owner",
                retain_material=True,
                metadata=False,
                addrs=c.exports["outer"],
            )["stored"]
            == 1
        )
    for variant in ["B", "C"]:
        with live_session(wrappers(build, tmp_path, variant)) as c:
            addr = c.exports["outer"]
            row = c.call("knowledge_lookup", collection="lib", addrs=addr, details=True, hints=True)["rows"][
                addr
            ]
            only = next(iter(row["hints"].values()))
            assert only["review_only"] and not only["metadata"]
            assert only["source_refs"][0]["name"] == "helper" and "locals" not in only
            if variant == "C":
                assert row["status"] == "review" and "references" in row["reason"]
            else:
                assert row["status"] == "normalized", row


def test_guarded_apply(build, tmp_path, monkeypatch):
    monkeypatch.setenv("IDA_AUTO_MCP_REUSE_DIR", str(tmp_path / "local"))
    with live_session(source(build, tmp_path, "A", 3)) as c:
        addr = c.exports["record0"]
        c.python(f"assert idc.set_func_cmt({addr},'Reviewed reference',1)")
        c.types(record0="unsigned int __cdecl record0(unsigned int arg);")
        c.call("analysis_wait")
        assert (
            c.call(
                "knowledge_store",
                collection="ref",
                reviewer="owner",
                addrs=addr,
                external_library="fixture",
                retain_material=True,
            )["stored"]
            == 1
        )
    with live_session(source(build, tmp_path, "B", 3)) as c:
        addr = c.exports["record0"]
        hide(c, [addr])
        args = dict(
            collection="ref", addrs=addr, fields=["name", "comments", "library", "prototype", "types"]
        )
        token = c.call("knowledge_apply", **args)["token"]
        c.python(f"assert idc.set_func_cmt({addr},'Do not replace',1)")
        reject(c, "knowledge_apply", **args, token=token)
        c.call("analysis_wait")
        row = c.call("knowledge_lookup", collection="ref", addrs=addr, hints=True)["rows"][addr]
        hint = row["hints"][row["evidence"]]
        assert hint["library"] == "fixture" and hint["name"]["source"] == "record0"
        assert "arg" in hint["prototype"]["source"]
        assert hint["repeatable_comment"] == dict(
            source="Reviewed reference", current="Do not replace", state="conflict"
        )
        assert c.python(f"print(idc.get_func_cmt({addr},1))") == "Do not replace"
        c.python(f"assert idc.set_func_cmt({addr},'',1)")
        token = c.call("knowledge_apply", **args)["token"]
        result = c.call("knowledge_apply", **args, token=token)
        assert result["applied"] and result["verified"] >= 1, result
        c.python(f"""
assert idc.get_func_cmt({addr},1)=='Reviewed reference'
assert idc.get_func_name({addr})=='record0'
assert idc.get_func_flags({addr}) & ida_funcs.FUNC_LIB
assert idc.get_type({addr})
""")
        reject(c, "knowledge_apply", **args, token=token)
        assert c.call("knowledge_stats", collection="ref")["applications"][0]["state"] == "applied"
        assert (
            c.call(
                "knowledge_store",
                collection="derived",
                reviewer="owner",
                addrs=addr,
                retain_material=True,
                metadata=False,
            )["stored"]
            == 1
        )
        derived = c.call("knowledge_lookup", collection="derived", addrs=addr, details=True)["rows"][addr]
        assert derived["status"] == "review" and next(iter(derived["sources"].values()))["parents"]
        again = c.call("knowledge_apply", **args)
        assert c.call("knowledge_apply", **args, token=again["token"])["unchanged"]


def test_rollback_and_revoke(build, tmp_path, monkeypatch):
    monkeypatch.setenv("IDA_AUTO_MCP_REUSE_DIR", str(tmp_path / "local"))
    with live_session(source(build, tmp_path, "A", 3)) as c:
        addr = c.exports["record0"]
        c.call(
            "knowledge_store",
            collection="saved",
            reviewer="owner",
            addrs=addr,
            retain_material=True,
            metadata=False,
        )
        hide(c, [addr])
        args = dict(collection="saved", addrs=addr, fields=["name"])
        reject(c, "knowledge_apply", collection="saved", addrs=addr, fields=["library"])
        c.python("""
from ida_auto_mcp.ida_mcp import api_knowledge as k
k._real = k._verify
def fail(entries):
    stats = k._real(entries)
    if k._name(entries[0]) == "record0":
        raise ValueError("simulated failure after write")
    return stats
k._verify = fail
""")
        try:
            token = c.call("knowledge_apply", **args)["token"]
            result = c.call("knowledge_apply", **args, token=token)
            assert result["rolled_back"] and result["rollback_verified"], result
            assert c.python(f"print(idc.get_func_name({addr}))") != "record0"
        finally:
            c.python("from ida_auto_mcp.ida_mcp import api_knowledge as k; k._verify=k._real")
        token = c.call("knowledge_apply", **args)["token"]
        c.call("knowledge_control", collection="saved", action="revoke")
        reject(c, "knowledge_apply", **args, token=token)


def test_rank_changed_build(build, tmp_path, monkeypatch):
    from ida_auto_mcp.tools.build_match import fingerprint

    monkeypatch.setenv("IDA_AUTO_MCP_REUSE_DIR", str(tmp_path / "local"))

    def compile_variant(tag, shift):
        path = tmp_path / (tag + ".c")
        path.write_text(
            "\n".join(
                f"__declspec(dllexport) unsigned fun{i}(unsigned x){{"
                f"x*= {751 + i}; x^={205 + i}; x+= {shift}; return x / {21 + i};}}"
                for i in range(8)
            )
        )
        return build(str(path), optimization="/Od")

    def sketches(c, entries):
        import json

        chunks = json.loads(
            c.python(f"""
import idautils,ida_bytes,json
print(json.dumps([[ida_bytes.get_bytes(a,b-a).hex() for a,b in idautils.Chunks(e)] for e in {[int(a, 16) for a in entries]}]))
""")
        )
        return [set(fingerprint(list(map(bytes.fromhex, parts)))[1]) for parts in chunks]

    with live_session(compile_variant("old", 101)) as c:
        entries = [c.exports[f"fun{i}"] for i in range(8)]
        original = sketches(c, entries)
        result = c.call(
            "knowledge_store",
            collection="sample",
            reviewer="owner",
            addrs=entries,
            metadata=False,
            ranking="semantic",
        )
        assert result["stored"] == 8
    with live_session(compile_variant("new", 102)) as c:
        entries = [c.exports[f"fun{i}"] for i in range(8)]
        hide(c, entries)
        changed = sketches(c, entries)
        page = c.call(
            "knowledge_lookup",
            collection="sample",
            addrs=entries,
            ranking="semantic",
            hints=True,
            max_output_chars=0,
        )
        base, after = [], []
        for i, addr in enumerate(entries):
            scores = [len(changed[i] & x) for x in original]
            base.append(1 + sum(s >= scores[i] for j, s in enumerate(scores) if i != j))
            row = page["rows"][addr]
            assert row["status"] == "review" and row["ranking"]
            assert all(row["hints"][rec["evidence"]]["review_only"] for rec in row["ranking"])
            after.append([x["name"] for x in row["ranking"]].index(f"fun{i}") + 1)
        print("RANK", base, after)
        assert max(after) == 1
        reject(c, "knowledge_apply", collection="sample", addrs=entries[0], fields=["name"])


def test_metadata_closure_and_strict_reopen(build, tmp_path, monkeypatch):
    import shutil

    monkeypatch.setenv("IDA_AUTO_MCP_REUSE_DIR", str(tmp_path / "local"))
    binary = build("decomp_extended", optimization="/Od")
    other = tmp_path / "second.dll"
    shutil.copyfile(binary, other)
    with live_session(binary) as c:
        addr = c.exports["read_index"]
        g = c.python(
            f"print(hex(next(r for i in idautils.FuncItems({addr}) for r in idautils.DataRefsFrom(i) if ida_bytes.get_item_size(r)==4)))"
        )
        c.declare(
            "enum Choice { CHOOSE = 19 };",
            "union Slot { int v; unsigned char bytes[4]; };",
            "struct Ledger { unsigned count:3; unsigned rest:29; Slot items[2]; };",
        )
        c.edit("set_type", edits=dict(addr=g, kind="global", ty="Choice"))
        c.python(f"assert ida_name.set_name({g},'globalChoice',ida_name.SN_NOWARN)")
        v = next(r for r in c.call("list_locals", addr=addr)["locals"] if not r["argument"] and r["name"])
        c.edit("set_type", edits=dict(addr=addr, kind="local", local_id=v["local_id"], ty="unsigned int"))
        assert c.call("rename", batch={"local": dict(func_addr=addr, old=v["local_id"], new="savedCount")})[
            "local"
        ][0]["ok"]
        c.call("analysis_wait")
        assert (
            c.call(
                "knowledge_store",
                collection="saved",
                reviewer="owner",
                addrs=addr,
                retain_material=True,
                types=["Ledger", "Choice"],
            )["stored"]
            == 1
        )
        c.call("knowledge_control", action="learn", collection="learned", include_material=True)
        warned = c.call("pseudocode_check", addrs=addr)
        assert not warned["page_clean"] and warned["issues"][addr]["warnings"]
        assert warned["imprint"]["skipped_reason"] == "page_not_clean"
        assert not c.call("knowledge_stats", collection="learned")["records"]
        c.types(observe="void __cdecl observe(volatile unsigned int *ptr);")
        c.call("analysis_wait")
        status = c.call("pseudocode_check", addrs=addr)
        assert status["page_clean"] and status["imprint"]["stored"] == 1, status
        assert c.call("knowledge_stats", collection="learned")["retained"] == 1
    saved = tmp_path / "checked.i64"
    with live_session(other) as c:
        assert c.call("knowledge_control", action="learning") == dict(
            enabled=True, collection="imprint_auto", include_material=False
        )
        automatic = c.call(
            "knowledge_lookup", collection="learned", addrs=addr, hints=True, max_output_chars=0
        )["rows"][addr]
        assert automatic["status"] == "review" and "token" not in automatic
        auto_hint = automatic["hints"][automatic["evidence"]]
        assert auto_hint["types"]["Choice"]["kind"] == "enum"
        assert any(r.get("name", {}).get("source") == "savedCount" for r in auto_hint["locals"])
        assert any(r.get("name", {}).get("source") == "globalChoice" for r in auto_hint["globals"])
        reject(c, "knowledge_apply", collection="learned", addrs=addr, fields=["locals"])
        lookup = dict(collection="saved", addrs=addr, max_output_chars=0)

        def hints():
            row = c.call("knowledge_lookup", **lookup, hints=True)["rows"][addr]
            assert row["status"] == "exact" and not row.get("token")
            item = row["hints"][row["evidence"]]
            assert item["metadata"] and item["review_only"]
            assert "prints" not in item and "keys" not in str(item)
            return item

        assert "hints" not in c.call("knowledge_lookup", **lookup)["rows"][addr]
        proposal = hints()
        layout = proposal["types"]
        assert layout["Ledger"]["size"] == 12 and layout["Ledger"]["state"] == "missing"
        fields = layout["Ledger"]["fields"]
        assert [(f["name"], f["offset_bits"], f["size_bits"]) for f in fields] == [
            ("count", 0, 3),
            ("rest", 3, 29),
            ("items", 32, 64),
        ]
        assert "Slot" in fields[2]["type"] and "[2]" in fields[2]["type"]
        assert layout["Slot"]["kind"] == "union"
        assert [f["offset_bits"] for f in layout["Slot"]["fields"]] == [0, 0]
        assert layout["Choice"]["members"] == [dict(name="CHOOSE", value=19)]
        glob = next(r for r in proposal["globals"] if r["source_id"] == g)
        assert glob["target_id"] == g and glob["name"]["source"] == "globalChoice"
        assert "Choice" in glob["type"]["source"] and glob["uses"]
        assert any(r["name"] == "globalChoice" for r in proposal["source_refs"])
        local = next(r for r in proposal["locals"] if r.get("name", {}).get("source") == "savedCount")
        assert local["target_id"] and local["name"]["state"] == "missing" and local["type"]["source"]
        assert local["uses"] and all(int(site, 16) >= int(addr, 16) for site in local["uses"])
        assert c.python(f"print(ida_name.get_name({g}))") != "globalChoice"
        assert "savedCount" not in c.call("decompile", addr=addr)["code"]
        assert c.python("import ida_typeinf as t;print(t.get_type_ordinal(None,'Ledger'))") == "0"
        args = dict(collection="saved", addrs=addr, fields=["types", "globals", "locals"])
        token = c.call("knowledge_apply", **args)["token"]
        result = c.call("knowledge_apply", **args, token=token)
        assert result["applied"], result.get("reason", result)
        assert c.python(f"print(ida_name.get_name({g}),idc.get_type({g}))") == "globalChoice Choice"
        assert "savedCount" in c.call("decompile", addr=addr)["code"]
        assert hints()["types"]["Ledger"]["state"] == "same"
        assert c.call("idb_save", path=str(saved), timeout_sec=240)["ok"]
    with live_session(saved) as c:
        assert (
            c.python("import ida_typeinf as t; print(t.get_idati().get_named_type('Ledger').get_size())")
            == "12"
        )
        assert "savedCount" in c.call("decompile", addr=addr)["code"]


def test_large(build, tmp_path, monkeypatch):
    import json
    import time

    size = 512
    monkeypatch.setenv("IDA_AUTO_MCP_REUSE_DIR", str(tmp_path / "local"))
    with live_session(source(build, tmp_path, "A", size), load_exports=False) as c:
        c.exports = json.loads(
            c.call(
                "py_eval",
                code="import idautils,json; print(json.dumps({n.lstrip('_'):hex(a) for _,_,a,n in idautils.Entries()}))",
                max_output_chars=0,
            )["stdout"]
        )
        entries = [c.exports[f"record{i}"] for i in range(size)]
        started = time.perf_counter()
        for i in range(0, size, 128):
            assert (
                c.call(
                    "knowledge_store",
                    collection="large",
                    reviewer="owner",
                    addrs=entries[i : i + 128],
                    count=128,
                    retain_material=True,
                    metadata=False,
                )["stored"]
                == 128
            )
        print("store", time.perf_counter() - started)
    with live_session(source(build, tmp_path, "B", size), load_exports=False) as c:
        c.exports = json.loads(
            c.call(
                "py_eval",
                code="import idautils,json; print(json.dumps({n.lstrip('_'):hex(a) for _,_,a,n in idautils.Entries()}))",
                max_output_chars=0,
            )["stdout"]
        )
        entries = [c.exports[f"record{i}"] for i in range(size)]
        hide(c, entries)
        started = time.perf_counter()
        page = c.call("knowledge_restore", collection="large", compact=True, count=500, max_output_chars=0)
        final = c.call(
            "knowledge_restore",
            collection="large",
            compact=True,
            offset=page["next_offset"],
            max_output_chars=0,
        )
        byaddr = {a: name for a, name, status in page["matches"] + final["matches"] if status == "exact"}
        assert byaddr == {a: f"record{i}" for i, a in enumerate(entries)}
        assert not final["next_offset"] and not final["errors"]
        print("recognized", len(byaddr), "seconds", time.perf_counter() - started)
    with live_session(build("decomp_scan")) as c:
        other = c.call("knowledge_restore", collection="large", summary=True)
        print("held out", other)
        assert not other["totals"].get("exact") and not other["totals"].get("normalized")


def test_learning_page(build, tmp_path, monkeypatch):
    monkeypatch.setenv("IDA_AUTO_MCP_REUSE_DIR", str(tmp_path / "local"))
    binary = source(build, tmp_path, "Auto", 3)
    with live_session(binary) as c:
        addr = c.exports["record0"]

        def check():
            return c.call("pseudocode_check", addrs=addr, include_digests=True)

        assert not (tmp_path / "local" / "knowledge.sqlite3").exists()
        site = c.python(
            f"print(hex(next(i for i in idautils.FuncItems({addr}) if idc.print_insn_mnem(i)=='imul')))"
        )
        result = c.call("set_comments", items=dict(addr=site, comment="Work note"))[0]
        assert result["ok"] and result["decompiler"], result
        c.types(record0="unsigned int __cdecl record0(unsigned int arg);")
        c.call("analysis_wait")
        initial = check()
        assert initial["page_clean"] and initial["imprint"]["stored"] == 1, initial
        assert initial["imprint"]["collection"] == "imprint_auto"
        assert initial["imprint"]["review_only"] and not initial["imprint"]["errors"]
        assert check()["imprint"]["unchanged"] == 1
        totals = c.call("knowledge_stats", collection="imprint_auto")
        assert totals["records"] == totals["automatic"] == 1 and totals["retained"] == 0
        assert not c.call("knowledge_control", action="pause")["enabled"]
        control = check()
        assert control["page_digest"] == initial["page_digest"]
        assert control["page_clean"] and "imprint" not in control, control
        assert c.call("knowledge_control", action="learn", collection="observed")["enabled"]
        c.python("""
from ida_auto_mcp.ida_mcp import api_pseudocode as p
p.orig = p.hx.decompile
p.n = 0
def count(ea,hf,flags):
    p.n+=1
    assert flags & p.hx.DECOMP_NO_CACHE
    return p.orig(ea,hf,flags)
p.hx.decompile=count
""")
        try:
            current = check()
            stats = current.pop("imprint")
            assert current == control and stats["stored"] == 1 and not stats["errors"], (current, stats)
            assert c.python("from ida_auto_mcp.ida_mcp import api_pseudocode as p;print(p.n)") == "2"
        finally:
            c.python("from ida_auto_mcp.ida_mcp import api_pseudocode as p;p.hx.decompile=p.orig")
        assert check()["imprint"]["unchanged"] == 1
        args = dict(collection="observed", addrs=addr)

        def lookup():
            return c.call("knowledge_lookup", **args, hints=True, max_output_chars=0)["rows"][addr]

        item = lookup()
        assert item["status"] == "review" and item["reason"] == "automatic observation"
        suggested = item["hints"][item["evidence"]]
        assert "Work note" in suggested["source_notes"][f"0+{int(site, 16) - int(addr, 16):#x}"]
        assert any(
            k.startswith("tree:") and "Work note" in str(val) for k, val in suggested["source_notes"].items()
        )
        assert suggested["automatic"] and suggested["prototype"]["state"] == "same"
        reject(c, "knowledge_apply", **args, fields=["name"])
        c.python(f"assert idc.set_func_cmt({addr},'Additional fact',1)")
        assert check()["imprint"]["stored"] == 1
        assert c.call("knowledge_stats", collection="observed")["records"] == 1
        c.python(f"assert idc.set_func_cmt({addr},'',1)")
        assert check()["imprint"]["unchanged"] == 1
        assert lookup()["hints"][lookup()["evidence"]]["repeatable_comment"]["source"] == "Additional fact"
        c.python(f"assert idc.set_func_cmt({addr},'Different fact',1)")
        conflict = check()["imprint"]
        assert conflict["conflicts"] == [addr]
        assert conflict["conflict_groups"] == [dict(indexes=[0], facts=[["comment", 1]], omitted=0)]
        assert lookup()["status"] == "conflict"
        c.python(f"assert idc.set_func_cmt({addr},'Must not be published',1)")
        broken = c.call("pseudocode_check", addrs=[addr, addr])
        assert not broken["page_clean"] and broken["imprint"]["skipped_reason"] == "page_not_clean"
        assert c.call("knowledge_stats", collection="observed")["automatic"] == 2
        path = c.python("print(idc.get_idb_path())")
        assert c.call("idb_save")["ok"]
    from pathlib import Path

    with live_session(Path(path)) as c:
        assert c.call("knowledge_control", action="learning")["collection"] == "observed"
        assert not c.call("knowledge_control", action="pause")["enabled"]
        assert "imprint" not in c.call("pseudocode_check", addrs=addr)
    with live_session(Path(path)) as c:
        assert not c.call("knowledge_control", action="learning")["enabled"]
        assert "imprint" not in c.call("pseudocode_check", addrs=addr)


def test_mixed_page_native_layouts(build, tmp_path, monkeypatch):
    """Warnings only exclude their own entries. Never parse native review hints as C."""
    monkeypatch.setenv("IDA_AUTO_MCP_REUSE_DIR", str(tmp_path / "reuse"))
    with live_session(source(build, tmp_path, "Mixed", 3)) as c:
        a, b = [c.exports[f"record{i}"] for i in range(2)]
        c.declare("union ValuePair { unsigned number; char bytes[4]; };")
        c.types(record0="unsigned int __cdecl record0(ValuePair *arg);")
        c.call("analysis_wait")
        c.python(f"""
from ida_auto_mcp.ida_mcp import api_pseudocode as p, transfer_metadata as m
def forbidden(*args):
    raise AssertionError('private parser called')
m._library=forbidden
original=p._inspect
def warned(check,ea,*args):
    obs=original(check,ea,*args)
    if ea=={b}:
        obs['warnings']=[[9,hex(ea),'synthetic warning']]
    return obs
p._inspect=warned
""")
        r = c.call("pseudocode_check", addrs=[a,b])
        assert not r["page_clean"] and set(r["issues"]) == {b}, r
        assert r["imprint"]["stored"] == r["imprint"]["skipped"] == 1 and not r["imprint"]["errors"]
        assert c.call("pseudocode_check", addrs=[a,b])["imprint"]["unchanged"] == 1
        skipped = c.call("pseudocode_check", addrs=[b], timeout_sec=120)["imprint"]
        assert skipped["skipped_reason"] == "page_not_clean" and skipped["skipped"] == 1
        assert skipped["stored"] == skipped["unchanged"] == 0 and skipped["conflicts"] == []
        db = c.python("print(idc.get_idb_path())")
        assert c.call("idb_save")["ok"]
    from pathlib import Path
    with live_session(Path(db)) as c:
        assert c.call("knowledge_stats", collection="imprint_auto")["automatic"] == 1
        item = c.call("knowledge_lookup", collection="imprint_auto", addrs=a, hints=True)["rows"][a]
        hint = item["hints"][item["evidence"]]
        assert hint["review_only"] and hint["types"]["ValuePair"]["kind"] == "union"
        assert hint["types"]["ValuePair"]["state"] == "same"
