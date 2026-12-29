"""Reproducible MCP workloads. Use a private IDA_HEADLESS profile."""

import hashlib
import json
import time

from test_decomp_scan_gui import (
    build as build,
    check_strict_save,
    live_session,
    pytestmark as pytestmark,
)


def workload(build, tmp_path):
    source = tmp_path / "recovery_work.c"
    functions = [
        "__declspec(dllexport) unsigned char storage[16384]={1};",
        "static volatile int shared[16]={11, 12};",
        "__declspec(noinline) void observe(volatile int *p) { *p += shared[0]; }",
    ]
    for i in range(24):
        body = [f"__declspec(dllexport) int sample{i}(int n) {{"]
        body.extend(
            f"volatile int x{k}=n*{k + 2} + shared[{(k + i) % 16}] + {k + i};"
            for k in range(31)
        )
        body.extend(f"observe(&x{k});" for k in range(31))
        body.append("return " + "+".join(f"x{k}" for k in range(31)) + ";}")
        functions.append("\n".join(body))
    source.write_text("\n".join(functions), encoding="ascii")
    return build(str(source), optimization="/Od")


def edits_for(c, ea, ty="unsigned int"):
    rows = c.call("list_locals", addr=ea, count=500, max_output_chars=0)["locals"]
    selected = [
        r for r in rows if not r["argument"] and "stack_offset" in r and r["width"] == 4
    ]
    assert len(selected) >= 31, (len(selected), rows[:3])
    return [
        dict(
            kind="local",
            addr=ea,
            variable=v["name"],
            local_id=v["local_id"],
            expected_type=v["type"],
            ty=ty,
        )
        for v in selected[:31]
    ]


def fingerprint(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True).encode()).hexdigest()[:16]


def timed(c, name, **args):
    start = time.perf_counter()
    data = c.call(name, timeout_sec=300, max_output_chars=0, **args)
    return data, round((time.perf_counter() - start) * 1000, 2)


def seed_data(c):
    ea = c.exports["storage"]
    c.python(f"""
base = {ea}
assert ida_bytes.del_items(base,ida_bytes.DELIT_SIMPLE,16384)
def scalar(e):
    assert ida_bytes.create_data(e,ida_bytes.FF_DWORD,4,idaapi.BADADDR)
    assert ida_nalt.set_tinfo(e,ida_typeinf.tinfo_t(ida_typeinf.BTF_UINT32))
for j in range(512):
    scalar(base+4*j)
for j in range(16):
    e=base+2048+32*j
    for i in range(4):scalar(e+i*4)
    t=ida_typeinf.tinfo_t()
    assert t.create_array(ida_typeinf.tinfo_t(ida_typeinf.BTF_UINT32),4)
    assert ida_nalt.set_tinfo(e,t)
""")
    c.call("analysis_wait", timeout_sec=60)


def test_recovery_workload(build, tmp_path):
    with live_session(workload(build, tmp_path)) as c:
        health = c.call("server_health")
        print("RUNTIME", health["plugin_version"], health["ida_version"])
        entries = [c.exports[f"sample{i}"] for i in range(24)]
        for ea in entries[:3]:
            edits = edits_for(c, ea)
            result, ms = timed(c, "set_type", edits=edits)
            rows = result["result"] if isinstance(result, dict) else result
            assert len(rows) == 31 and all(row.get("ok") for row in rows), [
                row for row in rows if not row.get("ok")
            ][:1]
            current = c.call("list_locals", addr=ea, count=500, max_output_chars=0)[
                "locals"
            ]
            types = {v["local_id"]: v["type"] for v in current if v["user_type"]}
            assert all(types.get(row["local_id"]) == row["type"] for row in rows)
            print(
                "BATCH",
                ms,
                fingerprint(types),
                len({r.get("undo_token") for r in rows}),
                flush=True,
            )
        for kinds in ("decompile_failed,ida_problem,function_prototype,globals", "all"):
            pages = set()
            for _ in range(3):
                page, ms = timed(
                    c,
                    "decomp_scan",
                    addrs=entries,
                    kinds=kinds,
                    count=24,
                    limit=500,
                    include_reviewed=True,
                    verify_stability=True,
                    use_cache=False,
                )
                assert (
                    not page["errors"]
                    and not page["timed_out"]
                    and page["functions_scanned"] == 24
                )
                assert (
                    not page["unstable_functions"] and len(page["ctree_digests"]) == 24
                )
                pages.add(page["page_digest"])
                assert len(pages) == 1
                print(
                    "SCAN",
                    kinds,
                    ms,
                    page["findings_total"],
                    page["page_digest"],
                    fingerprint(
                        [
                            page[k]
                            for k in (
                                "counts",
                                "findings",
                                "ctree_digests",
                                "unstable_functions",
                                "next_finding_offset",
                            )
                        ]
                    ),
                    flush=True,
                )
        seed_data(c)
        for _ in range(3):
            saved, ms = timed(c, "idb_save")
            audit = saved["data_integrity"]
            assert (
                saved["ok"]
                and audit["complete"]
                and audit["checked"] == 576
                and audit["mismatches"] == 16
            )
            print(
                "SAVE",
                ms,
                audit["checked"],
                audit["mismatches"],
                audit.get("categories"),
                len(json.dumps(audit)),
                flush=True,
            )
        snapshot, ms = timed(
            c, "idb_save", path=str(tmp_path / "strict.i64"), verify_decompilation="all"
        )
        check_strict_save(snapshot)
        print("STRICT", ms, snapshot["verification"]["functions"], flush=True)


def test_local_transaction(build, tmp_path):
    with live_session(workload(build, tmp_path)) as c:
        ea = c.exports["sample0"]
        edits = edits_for(c, ea)

        def state():
            return c.call("list_locals", addr=ea, count=500, max_output_chars=0)[
                "locals"
            ]

        def apply(items):
            result, _ = timed(c, "set_type", edits=items)
            return result["result"] if isinstance(result, dict) else result

        original = state()
        for subset in (edits, edits[:1]):
            preview = apply([dict(e, preview=True) for e in subset])
            assert all(
                r["ok"] and r["rolled_back"] and not r["applied"] for r in preview
            ), preview[:1]
            assert state() == original
        wrong = apply([dict(edits[0], expected_type="wrong")])
        assert not wrong[0]["ok"] and "expected_type" in wrong[0]["error"]
        mixed = apply([dict(edits[0], preview=True), edits[1]])
        assert not any(r["ok"] for r in mixed)
        assert state() == original
        # Simulate both a rejected SDK write and an SDK success that did not persist.
        for reported in (False, True):
            c.python(f"""
import ida_hexrays as hx
hx._real_modify = hx.modify_user_lvar_info
hx._writes = 0
def drop_one(*args):
    import ida_hexrays as hx
    hx._writes += 1
    return {reported} if hx._writes == 17 else hx._real_modify(*args)
hx.modify_user_lvar_info = drop_one
""")
            try:
                failed = apply(edits)
            finally:
                c.python("""
import ida_hexrays as hx
hx.modify_user_lvar_info = hx._real_modify
del hx._writes, hx._real_modify
""")
            assert all(
                not r["ok"] and r["rolled_back"] and r["rolled_back_by"] == 16
                for r in failed
            ), failed[:1]
            assert state() == original
        changed = apply(edits)
        assert len({r.get("undo_token") for r in changed}) == 1 and all(
            r.get("local_batch") and r["ok"] for r in changed
        ), changed[:1]
        assert state() != original
        assert c.call("undo_annotations", undo_token=changed[0]["undo_token"])[
            "rolled_back"
        ]
        assert state() == original
        for preview in (True, False):
            compact = c.call(
                "set_type",
                edits=[dict(e, preview=preview) for e in edits],
                timeout_sec=120,
                max_output_chars=400,
            )
            (summary,) = compact["result"] if isinstance(compact, dict) else compact
            assert (
                summary["local_batch"]
                and summary["truncated"]
                and summary["succeeded"] == len(edits)
            )
            if preview:
                assert (
                    summary["preview"]
                    and summary["rolled_back"]
                    and not summary["applied"]
                )
            else:
                assert c.call("undo_annotations", undo_token=summary["undo_token"])[
                    "rolled_back"
                ]
            assert state() == original

        # Interrupt after 17 native writes. The next edit must not be reported as applied.
        c.python("""
from ida_auto_mcp.ida_mcp import api_types as types
import ida_hexrays as hx
hx._real_modify = hx.modify_user_lvar_info
types._real_budget = types.check_type_budget
hx._writes = 0
def count_write(*args):
    hx._writes += 1
    return hx._real_modify(*args)
def budget(*args):
    if hx._writes == 17:
        raise types.IDASyncError("Tool timed out at a test checkpoint")
    types._real_budget(*args)
hx.modify_user_lvar_info = count_write
types.check_type_budget = budget
""")
        try:
            interrupted = apply(edits)
        finally:
            c.python("""
from ida_auto_mcp.ida_mcp import api_types as types
import ida_hexrays as hx
hx.modify_user_lvar_info = hx._real_modify
types.check_type_budget = types._real_budget
del hx._writes, hx._real_modify, types._real_budget
""")
        assert all(
            not row["ok"] and row["rolled_back"] and row["timeout_at"] == 17
            for row in interrupted
        )
        assert interrupted[18]["status"] == "unattempted" and state() == original
        # Rebinding by name and duplicate detection must also work on newly built IDBs.
        named = [
            dict(kind="local", addr=ea, variable=e["variable"], ty=e["ty"])
            for e in edits[:2]
        ]
        rebound = apply(named)
        assert [r["local_id"] for r in rebound] == [e["local_id"] for e in edits[:2]]
        assert c.call("undo_annotations", undo_token=rebound[0]["undo_token"])[
            "rolled_back"
        ]
        assert state() == original
        c.types(sample0="int __cdecl sample0(int inputValue);")
        arg = next(v for v in state() if v["argument"])
        first, second = apply(
            [
                dict(kind="local", addr=ea, variable=arg["name"], ty="unsigned int"),
                dict(kind="local", addr=ea, local_id=arg["local_id"], ty="int *"),
            ]
        )
        assert first["ok"] and first["prototype_synced"]
        assert not second["ok"] and "already selected" in second["error"]


def test_filtered_scan_retains_evidence_and_rechecks_names(build):
    with live_session(build("decomp_evidence")) as c:
        c.python("""
import ida_segment, ida_bytes
assert ida_segment.add_segm(0, 0x300, 0x400, "test_bss", "BSS")
assert ida_bytes.create_dword(0x3fc, 4)
""")
        addresses = [c.exports["fetch"], c.exports["fetch_limit"]]
        kinds = "decompile_failed,ida_problem,function_prototype,globals"

        def scan(rules):
            page, _ = timed(
                c,
                "decomp_scan",
                addrs=addresses,
                kinds=rules,
                count=2,
                verify_stability=True,
                use_cache=False,
                include_reviewed=True,
            )
            assert (
                not page["errors"]
                and not page["unstable_functions"]
                and page["functions_scanned"] == 2
            )
            return page

        # First use after defining the segment can change the ctree during inspection.
        first, _ = timed(
            c,
            "decomp_scan",
            addrs=addresses,
            kinds=kinds,
            count=2,
            verify_stability=True,
            use_cache=False,
            include_reviewed=True,
        )
        assert not first["errors"] and first["functions_scanned"] == 2
        if first["unstable_functions"]:
            assert first["partial"] and first["unstable_functions"] == [addresses[0]]
        narrow = scan(kinds)
        assert (
            narrow["ctree_digests"] == first["ctree_digests"]
            and narrow["findings"] == first["findings"]
        )
        full = scan(kinds + ",absolute_memory")
        assert narrow["findings"] == [
            r for r in full["findings"] if r["rule"] != "absolute_memory"
        ]
        assert narrow["ctree_digests"] == full["ctree_digests"]
        assert any(r.get("global_ea") == "0x3fc" for r in narrow["findings"])
        c.python("import ida_name\nassert ida_name.set_name(0x3fc, 'typedLimit')")
        again = scan(kinds)
        assert not any(r.get("global_ea") == "0x3fc" for r in again["findings"])


def test_save_layout_evidence(build, tmp_path):
    with live_session(workload(build, tmp_path)) as c:
        seed_data(c)
        base = int(c.exports["storage"], 16)

        def audit():
            result, _ = timed(c, "idb_save")
            data = result["data_integrity"]
            assert result["ok"] and data["complete"], data
            assert (
                data["mismatches"]
                == data["unresolved"] + data["explained"]
                == sum(data["categories"].values())
            )
            return result, data

        before, data = audit()
        assert (
            data["categories"] == {"split_array": 16} and data["omitted_examples"] == 15
        ), data
        assert data["checked"] == 576 and "integrity_warning" not in before
        c.python(f"""
import ida_bytes, ida_nalt, ida_typeinf
ea = {base + 4096}
for i, width in enumerate((1, 2)):
    addr = ea + i*16
    raw = 'test'.encode('ascii' if width == 1 else 'utf-16le') + bytes(width)
    ida_bytes.put_bytes(addr, raw)
    kind = ida_nalt.STRTYPE_C if width == 1 else ida_nalt.STRTYPE_C_16
    assert ida_bytes.create_strlit(addr, len(raw), kind)
    t = ida_typeinf.tinfo_t()
    assert ida_typeinf.parse_decl(t, None, 'const char ch;' if width == 1 else 'const wchar_t ch;', ida_typeinf.PT_SIL)
    assert ida_nalt.set_tinfo(addr, t)
""")
        saved, data = audit()
        assert data["categories"] == {"split_array": 16, "string_units": 2}, data
        assert "integrity_warning" not in saved
        c.python(f"""
import ida_name, ida_bytes, ida_nalt, ida_typeinf
ea = {base}
assert ida_name.set_name(ea+2052, "independentStorage")
assert ida_nalt.set_tinfo(ea+2084, ida_typeinf.tinfo_t(ida_typeinf.BTF_INT32))
assert ida_nalt.set_tinfo(ea+4096, ida_typeinf.tinfo_t(ida_typeinf.BTF_UINT32))
""")
        failed, data = audit()
        assert failed["integrity_warning"] and data["unresolved"] == 3, data
        assert data["categories"] == {
            "array_conflict": 2,
            "split_array": 14,
            "string_units": 1,
            "string_conflict": 1,
        }
        assert data["examples"][0]["addr"] == hex(base + 2048)
        assert data["examples"][1]["category"] == "string_conflict"


def test_full_scan_rechecks_every_tree_and_discards_interrupted_repeat(build, tmp_path):
    with live_session(workload(build, tmp_path)) as c:
        addresses = [c.exports["sample0"], c.exports["sample1"]]

        def scan(**args):
            return timed(
                c,
                "decomp_scan",
                addrs=addresses,
                kinds="all",
                count=2,
                verify_stability=True,
                use_cache=False,
                include_reviewed=True,
                limit=500,
                **args,
            )[0]

        before = scan()
        assert not before["partial"] and before["functions_scanned"] == 2
        # Modify only the observations made by the second pass. Keep the IDB unchanged.
        c.python("""
from ida_auto_mcp.ida_mcp import api_decomp_scan as m
m._decompile = m.hx.decompile
m._prime = m._prime_selection
def prime(*args):
    result = m._prime(*args)
    m._primed = list(m._fresh)
    return result
m._prime_selection = prime
m._index = m.Inspection._index_tree
m._walk = m.Inspection._inspect_expressions
m._digest = m._ctree_digest
def fresh(ea, failure, flags):
    assert flags & m.hx.DECOMP_NO_CACHE
    m._fresh.append(hex(ea))
    return m._decompile(ea, failure, flags)
def index(self, check):
    m._indexed.append(hex(self.ea))
    return m._index(self, check)
def walk(self, check, exprs):
    m._walked.append(hex(self.ea))
    def probe():
        check()
        if m._fault == "timeout" and len(m._walked) == 4:
            raise m.IDASyncError("Tool timed out inside second inspection")
    m._walk(self, probe, exprs)
    if m._fault == "finding" and len(m._walked) == 4:
        self.add("warning", self.ea, "Injected second pass warning")
def digest(cf):
    m._digested.append(hex(cf.entry_ea))
    result = m._digest(cf)
    if m._fault == "digest" and len(m._digested) == 4:
        return "f"*len(result)
    return result
m.hx.decompile = fresh
m.Inspection._index_tree = index
m.Inspection._inspect_expressions = walk
m._ctree_digest = digest
""")
        try:
            for fault in ("none", "digest", "finding", "timeout"):
                c.python(f"""
from ida_auto_mcp.ida_mcp import api_decomp_scan as m
m._fault = {fault!r}
m._fresh, m._indexed, m._walked, m._digested = [], [], [], []
""")
                page = scan()
                c.python(f"""
from ida_auto_mcp.ida_mcp import api_decomp_scan as m
expected = {addresses[:1] * 2 + addresses[1:] * 2!r}
assert m._indexed == m._walked == expected, (m._indexed, m._walked)
assert m._primed in ([], [hex(m.ida_funcs.get_prev_func(int(expected[0],16)).start_ea), *{addresses!r}]), m._primed
assert m._fresh == m._primed + expected, m._fresh
assert m._digested == (expected[:-1] if m._fault == "timeout" else expected)
""")
                if fault == "none":
                    assert (
                        not page["partial"]
                        and page["page_digest"] == before["page_digest"]
                    )
                elif fault == "timeout":
                    assert (
                        page["partial"]
                        and page["timed_out"]
                        and page["next_offset"] == 1
                    )
                    assert (
                        page["functions_scanned"] == 1
                        and list(page["ctree_digests"]) == addresses[:1]
                    )
                    assert page["findings"] == [
                        x for x in before["findings"] if x["function"] == addresses[0]
                    ]
                else:
                    assert (
                        page["partial"] and page["unstable_functions"] == addresses[1:]
                    )
                    assert (
                        not page["errors"]
                        and page["page_digest"] != before["page_digest"]
                    )
        finally:
            c.python("""
from ida_auto_mcp.ida_mcp import api_decomp_scan as m
m.hx.decompile = m._decompile
m._prime_selection = m._prime
del m._prime, m._primed
m.Inspection._index_tree = m._index
m.Inspection._inspect_expressions = m._walk
m._ctree_digest = m._digest
""")
        resumed = scan(offset=1)
        assert not resumed["errors"] and list(resumed["ctree_digests"]) == addresses[1:]
        assert resumed["findings"] == [
            x for x in before["findings"] if x["function"] == addresses[1]
        ]


def test_mcp_cancel_during_full_scan_walk(build):
    import concurrent.futures

    with live_session(build("decomp_scan")) as c:
        addr = c.exports["raw_record"]
        # Hold a single traversal at a real checkpoint until cancellation reaches it.
        c.python("""
from ida_auto_mcp.ida_mcp import api_decomp_scan as m
m._original_index = m.Inspection._index_tree
def held(self, check):
    m.operation_progress(phase="index_test")
    end = m.time.monotonic() + 8
    while m.time.monotonic() < end:
        check()
    raise AssertionError("Cancellation never reached the ctree walk")
m.Inspection._index_tree = held
""")
        try:
            with concurrent.futures.ThreadPoolExecutor(1) as pool:
                call = pool.submit(
                    c.server.router.route_request,
                    "tools/call",
                    {
                        "name": "decomp_scan",
                        "arguments": dict(
                            instance_id=c.instance,
                            addrs=[addr],
                            timeout_sec=20,
                            kinds="all",
                            verify_stability=True,
                            use_cache=False,
                        ),
                    },
                )
                for _ in range(100):
                    active = [
                        op
                        for op in c.call("operation_status")["operations"]
                        if op["tool"] == "decomp_scan"
                        and op.get("phase") == "index_test"
                    ]
                    if active or call.done():
                        break
                    time.sleep(0.025)
                assert len(active) == 1
                assert c.call(
                    "cancel_operation", operation_id=active[0]["operation_id"]
                )["cancel_requested"]
                result = call.result(timeout=4)
                assert result["isError"] and "cancel" in str(result).lower(), result
        finally:
            c.python("""
from ida_auto_mcp.ida_mcp import api_decomp_scan as m
m.Inspection._index_tree = m._original_index
del m._original_index
""")
        assert not c.call("operation_status")["operations"]
        page, _ = timed(
            c,
            "decomp_scan",
            addrs=[addr],
            kinds="all",
            verify_stability=True,
            use_cache=False,
        )
        assert (
            not page["errors"]
            and not page["timed_out"]
            and page["functions_scanned"] == 1
        )

def test_strict_scan_continuation_does_not_decompile_again(build, tmp_path):
    with live_session(workload(build, tmp_path)) as c:
        args = dict(addrs=[c.exports["sample0"], c.exports["sample1"]],
                    verify_stability=True, use_cache=False, stabilize=False,
                    max_output_chars=0, timeout_sec=120)
        reference = c.call("decomp_scan", **args, limit=500)
        assert not reference["errors"] and not reference["unstable_functions"]
        assert 10 < reference["findings_total"] <= 500
        c.python("""
from ida_auto_mcp.ida_mcp import api_decomp_scan as m
m._native = m.hx.decompile
m._visits = []
def counted(ea, failure, flags):
    assert flags & m.hx.DECOMP_NO_CACHE
    m._visits.append(hex(ea))
    return m._native(ea, failure, flags)
m.hx.decompile = counted
""")
        try:
            page = c.call("decomp_scan", **args, limit=7)
            rows = list(page["findings"])
            token = page["page_digest"]
            assert token == reference["page_digest"]
            while page["next_finding_offset"] is not None:
                page = c.call("decomp_scan", **args, limit=11, finding_offset=len(rows),
                              expected_page_digest=token)
                assert page.get("page_reused") and page["page_digest"] == token
                assert page["ctree_digests"] == reference["ctree_digests"]
                assert page["counts"] == reference["counts"]
                rows.extend(page["findings"])
            assert rows == reference["findings"]
            assert not page["partial"] and "coverage_warning" not in page
            again = c.call("decomp_scan", **args, limit=7)
            assert not again.get("page_reused")
            assert again["page_digest"] == token
            assert c.python("from ida_auto_mcp.ida_mcp import api_decomp_scan as m; print(len(m._visits))") == "8"
        finally:
            c.python("""
from ida_auto_mcp.ida_mcp import api_decomp_scan as m
m.hx.decompile = m._native
del m._native, m._visits
""")
        fresh = c.call("decomp_scan", **args, limit=7)
        c.python(f"import ida_name; assert ida_name.set_name({args['addrs'][0]}, 'modified_sample', ida_name.SN_NOWARN)")
        import pytest
        with pytest.raises(AssertionError, match="Function page changed"):
            c.call("decomp_scan", **args, limit=7, finding_offset=7,
                   expected_page_digest=fresh["page_digest"])

def test_frame_repair_preserves_members_and_rolls_back_drift(build, tmp_path):
    import pytest
    with live_session(workload(build, tmp_path)) as c:
        addr = c.exports["sample0"]
        with pytest.raises(AssertionError, match="MERR_BADFRAME"):
            c.call("repair_frame", addr=addr, preview=False)
        c.python(f"""
import ida_funcs as f, ida_frame as fr, ida_typeinf as ti, ida_hexrays as h
from ida_auto_mcp.ida_mcp import api_stack as stack
fn = f.get_func({addr})
tf, fields = stack._frame_members(fn)
index = next(i for i, m in enumerate(fields) if m.is_retaddr())
assert tf.del_udm(index) == ti.TERR_OK
h.clear_cached_cfuncs()
hf = h.hexrays_failure_t()
assert not h.decompile({addr}, hf, h.DECOMP_NO_CACHE) and hf.code == h.MERR_BADFRAME
""")
        def scan():
            return c.call("decomp_scan", addrs=[addr], verify_stability=True,
                          timeout_sec=120, max_output_chars=0)
        before = scan()
        assert len(before["errors"]) == 1 and before["partial"]
        assert any(row["rule"] == "decompile_failed" for row in before["findings"])
        preview = c.call("repair_frame", addr=addr)
        assert not preview["applied"] and preview["size"] == 4
        assert scan()["errors"] == before["errors"]
        c.python("""
from ida_auto_mcp.ida_mcp import api_decomp_scan as m
m._original_digest = m._ctree_digest
m._ctree_digest = lambda cf, passes=iter(["first", "different"]): next(passes)
""")
        try:
            rejected = c.call("repair_frame", addr=addr, preview=False)
            assert not rejected["applied"] and rejected["rolled_back"]
            assert "Unstable" in rejected["reason"]
        finally:
            c.python("""
from ida_auto_mcp.ida_mcp import api_decomp_scan as m
m._ctree_digest = m._original_digest
del m._original_digest
""")
        assert scan()["errors"] == before["errors"]
        result = c.call("repair_frame", addr=addr, preview=False)
        assert result["applied"] and result["offset"] == preview["offset"]
        assert c.call("undo_annotations", undo_token=result["undo_token"])["rolled_back"]
        assert scan()["errors"] == before["errors"]
        assert c.call("repair_frame", addr=addr, preview=False)["applied"]
        page = scan()
        assert not page["errors"] and not page["unstable_functions"]
        assert list(page["ctree_digests"]) == [addr]


def test_local_fallback_verified_tree(build, tmp_path):
    with live_session(workload(build, tmp_path)) as c:
        addresses = [c.exports["sample0"], c.exports["sample1"]]
        groups = [edits_for(c, ea)[:3] for ea in addresses]
        edits = [dict(e, preview=True) for group in groups for e in group]

        def state():
            return [c.call("list_locals", addr=ea, count=500, max_output_chars=0)["locals"]
                    for ea in addresses]

        before = state()
        c.python("""
from ida_auto_mcp.ida_mcp import api_types as types
types._original_decompile = types.decompile_checked
types._calls = []
def counted(ea, **kwargs):
    types._calls.append((ea, kwargs.get('fresh')))
    return types._original_decompile(ea, **kwargs)
types.decompile_checked = counted
""")
        try:
            result = c.call("set_type", edits=edits, max_output_chars=0)
            rows = result["result"] if isinstance(result, dict) else result
            assert len(rows) == 6 and all(x["ok"] and x["rolled_back"] for x in rows), rows
            assert [x["local_id"] for x in rows] == [e["local_id"] for e in edits]
            read_calls = """from ida_auto_mcp.ida_mcp import api_types as types
import json
print(json.dumps(types._calls))
types._calls.clear()
"""
            calls = json.loads(c.python(read_calls))
            assert all(row["local_batch"] for row in rows)
            assert calls == [[int(ea, 16), True] for ea in addresses] * 2, calls
            # Name-only selectors across functions must still take the fallback path.
            named = [{k: v for k, v in e.items() if k != "local_id"} for e in edits]
            result = c.call("set_type", edits=named, max_output_chars=0)
            rows = result["result"] if isinstance(result, dict) else result
            assert len(rows) == 6 and all(x["ok"] and x["rolled_back"] for x in rows), rows
            assert [x["local_id"] for x in rows] == [e["local_id"] for e in edits]
            calls = json.loads(c.python(read_calls))
            # One binding, first read and three fresh post-write checks per function.
            assert len(calls) == 10 and all(fresh for _, fresh in calls), calls
            assert sorted(sum(a == ea for a, _ in calls) for ea in {a for a, _ in calls}) == [5, 5]
            # Removing the optional type guard must not cause another read
            # between the fresh verification and the next edit of this function.
            plain = [{k: v for k, v in e.items() if k != "expected_type"} for e in named]
            for order, expected in ((plain, 10), ([plain[j] for j in (0, 3, 1, 4, 2, 5)], 14)):
                result = c.call("set_type", edits=order, max_output_chars=0)
                rows = result["result"] if isinstance(result, dict) else result
                assert len(rows) == 6 and all(x["ok"] and x["rolled_back"] for x in rows), rows
                assert [x["local_id"] for x in rows] == [
                    edits[plain.index(edit)]["local_id"] for edit in order
                ]
                calls = json.loads(c.python(read_calls))
                assert len(calls) == expected and all(fresh for _, fresh in calls), calls
                assert state() == before
                c.python(read_calls)
            failed = c.call("set_type", edits=[edits[0], dict(edits[1], expected_type="wrong"),
                                               edits[2]], max_output_chars=0)
            rows = failed["result"] if isinstance(failed, dict) else failed
            assert len(rows) == 3 and all(not row["ok"] and row["rolled_back"] for row in rows)
            assert "expected_type" in rows[1]["error"]
            # The failed selector must break reuse between the two valid edits.
            calls = json.loads(c.python(read_calls))
            # Single-function preflight tries the fast plan first, then binds
            # again for fallback. Each valid edit needs a read and a check.
            assert len(calls) == 2 + 2 * 2 and all(fresh for _, fresh in calls), calls
        finally:
            c.python("""
from ida_auto_mcp.ida_mcp import api_types as types
types.decompile_checked = types._original_decompile
del types._calls, types._original_decompile
""")
        assert state() == before


def test_reused_register_transaction(build, tmp_path):
    source = tmp_path / "reuse.c"
    source.write_text(
        "volatile int numbers[40];\n"
        "__declspec(dllexport) int repeated(void) { int sum=0;\n"
        + "".join(
            f"{{ int n=numbers[{i}]; if (n>0) sum+=n; else sum-=n; }}\n"
            for i in range(34)
        )
        + "return sum; }",
        encoding="ascii",
    )
    with live_session(build(str(source), architecture="x64", optimization="/O2")) as c:
        ea = c.exports["repeated"]

        def read():
            return c.call("list_locals", addr=ea, count=500, max_output_chars=0)["locals"]

        original = read()
        groups = {}
        for v in original:
            if "register" in v and v["width"] == 4 and not v["argument"]:
                groups.setdefault(v["register"], []).append(v)
        same = max(groups.values(), key=len, default=[])
        assert len(same) >= 3, original[:3]
        edits = [
            dict(kind="local", addr=ea, local_id=v["local_id"],
                 expected_type=v["type"], ty="unsigned int")
            for v in same[:3]
        ]
        assert all(v["type"] != "unsigned int" for v in same[:3])
        # A narrower type can be accepted by Hex-Rays but change the register view.
        (narrow,) = c.call(
            "set_type", edits=[dict(edits[0], ty="unsigned short", preview=True)],
            max_output_chars=0,
        )
        assert narrow["ok"] and narrow["rolled_back"] and not narrow["applied"], narrow
        assert (narrow["register_width_before"], narrow["register_width_after"]) == (4, 2)
        assert read() == original
        (same_width,) = c.call(
            "set_type", edits=[dict(edits[0], preview=True)], max_output_chars=0,
        )
        assert same_width["ok"] and same_width["rolled_back"]
        assert not {"register_width_before", "register_width_after"}.intersection(same_width)
        assert read() == original
        # Pretend the second write succeeded without storing its explicit type.
        c.python("""
import ida_hexrays as hx
hx._real_modify = hx.modify_user_lvar_info
hx._writes = 0
def skip_second(*args):
    import ida_hexrays as hx
    hx._writes += 1
    return True if hx._writes == 2 else hx._real_modify(*args)
hx.modify_user_lvar_info = skip_second
""")
        try:
            failed = c.call("set_type", edits=edits, max_output_chars=0)
        finally:
            c.python("""
import ida_hexrays as hx
hx.modify_user_lvar_info = hx._real_modify
del hx._writes, hx._real_modify
""")
        assert len(failed) == 3 and all(
            r["local_batch"] and not r["ok"] and r["rolled_back"] for r in failed
        )
        assert read() == original
        # A type change can also rename a binding during decompilation.
        c.python("""
import ida_hexrays as hx
hx._real_modify = hx.modify_user_lvar_info
hx._writes = 0
def rename_second(ea, flags, info):
    import ida_hexrays as hx
    hx._writes += 1
    if hx._writes == 2:
        info.name = "unexpectedBindingName"
        flags |= hx.MLI_NAME
    return hx._real_modify(ea, flags, info)
hx.modify_user_lvar_info = rename_second
""")
        try:
            renamed = c.call("set_type", edits=edits, max_output_chars=0)
        finally:
            c.python("""
import ida_hexrays as hx
hx.modify_user_lvar_info = hx._real_modify
del hx._writes, hx._real_modify
""")
        assert len(renamed) == 3 and all(
            not r["ok"] and r["rolled_back"] and same[1]["local_id"] in r["error"]
            and "changed name" in r["error"] and "unexpectedBindingName" in r["error"]
            for r in renamed
        ), renamed
        assert read() == original
        changed = c.call("set_type", edits=edits, max_output_chars=0)
        assert len(changed) == 3
        assert all(r.get("local_batch") and r["ok"] for r in changed), changed
        assert c.call("undo_annotations", undo_token=changed[0]["undo_token"])["rolled_back"]
        assert read() == original

        # Without a type guard, automatic names can change during inference.
        plain = [{k: value for k, value in edit.items() if k != "expected_type"} for edit in edits]
        def preview(rows):
            return c.call("set_type", edits=[dict(r, preview=True) for r in rows], max_output_chars=0)
        fallback = preview(plain)
        assert not any(r.get("local_batch") for r in fallback), fallback
        assert read() == original
        names = [dict(func_addr=ea, old=v["local_id"], new=f"sampleValue{i}")
                 for i, v in enumerate(same[:3])]
        named = c.call("rename", batch=dict(local=names), compact_locals=True)
        assert named["local_verified"] == 3, named
        saved = read()
        guarded = [dict(plain[0], expected_type="wrong"), *plain[1:]]
        stale = preview(guarded)
        assert not stale[0]["ok"] and stale[0]["observed_type"] == same[0]["type"], stale
        assert read() == saved
        verified = preview(plain)
        assert len(verified) == 3 and all(
            r.get("local_batch") and r["ok"] and r["rolled_back"] for r in verified
        ), verified
        assert read() == saved
        applied = c.call("set_type", edits=plain, max_output_chars=0)
        assert len(applied) == 3 and all(r.get("local_batch") and r["ok"] for r in applied)
        assert len({r["undo_token"] for r in applied}) == 1
        assert c.call("undo_annotations", undo_token=applied[0]["undo_token"])["rolled_back"]
        assert read() == saved


def test_mixed_stack_register_transaction(build, tmp_path):
    source = tmp_path / "stack_register.c"
    source.write_text(
        "volatile int numbers[40];\n"
        "__declspec(noinline) void observe(volatile int *p) { *p += numbers[39]; }\n"
        "__declspec(dllexport) int repeated(void) { int sum=0; volatile int value=1; observe(&value);\n"
        + "".join(
            f"{{ int n=numbers[{i}]; if (n>0) sum+=n; else sum-=n; }}\n"
            for i in range(34)
        )
        + "observe(&value); return sum+value; }", encoding="ascii",
    )
    with live_session(build(str(source), architecture="x64", optimization="/O2")) as c:
        ea = c.exports["repeated"]

        def read():
            return c.call("list_locals", addr=ea, count=500, max_output_chars=0)["locals"]

        original = read()
        regs = {}
        for v in original:
            if "register" in v and v["width"] == 4 and not v["argument"]:
                regs.setdefault(v["register"], []).append(v)
        same = max(regs.values(), key=len)
        assert len(same) >= 2
        stack = next(v for v in original if "stack_offset" in v and v["width"] == 4 and not v["argument"])
        edits = [dict(kind="local", addr=ea, local_id=v["local_id"], expected_type=v["type"],
                      ty="unsigned int" if v["type"] != "unsigned int" else "int")
                 for v in (same[0], stack, same[1])]
        trial = c.call("set_type", edits=[dict(x, preview=True) for x in edits], max_output_chars=0)
        assert len(trial) == 3 and all(x.get("local_batch") and x["ok"] and x["rolled_back"] for x in trial), trial
        assert read() == original
        applied = c.call("set_type", edits=edits, max_output_chars=0)
        assert len(applied) == 3 and all(x.get("local_batch") and x["ok"] for x in applied), applied
        now = {v["local_id"]: v["type"] for v in read()}
        assert all(now[x["local_id"]] == x["ty"] for x in edits)
        assert len({x["undo_token"] for x in applied}) == 1
        assert c.call("undo_annotations", undo_token=applied[0]["undo_token"])["rolled_back"]
        assert read() == original


def test_multifunction_local_transaction(build, tmp_path):
    with live_session(workload(build, tmp_path)) as c:
        addresses = [c.exports[f"sample{i}"] for i in range(3)]
        a, b, d = [edits_for(c, ea) for ea in addresses]
        edits = [a[0], b[0], *d[:10], a[1], d[10]]

        def state():
            return [c.call("list_locals", addr=ea, count=500, max_output_chars=0)["locals"]
                    for ea in addresses]

        def run(items):
            result, ms = timed(c, "set_type", edits=items)
            rows = result["result"] if isinstance(result, dict) else result
            print("MULTI", ms, sum(bool(x.get("local_batch")) for x in rows), flush=True)
            return rows

        original = state()
        trial = run([dict(e, preview=True) for e in edits])
        assert all(r["ok"] and r["rolled_back"] for r in trial), trial[:1]
        assert state() == original
        assert all(r.get("local_batch") for r in trial)
        stale = [dict(e, preview=True) for e in edits]
        stale[-1]["expected_type"] = "unsigned char *"
        refused = run(stale)
        assert not refused[-1]["ok"] and "expected_type" in refused[-1]["error"]
        assert not any(r.get("local_batch") for r in refused)
        assert state() == original
        c.python("""
import ida_hexrays as hx
hx._real_modify = hx.modify_user_lvar_info
hx._writes = 0
def lose_write(*args):
    import ida_hexrays as hx
    hx._writes += 1
    return True if hx._writes == 13 else hx._real_modify(*args)
hx.modify_user_lvar_info = lose_write
""")
        try:
            failed = run(edits)
        finally:
            c.python("""
import ida_hexrays as hx
hx.modify_user_lvar_info = hx._real_modify
del hx._writes, hx._real_modify
""")
        assert len(failed) == len(edits) and all(
            not r["ok"] and r["rolled_back"] and r["rolled_back_by"] == 12 for r in failed
        ), failed
        assert state() == original
        rows = run(edits)
        assert [r["local_id"] for r in rows] == [e["local_id"] for e in edits]
        assert all(r["ok"] and r["local_batch"] for r in rows)
        assert len({r["undo_token"] for r in rows}) == 1
        assert all(x != y for x, y in zip(state(), original))
        assert c.call("undo_annotations", undo_token=rows[0]["undo_token"])["rolled_back"]
        assert state() == original


def test_alternate_selection_reuses_only_priming(build, tmp_path):
    with live_session(workload(build, tmp_path)) as c:
        a, b = c.exports["sample0"], c.exports["sample1"]

        def scan(ea):
            r = c.call("decomp_scan", addrs=[ea], verify_stability=True, use_cache=False, limit=500, max_output_chars=0)
            assert not r["partial"] and not r["errors"] and not r["unstable_functions"]
            return r

        scan(a)
        scan(b)
        c.python("""
from ida_auto_mcp.ida_mcp import api_decomp_scan as m
m._warm_state.pop("selection", None)
m._calls = []
m._original = m.hx.decompile
m._prepare = m._prime_selection
def prepare(*args):
    m._calls.append([])
    return m._prepare(*args)
def count_calls(ea, failure, flags):
    assert flags & m.hx.DECOMP_NO_CACHE
    m._calls[-1].append(hex(ea))
    return m._original(ea, failure, flags)
m.hx.decompile = count_calls
m._prime_selection = prepare
""")
        try:
            first = scan(a)
            scan(b)
            again = scan(a)
            assert first["findings"] == again["findings"]
            assert first["ctree_digests"] == again["ctree_digests"]
            c.types(sample0="int __cdecl sample0(int inputValue);")
            scan(a)
            calls = json.loads(c.python("""
from ida_auto_mcp.ida_mcp import api_decomp_scan as m
import json
print(json.dumps(m._calls))
"""))
            assert len(calls) == 4
            assert a in calls[0][:-2] and b in calls[1][:-2]
            assert calls[2] == [a, a]
            assert a in calls[3][:-2] and calls[3][-2:] == [a, a]
        finally:
            c.python("""
from ida_auto_mcp.ida_mcp import api_decomp_scan as m
m.hx.decompile = m._original
m._prime_selection = m._prepare
del m._calls, m._original, m._prepare
""")
