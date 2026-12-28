"""Headless pseudocode and color checks on disposable IDBs."""

import hashlib
import json
import os
import statistics
import time


from test_decomp_scan_gui import build as build, live_session, pytestmark as pytestmark
from test_recovery_performance import workload


# Independent oracle for ordinary, non-nested colors and the rolling text
# fingerprint used in Python surveys. Compare whole observations before reducing.
REFERENCE = r"""import ida_hexrays as h, ida_lines as l, ida_nalt, ida_ida, json
def read(ea):
    cf=h.decompile(ea,None,h.DECOMP_NO_CACHE)
    lines=cf.get_pseudocode()
    text='\n'.join(l.tag_remove(x.line) for x in lines)
    warnings=[[w.id, None if w.ea==idaapi.BADADDR else hex(w.ea), w.text] for w in cf.get_warnings()]
    red=[]
    for n,item in enumerate(lines,1):
        for kind,tag in [('voidop',l.SCOLOR_VOIDOP),('error',l.SCOLOR_ERROR)]:
            markers=l.COLSTR('',tag)
            for part in item.line.split(markers[:2])[1:]:
                red.append([n,kind,l.tag_remove(part.split(markers[2:])[0])])
    overlaps=[v.name for v in cf.get_lvars() if v.is_overlapped_var]
    tree=[]
    for it in cf.treeitems:
        detail=None
        if it.is_expr():
            detail=it.cexpr.numval() if it.op==h.cot_num else str(it.cexpr.type)
        tree.append((it.op,it.ea,detail))
    locals_=[(v.defea,h.print_vdloc(v.location,v.width),v.name,str(v.type())) for v in cf.get_lvars()]
    return text,warnings,red,overlaps,tree,locals_
rows=[]
for addr in mcp_data:
    a=read(int(addr,16))
    assert a==read(int(addr,16))
    fingerprint=0
    for ch in a[0]:
        fingerprint=(fingerprint*131+ord(ch))&0xffffffffffffffff
    rows.append([addr,hex(fingerprint),a[1],a[2],a[3]])
print(json.dumps(rows))"""


def compare_reference(rows, page):
    assert not page["errors"] and not page["unstable_functions"] and not page["partial"]
    assert page["checked"] == len(rows)
    assert page["issues"].keys() == {r[0] for r in rows if any(r[2:])}
    for addr, _, warnings, red, overlap in rows:
        issue = page["issues"].get(addr, {})
        assert issue.get("warnings", []) == warnings
        assert sorted(issue.get("red", [])) == sorted(red)
        assert [r[1] for r in issue.get("overlaps", [])] == overlap


def benchmark(c, targets, rounds=5, modes=("py_eval", "pseudocode_check")):
    import tiktoken
    enc = tiktoken.get_encoding("o200k_base")
    times = {key: [] for key in modes}
    sizes, results = {}, {}
    for i in range(rounds+1):
        for key in (modes if i % 2 == 0 else modes[::-1]):
            args = dict(instance_id=c.instance, timeout_sec=120, max_output_chars=0)
            if key == "py_eval":
                args.update(code=REFERENCE, data=targets)
            else:
                args.update(addrs=targets)
            params = dict(name=key, arguments=args)
            start = time.perf_counter()
            reply = c.server.server.registry.methods["tools/call"](**params)
            elapsed = (time.perf_counter()-start)*1000
            assert not reply["isError"], reply
            body = reply["structuredContent"]
            assert not body.get("stderr") and not body.get("error")
            if i:
                times[key].append(elapsed)
                sizes[key] = [len(enc.encode_ordinary(json.dumps(params, separators=(",", ":")))),
                              sum(len(enc.encode_ordinary(x["text"])) for x in reply["content"])]
                value = json.loads(body["stdout"]) if key == "py_eval" else body
                assert results.setdefault(key, value) == value
        if i and len(results) == 2:
            compare_reference(results["py_eval"], results["pseudocode_check"])
    for key in modes:
        print(key, "median ms", round(statistics.median(times[key]), 2), "tokens in/out", sizes[key])
    return results


def test_pseudocode_batch(build, tmp_path):
    with live_session(workload(build, tmp_path)) as c:
        targets = [c.exports[f"sample{i}"] for i in range(8)]
        if os.getenv("IDA_TOKEN_BENCH") == "1":
            benchmark(c, targets)
        first = c.call("pseudocode_check", addrs=targets, count=3, include_digests=True)
        assert first["partial"] and first["next_offset"] == first["checked"] == 3
        last = c.call("pseudocode_check", addrs=targets, offset=3, include_digests=True)
        assert not last["partial"] and last["next_offset"] is None
        page = c.call("pseudocode_check", addrs=targets, include_digests=True)
        assert page["digests"] == first["digests"] + last["digests"]
        assert page["page_digest"] == c.call("pseudocode_check", addrs=targets)["page_digest"]
        assert not page["page_clean"] and all(page["issues"][a]["warnings"] for a in targets)
        strict = c.call("decomp_scan", addrs=targets, verify_stability=True, use_cache=False,
                        include_reviewed=True, strict_legacy=True, limit=1, max_output_chars=0)
        assert not strict["unstable_functions"] and not strict["errors"]
        # Full scans also prime neighboring functions. That can resolve an
        # inferred callee and remove a warning even with identical pseudocode.
        before = page
        page = c.call("pseudocode_check", addrs=targets, include_digests=True)
        assert not page["partial"] and not page["errors"]
        # A separate diagnostic pass can propagate types. Do not serve the
        # retained decomp_scan slice across that boundary.
        following = c.call("decomp_scan", addrs=targets, verify_stability=True, use_cache=False,
                           include_reviewed=True, strict_legacy=True, limit=1, finding_offset=1,
                           expected_page_digest=strict["page_digest"], max_output_chars=0)
        assert not following.get("page_reused") and following["page_digest"] == strict["page_digest"]
        assert {a: t for a, _, t in page["digests"]} == strict["ctree_digests"]
        if before["issues"] != page["issues"]:
            assert before["page_digest"] != page["page_digest"]
        for addr, text, tree in page["digests"]:
            raw = c.call("py_eval", code=f"""
import ida_hexrays as h,ida_lines
cf=h.decompile({addr},None,h.DECOMP_NO_CACHE)
'\\n'.join(ida_lines.tag_remove(x.line) for x in cf.get_pseudocode())
""", max_output_chars=0)
            assert not raw["stderr"] and hashlib.sha256(raw["result"].encode()).hexdigest() == text
        short = c.call("pseudocode_check", addrs=targets, include_digests=True, max_output_chars=300)
        assert short["truncated"] and short["partial"] and not short["page_clean"]
        cached = c.call("get_cached_output", cache_id=short["cache_id"], offset=0, size=0)
        assert json.loads(cached["chunk"]) == page
        bad = c.call("pseudocode_check", addrs=[targets[0], "0", targets[0], targets[1]])
        assert bad["partial"] and bad["checked"] == 2 and "page_digest" not in bad
        assert [e["index"] for e in bad["errors"]] == [1, 2]
        ident = c.call("server_health", identity_only=True)
        guard = dict(expected_sha256=ident["input_fingerprint"]["digest"], expected_bits=32,
                     expected_imagebase=ident["image_base"])
        assert c.call("pseudocode_check", count=2, **guard)["next_offset"] == 2
        for change in (dict(expected_sha256="0"*64), dict(expected_bits=64), dict(expected_imagebase="0"),
                       dict(count=101), dict(offset=-1), dict(addrs=[])):
            reply = c.server.server.registry.methods["tools/call"](
                name="pseudocode_check", arguments=dict(instance_id=c.instance, **(guard | change)))
            assert reply["isError"] or reply.get("structuredContent", {}).get("error")


def test_rendered_warnings_survive(build):
    with live_session(build("decomp_x87_control")) as c:
        targets = [c.exports[n] for n in ("control", "conditional", "other_slot", "full_dword")]
        initial = c.call("pseudocode_check", addrs=targets)
        assert not initial["page_clean"] and not initial["errors"]
        for pair in initial["unstable_functions"].values():
            assert initial["partial"] and "page_digest" not in initial
            assert pair[0] != pair[1] and all(x["warnings"] and x["red"] for x in pair)
        rows = json.loads(c.python(REFERENCE.replace("in mcp_data:", f"in {targets!r}:")))
        page = c.call("pseudocode_check", addrs=targets)
        compare_reference(rows, page)
        assert not page["page_clean"]
        assert all(any("possibly undefined" in w[2] for w in r[2]) for r in rows)
        assert any(r[3] for r in rows)


def test_fresh_pairs_and_interrupted_second_pass(build, tmp_path):
    with live_session(workload(build, tmp_path)) as c:
        addr = c.exports["sample0"]
        c.python("""
from ida_auto_mcp.ida_mcp import api_pseudocode as m
m._native = m.hx.decompile
m._visits = 0
m._mode = "overlap"
def wrapped(ea, failure, flags):
    assert flags & m.hx.DECOMP_NO_CACHE
    m._visits += 1
    if m._mode == "timeout" and m._visits == 2:
        raise m.IDASyncError("interrupted second pass")
    if m._mode == "failure" and m._visits == 1:
        raise ValueError("first pass failed")
    cf = m._native(ea, failure, flags)
    cf.get_pseudocode()
    if m._mode == "overlap" or (m._mode == "unstable" and m._visits == 1):
        cf.get_lvars()[0].set_overlapped_var()
    return cf
m.hx.decompile = wrapped
""")
        try:
            def run(mode):
                c.python(f"from ida_auto_mcp.ida_mcp import api_pseudocode as m; m._mode={mode!r}; m._visits=0")
                result = c.call("pseudocode_check", addrs=addr)
                assert c.python("from ida_auto_mcp.ida_mcp import api_pseudocode as m; print(m._visits)") == "2"
                return result
            marked = run("overlap")
            assert marked["checked"] == 1 and not marked["page_clean"]
            assert marked["issues"][addr]["overlaps"][0][0].startswith(addr[2:]+":")
            different = run("unstable")
            left, right = different["unstable_functions"][addr]
            assert left["overlaps"] and "overlaps" not in right
            assert left["tree"] == right["tree"] and left["text"] == right["text"]
            failed = run("failure")
            assert failed["errors"][0]["error"] == "first pass failed"
            assert "tree" in failed["unstable_functions"][addr][1]
            interrupted = run("timeout")
            assert interrupted["timed_out"] and interrupted["next_offset"] == 0
            for incomplete in [different, failed, interrupted]:
                assert not incomplete["page_clean"] and incomplete["partial"]
                assert not incomplete["checked"] and "page_digest" not in incomplete
            assert run("normal")["checked"] == 1
        finally:
            c.python("""
from ida_auto_mcp.ida_mcp import api_pseudocode as m
m.hx.decompile = m._native
del m._native, m._mode, m._visits
""")


def test_native_color_controls_and_clean_page(build, tmp_path):
    src = tmp_path / "clean.c"
    src.write_text("__declspec(dllexport) int clean(void) { return 7; }", encoding="ascii")
    with live_session(build(str(src))) as c:
        page = c.call("pseudocode_check", addrs=c.exports["clean"])
        assert page["page_clean"] and not page["partial"] and not page["issues"]
        assert page["checked"] == 1 and len(page["page_digest"]) == 64
        c.python("""
from ida_auto_mcp.ida_mcp import api_pseudocode as m
import ida_lines as l
def parse(s):
    return [(kind,t) for pos,kind,t in m._spans(s,{l.SCOLOR_VOIDOP:"v",l.SCOLOR_ERROR:"e"},lambda:None)]
red = l.COLSTR("v1", l.SCOLOR_VOIDOP)
nested = l.COLSTR(l.COLSTR("v2",l.SCOLOR_REG),l.SCOLOR_ERROR)
assert parse(l.tag_addr(123) + red + " " + nested + red) == [("v","v1"),("e","v2"),("v","v1")]
assert parse(l.SCOLOR_ESC + l.SCOLOR_ON + l.SCOLOR_VOIDOP + "plain") == []
try:
    parse(red[:-2])
except ValueError:
    pass
else:
    raise AssertionError("Unclosed color must not be silently ignored")
""")


def test_cancel_inside_pseudocode_walk(build):
    from concurrent.futures import ThreadPoolExecutor
    with live_session(build("decomp_scan")) as c:
        addr = c.exports["raw_record"]
        c.python("""
from ida_auto_mcp.ida_mcp import api_pseudocode as m
m._original = m._inspect
def hold(check, ea):
    m.operation_progress(phase="paired_diagnostics")
    end = m.time.monotonic() + 8
    while m.time.monotonic() < end:
        check()
    raise AssertionError("Cancellation not received")
m._inspect = hold
""")
        try:
            with ThreadPoolExecutor(1) as pool:
                call = pool.submit(c.server.router.route_request, "tools/call",
                                   dict(name="pseudocode_check", arguments=dict(
                                       instance_id=c.instance, addrs=[addr], timeout_sec=20)))
                for _ in range(100):
                    active = [op for op in c.call("operation_status")["operations"]
                              if op["tool"] == "pseudocode_check" and op.get("phase") == "paired_diagnostics"]
                    if active or call.done():
                        break
                    time.sleep(.025)
                assert len(active) == 1
                assert c.call("cancel_operation", operation_id=active[0]["operation_id"])["cancel_requested"]
                result = call.result(timeout=4)
                assert result["isError"] and "cancel" in str(result).lower()
        finally:
            c.python("""
from ida_auto_mcp.ida_mcp import api_pseudocode as m
m._inspect = m._original
del m._original
""")
        assert not c.call("operation_status")["operations"]
        assert c.call("pseudocode_check", addrs=addr)["checked"] == 1


def test_scan_progress_and_library_locals(build):
    with live_session(build("decomp_extended", optimization="/Od")) as c:
        addr = c.exports["repeat"]
        c.python("""
from ida_auto_mcp.ida_mcp import api_pseudocode as p, api_decomp_scan as s
p.phases=[]
p.report=p.operation_progress
def record(*args, **kw):
    p.report(*args, **kw)
    if 'pass_number' in kw:
        p.phases.append([kw['phase'],kw['pass_number']])
p.operation_progress=s.operation_progress=record
""")
        try:
            assert c.call("pseudocode_check", addrs=addr, timeout_sec=120)["checked"] == 1
            kwargs = dict(addrs=addr, kinds="local_name", timeout_sec=120, verify_stability=True)
            plain = c.call("decomp_scan", **kwargs)
            assert plain["counts"]["local_name"] and not plain.get("library_local_names"), plain
            c.python("""
from ida_auto_mcp.ida_mcp import api_pseudocode as p
assert p.phases[:2] == [['decompile',1],['decompile',2]],p.phases
assert p.phases[-2:] == [['inspect',1],['inspect',2]],p.phases
""")
            c.python(f"assert idc.set_func_flags({addr}, idc.get_func_flags({addr}) | ida_funcs.FUNC_LIB)")
            library = c.call("decomp_scan", **kwargs, limit=1, compact=True)
            assert library["counts"] == plain["counts"]
            assert library["library_local_names"] == {addr: plain["counts"]["local_name"]}
            assert library["page_digest"] != plain["page_digest"]
            if library["next_finding_offset"]:
                more = c.call("decomp_scan", **kwargs, finding_offset=library["next_finding_offset"],
                              expected_page_digest=library["page_digest"])
                assert more["library_local_names"] == library["library_local_names"]
        finally:
            c.python("""
from ida_auto_mcp.ida_mcp import api_pseudocode as p, api_decomp_scan as s
p.operation_progress=s.operation_progress=p.report
del p.report, p.phases
""")
