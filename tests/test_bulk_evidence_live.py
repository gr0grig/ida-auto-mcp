"""Headless MCP regressions and opt-in measurements on disposable MSVC fixtures."""

import json
import os
import statistics
import time

from test_decomp_scan_gui import build as build, live_session, pytestmark as pytestmark
from test_pseudocode_check_live import REFERENCE
from test_recovery_performance import workload


def compare(c, script, name, args, data=None, *, label=None):
    """Time the same MCP route, excluding tokenization. Discard a warm-up pair."""
    measure = os.getenv("IDA_TOKEN_BENCH") == "1"
    if measure:
        import tiktoken
        enc = tiktoken.get_encoding("o200k_base")
    times = [[], []]
    tokens = [None, None]
    results = [None, None]
    calls = [("py_eval", dict(code=script, **({"data": data} if data is not None else {}))), (name, args)]
    for i in range(6 if measure else 1):
        for j in ([1, 0] if i % 2 else [0, 1]):
            tool, options = calls[j]
            params = dict(name=tool, arguments=dict(options, instance_id=c.instance, max_output_chars=0,
                                                     timeout_sec=120))
            start = time.perf_counter()
            reply = c.server.server.registry.methods["tools/call"](**params)
            elapsed = (time.perf_counter()-start)*1000
            assert not reply["isError"], reply
            body = reply["structuredContent"]
            if isinstance(body, dict):
                assert not body.get("error") and not body.get("stderr"), body
            results[j] = body if j else json.loads(body["stdout"])
            if i:
                times[j].append(elapsed)
                tokens[j] = (len(enc.encode_ordinary(json.dumps(params, separators=(",", ":")))),
                             sum(len(enc.encode_ordinary(x["text"])) for x in reply["content"]))
    if measure:
        print(os.getenv("TEST_SDK"), label or name, "ms", [round(statistics.median(x), 2) for x in times],
              "input/output tokens", tokens, flush=True)
    return results


def reject(c, name, **args):
    reply = c.server.server.registry.methods["tools/call"](name=name, arguments=dict(args, instance_id=c.instance))
    assert reply["isError"] or reply.get("structuredContent", {}).get("error"), reply


PAIRED = REFERENCE.split("rows=[]")[0]


def test_local_evidence(build, tmp_path):
    with live_session(workload(build, tmp_path)) as c:
        addresses = [c.exports["sample0"], c.exports["sample1"]]
        script = PAIRED.replace("return text,warnings,red,overlaps,tree,locals_", """
    assignments={}
    for item in cf.treeitems:
        if h.cot_asg <= item.op <= h.cot_asgumod and item.cexpr.x.op==h.cot_var:
            e=item.cexpr
            expr=e.y if item.op==h.cot_asg else e
            assignments.setdefault(locals_[e.x.v.idx][2],[]).append(l.tag_remove(expr.print1(cf)))
    return text,warnings,red,overlaps,tree,assignments,locals_""") + """
out=[]
for ea in mcp_data:
    a=read(ea)
    assert a==read(ea)
    out.append([a[0],a[1],a[2],a[-1],a[-2]])
print(json.dumps(out))
"""
        rows, page = compare(c, script, "local_evidence", dict(addrs=addresses, context_lines=1),
                             [int(a,16) for a in addresses])
        assert page["checked"] == 2 and not page["partial"]
        for ea, (text, warnings, red, variables, assignments) in zip(addresses, rows):
            fn = page["functions"][ea]
            assert fn.get("warnings", []) == warnings and fn.get("red", []) == red
            assert len(fn["rows"]) >= 31
            assert all([row[1], row[2]] in [v[-2:] for v in variables] for row in fn["rows"])
            assert all(row[3] == assignments.get(row[1], []) for row in fn["rows"])
            assert any(row[3] for row in fn["rows"]) and any(row[4] for row in fn["rows"])
            for n, line in fn["lines"].items():
                assert text.splitlines()[int(n)-1] == line
        short = c.call("local_evidence", addrs=addresses, count=1, context_lines=0, max_output_chars=0)
        assert short["next_offset"] == 1 and not short["functions"][addresses[0]]["lines"]
        assert c.call("local_evidence", addrs="0")["errors"]
        reject(c, "local_evidence", addrs=addresses, context_lines=-1)


def test_local_evidence_members(build):
    with live_session(build("decomp_scan")) as c:
        c.declare("struct BulkRecord { int header; int value; short unused; short other; int count; int tail; };")
        c.types(raw_record="int __cdecl raw_record(struct BulkRecord *input);")
        ea = c.exports["raw_record"]
        page = c.call("local_evidence", addrs=ea, all_locals=True)
        assert not page["partial"]
        arg = next(row for row in page["functions"][ea]["rows"] if row[1] == "input")
        assert {4,10,16} <= {field[0] for field in arg[5]}
        assert any("value" in t for _,t in arg[5])
        normal = c.call("local_evidence", addrs=ea)
        assert all(row[1] != "input" for row in normal["functions"][ea]["rows"])


def test_metadata_snapshot(build, tmp_path):
    with live_session(workload(build, tmp_path)) as c:
        ctx = c.call("py_context", action="create")["context_id"]
        other = c.call("py_context", action="create")["context_id"]
        args = dict(context_id=ctx)
        ea, storage = c.exports["sample0"], c.exports["storage"]
        c.call("list_locals", addr=ea)
        c.call("analysis_wait")
        assert c.call("metadata_snapshot", action="capture", **args)["captured"]
        reject(c, "metadata_snapshot", context_id=other, action="compare")
        script = """import ida_funcs as f, ida_hexrays as h, ida_typeinf as ti, ida_nalt, idautils, idc, ida_bytes, json
entries=[];locals_=[];comments=[];types=[]
for ea in idautils.Functions():
 fn=f.get_func(ea)
 entries.append([ea,fn.flags,fn.frsize,idc.get_func_cmt(ea,0),idc.get_func_cmt(ea,1)])
 lv=h.lvar_uservec_t()
 if h.restore_user_lvar_settings(lv,ea):
  locals_.extend([ea,x.ll.defea,x.name,str(x.type),x.cmt] for x in lv.lvvec)
for ea in idautils.Heads():
 if ida_nalt.is_userti(ea):types.append([ea,idc.get_type(ea)])
 if ida_bytes.has_cmt(ida_bytes.get_flags(ea)):comments.append([ea,idc.get_cmt(ea,0),idc.get_cmt(ea,1)])
print(json.dumps([entries,list(idautils.Names()),types,locals_,comments]))
"""
        old, new = compare(c, script, "metadata_snapshot", dict(action="compare", **args))
        assert old[0] and new["total"] == 0
        c.python(f"""
import ida_name,ida_hexrays as h
assert ida_name.set_name({storage},'testStorage',ida_name.SN_NOWARN)
assert idc.set_cmt({storage},'test comment',0)
assert idc.set_cmt({storage}+100,'unnamed byte',1)
assert idc.set_func_cmt({ea},'fn comment',1)
cf=h.decompile({ea},None,h.DECOMP_NO_CACHE)
v=next(x for x in cf.get_lvars() if not x.is_arg_var and x.is_stk_var())
saved=h.lvar_saved_info_t()
saved.ll=v
saved.name='explicitLocal'
assert h.modify_user_lvar_info({ea},h.MLI_NAME,saved)
""")
        c.declare("struct BulkSnapshot { int tag; int value; };")
        c.types(sample0="int __cdecl sample0(int knownInput);")
        c.call("analysis_wait")
        page = c.call("metadata_snapshot", action="compare", count=1, **args)
        assert page["next_offset"] == 1
        full = c.call("metadata_snapshot", action="details", expected_digest=page["digest"], **args)
        assert {"name","comment","function","locals","definition","type"} <= {r[0] for r in full["changes"]}
        assert "unnamed byte" in str(full)
        assert "explicitLocal" in str(full) and "testStorage" in str(full) and "BulkSnapshot" in str(full)
        c.python(f"assert idc.set_cmt({storage},'modified',0)")
        reject(c, "metadata_snapshot", action="compare", expected_digest=page["digest"], **args)
        c.call("py_context", action="reset", **args)
        reject(c, "metadata_snapshot", action="compare", **args)
