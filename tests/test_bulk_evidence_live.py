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
        if (h.cot_asg <= item.op <= h.cot_asgumod or item.op in (
                h.cot_preinc,h.cot_predec,h.cot_postinc,h.cot_postdec)) and item.cexpr.x.op==h.cot_var:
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
            header = int(c.python(f"f=ida_hexrays.decompile({ea}); f.get_pseudocode(); print(f.hdrlines)"))
            body = text.splitlines()[header:]
            matched = 0
            import re
            for row in fn["rows"]:
                if not row[1]:
                    continue
                first = next((i for i, line in enumerate(body, header+1)
                              if row[1] in re.findall(r"[\w$]+", line)), None)
                if first is not None:
                    assert row[6] == [first]
                    matched += 1
            assert matched >= 10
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
        for detail, size in (("full", 7), ("assignments", 4), ("bindings", 3)):
            focused = c.call("local_evidence", addrs=ea, names=["Input", "input", "absent"],
                             include_placeholders=True, detail=detail)
            assert not focused["partial"]
            result = focused["functions"][ea]
            assert result["rows"] == [arg[:size]]
            assert result["missing_names"] == ["Input", "absent"]
            assert result["protected_ids"] == []
            if size == 7:
                assert set(result["lines"]) == {str(line) for line in arg[6]}
            else:
                assert "lines" not in result
        for bad in ([], [" "], ["input", "input"], [str(i) for i in range(129)]):
            reject(c, "local_evidence", addrs=ea, names=bad)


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


def test_function_scope(build, tmp_path):
    with live_session(workload(build, tmp_path)) as c:
        starts = [int(c.exports[f"sample{i}"], 16) for i in range(24)]
        addresses = [a + 1 for a in starts] + [starts[0], 0]
        script = """import ida_funcs as f, idautils, json
skip=[]
for i in range(f.get_func_qty()):
 a=f.getn_func(i).start_ea
 if any(s<=k<e for s,e in idautils.Chunks(a) for k in mcp_data):skip.append(hex(a))
print(json.dumps(skip))
"""
        old, page = compare(c, script, "function_scope", dict(addrs=list(map(hex, addresses))), addresses)
        assert page["entries"] == old == [hex(a) for a in sorted(starts)]
        assert page["unowned"] == ["0x0"]
        c.python("""
import ida_segment,ida_ua,ida_bytes,ida_funcs as f
b=0x30000000
assert ida_segment.add_segm(0,b,b+64,"chunks","CODE")
for off in (0,8,24):
 a=b+off
 ida_bytes.put_bytes(a,bytes([0x90,0xc3]))
 assert ida_ua.create_insn(a) and ida_ua.create_insn(a+1)
for a in [b,b+8]:
 assert f.add_func(a,a+2)
 assert f.append_func_tail(f.get_func(a),b+24,b+26)
""")
        c.call("analysis_wait")
        result = c.call("function_scope", addrs=["0x30000019","0x3000001a"], details=True)
        assert result["entries"] == ["0x30000000","0x30000008"]
        assert result["chunks"][0][1] == "tail" and result["unowned"] == ["0x3000001a"]
        c.python("assert ida_funcs.remove_func_tail(ida_funcs.get_func(0x30000008),0x30000018)")
        c.call("analysis_wait")
        assert c.call("function_scope", addrs="0x30000019")["entries"] == ["0x30000000"]


GLOBAL_QUERY = """import idautils as u, ida_funcs as f, idc, ida_bytes as b, re, json
fs=list(u.Functions())
targets={i for a in fs for k in u.FuncItems(a) for i in u.DataRefsFrom(k) if not f.get_func(i)}
patches=[]
b.visit_patched_bytes(0,idaapi.BADADDR,lambda *a: patches.append(a) or 0)
print(json.dumps([len(fs),sum(idc.get_func_name(a).startswith('sub_') for a in fs),len(targets),
 sum(1 for i in targets if re.fullmatch(r'(?:unk|off|byte|word|dword|qword|xmmword|stru)_[0-9A-F]+',idc.get_name(i))),len(patches)]))
"""


def test_global_audit(build, tmp_path):
    with live_session(workload(build, tmp_path)) as c:
        old, page = compare(c, GLOBAL_QUERY, "global_audit", dict(fresh=True))
        assert old == [page[k] for k in ("functions","sub_prefix","referenced","generated_refs","patched_bytes")]
        assert page["referenced"] and page["unnamed"] and not page["reused"]
        # py_eval at the end of the alternating benchmark invalidates the index.
        assert c.call("global_audit", fresh=True) == page
        first = c.call("global_audit", count=1)
        assert first["reused"] and len(first["rows"]) == 1
        ea = first["rows"][0][0]
        c.python(f"""
assert ida_name.set_name({ea},'knownObject',ida_name.SN_NOWARN)
assert ida_bytes.patch_byte({c.exports['storage']}, 0x42)
""")
        c.call("analysis_wait")
        after = c.call("global_audit", count=500)
        assert not after["reused"] and after["patched_bytes"] == page["patched_bytes"] + 1
        assert ea not in [r[0] for r in after["rows"]]
        forced = c.call("global_audit", fresh=True, count=500)
        assert forced == after


def stack_file(build, tmp_path):
    src = tmp_path / "stackcheck.c"
    src.write_text("""
__declspec(dllexport) int access(int n) {
    volatile unsigned char buf[32];
    buf[0]=1; buf[4]=n; buf[9]=n+1; buf[12]=n; buf[20]=3; buf[31]=7;
    return buf[0]+buf[9]+buf[12]+buf[20]+buf[31];
}
""", encoding="ascii")
    return build(str(src), optimization="/O1")


def stack_data(c):
    ea = c.exports["access"]
    c.declare("struct BulkInner { int first; int second; };",
              "union BulkUnion { BulkInner nested; int alias[2]; };",
              "struct BulkBits { unsigned low:3; unsigned high:5; unsigned rest:24; };",
              "struct BulkOuter { int head; BulkUnion items[2]; BulkBits bits; int tail[2]; };")
    return c.call("py_eval", code=f"""
import ida_funcs as f, ida_frame as fr, ida_ua as ua, ida_bytes as b, ida_typeinf as ti, ida_xref as xr, idautils as u
fn=f.get_func({ea})
def accesses():
 out=[]
 for ea in u.FuncItems(fn.start_ea):
  i=ua.insn_t()
  if not ua.decode_insn(i,ea):continue
  for op in i.ops:
   if op.type==ua.o_displ and b.is_stkvar(b.get_flags(ea),op.n):
    out.append([ea,fr.calc_stkvar_struc_offset(fn,i,op.n)])
 return out
def ty(n):
 t=ti.tinfo_t()
 assert t.get_named_type(None,n),n
 return t
base=min(o for _,o in accesses())
assert fr.delete_frame_members(fn,base,base+32)
assert fr.add_frame_member(fn,'record',base,ty("BulkOuter"))
def link(offset,record,index):
 a=next(ea for ea,off in accesses() if off==base+offset)
 tid=ty(record).get_udm_tid(index)
 assert xr.add_dref(a,tid,xr.dr_R|xr.XREF_USER)
link(9,"BulkInner",1)
link(12,"BulkInner",0)
link(20,"BulkBits",1)
link(4,"BulkInner",1)
link(9,"BulkUnion",1)
""")


STACK_QUERY = """import ida_funcs as f, ida_frame as fr, ida_ua as ua, ida_bytes as b, ida_typeinf as ti, idautils, json
def fields(t,bit):
 if t.is_array():
  el=t.get_array_element()
  yield from fields(el,bit%(8*el.get_size()))
 if t.is_udt():
  u=ti.udt_type_data_t()
  assert t.get_udt_details(u)
  for i,m in enumerate(u):
   if m.offset<=bit+7 and bit<m.offset+m.size:
    yield t.get_udm_tid(i)
    yield from fields(m.type,bit-m.offset)
out=[]
for name in mcp_data:
 t=ti.tinfo_t()
 assert t.get_named_type(None,name)
 u=ti.udt_type_data_t()
 assert t.get_udt_details(u)
 for i,m in enumerate(u):
  tid=t.get_udm_tid(i)
  for r in idautils.XrefsTo(tid):
   fn=f.get_func(r.frm)
   ins=ua.insn_t()
   assert ua.decode_insn(ins,r.frm)
   for op in ins.ops:
    if op.type==ua.o_displ and b.is_stkvar(b.get_flags(r.frm),op.n):
     off=fr.calc_stkvar_struc_offset(fn,ins,op.n)
     frame=ti.tinfo_t()
     assert fr.get_func_frame(frame,fn)
     if tid not in fields(frame,off*8):out.append([off,name,m.name])
print(json.dumps(out))
"""


def test_stack_field_audit(build, tmp_path):
    with live_session(stack_file(build, tmp_path)) as c:
        setup = stack_data(c)
        assert not setup["stderr"], setup
        c.call("analysis_wait")
        names = ["BulkInner", "BulkUnion", "BulkBits"]
        old, page = compare(c, STACK_QUERY, "stack_field_audit", dict(types=names), names)
        assert page["checked"] == 5 and not page["partial"] and page["mismatches"] == 1, page
        assert old == [r[3:6] for r in page["rows"]] == [[4,"BulkInner","second"]]
        assert "record.items[0].nested.first" in page["rows"][0][-1]
        full = c.call("stack_field_audit", include_matches=True)
        assert not full["partial"] and full["checked"] >= 5
        assert any("record.items[1].nested.first" in r[-1] and r[6] for r in full["rows"])
        assert any(r[5] == "high" and r[6] and "record.bits.low" in r[-1] for r in full["rows"])
        assert any(r[5] == "alias" and r[6] and "record.items[0].nested.second" in r[-1] for r in full["rows"])
        assert c.call("stack_field_audit", types="BulkInner", count=1, include_matches=True)["next_offset"] == 1
        reject(c, "stack_field_audit", types="MissingBulkType")


CATALOG_QUERY = """import ida_typeinf as ti, json
rows=[]
for ordinal in range(1,ti.get_ordinal_limit(None)):
 t=ti.tinfo_t()
 if not t.get_numbered_type(None,ordinal):continue
 name=ti.get_numbered_type_name(None,ordinal)
 if not name or 'CatalogItem' not in name:continue
 u=ti.udt_type_data_t()
 assert t.get_udt_details(u)
 rows.append([ordinal,name,'struct',t.get_size(),t.get_alignment(),t.is_forward_decl(),
  [[m.name,m.offset,m.size,str(m.type),m.cmt] for m in u]])
print(json.dumps(rows))
"""


def test_type_catalog(build, tmp_path):
    with live_session(stack_file(build, tmp_path)) as c:
        setup = stack_data(c)
        assert not setup["stderr"], setup
        c.declare("enum BulkEnum { BulkZero=0, BulkThree=3 };",
                  *(f"struct CatalogItem{i} {{ int start; char bytes[12]; BulkOuter nested; }};" for i in range(20)))
        c.call("analysis_wait")
        result = c.call("type_catalog", contains="bulk", xrefs=True, declarations=True, max_output_chars=0)
        rows = {r[1]: r for r in result["rows"]}
        assert rows["BulkUnion"][2:5] == ["union",8,4]
        assert [m[1:3] for m in rows["BulkBits"][6]] == [[0,3],[3,5],[8,24]]
        assert rows["BulkEnum"][6][1][:2] == ["BulkThree",3]
        assert "BulkThree" in rows["BulkEnum"][-1]
        assert len(rows["BulkInner"][6][1][-1]) == 2
        args = dict(contains="CatalogItem")
        first = c.call("type_catalog", **args, known={}, max_output_chars=0)
        assert len(first["digests"]) == first["checked"] == 20
        index = c.call("type_catalog", contains="catalogITEM", index_only=True, offset=3, count=3)
        assert index["columns"] == first["columns"][:6]
        assert index["rows"] == [r[:6] for r in first["rows"][3:6]]
        assert index["checked"] == index["total"] == 20 and index["next_offset"] == 6
        assert "digest" not in index and "digests" not in index
        exact = c.call("type_catalog", names=["BulkInner", "BulkEnum"], kinds=["enum"], index_only=True)
        assert exact["rows"] == [rows["BulkEnum"][:6]]
        assert not c.call("type_catalog", names="BulkInner", contains="Enum", index_only=True)["rows"]
        reject(c, "type_catalog", names="MissingBulkType", contains="Enum", index_only=True)
        reject(c, "type_catalog", allow_missing=True)
        subset = dict(names=["MissingZ", "BulkEnum", "BulkInner", "MissingA", "MissingA"],
                      kinds=["enum"], contains="Bulk", allow_missing=True)
        partial = c.call("type_catalog", **subset, index_only=True)
        assert partial["rows"] == exact["rows"] and partial["missing_names"] == ["MissingA", "MissingZ"]
        full = c.call("type_catalog", **subset, known={})
        assert full["missing_names"] == partial["missing_names"] and len(full["digests"]) == 1
        same = c.call("type_catalog", **subset, if_digest=full["digest"])
        assert same["unchanged"] and same["missing_names"] == partial["missing_names"]
        none = c.call("type_catalog", names="MissingA", allow_missing=True)
        assert none["missing_names"] == ["MissingA"] and none["rows"] == []
        c.declare("struct MissingA { int value; };")
        c.call("analysis_wait")
        changed = c.call("type_catalog", **subset, if_digest=full["digest"])
        assert changed["missing_names"] == ["MissingZ"] and changed["rows"] == full["rows"]
        assert changed["digest"] != full["digest"]
        for option in (dict(known={}), dict(if_digest=first["digest"]), dict(xrefs=True), dict(declarations=True)):
            reject(c, "type_catalog", index_only=True, **option)
        old, new = compare(c, CATALOG_QUERY, "type_catalog", dict(**args, if_digest=first["digest"]))
        assert old == first["rows"] and new["unchanged"] and new["checked"] == len(old)
        assert c.call("type_catalog", **args, known=first["digests"])["rows"] == []
        assert c.call("type_catalog", names=["BulkInner", "BulkEnum"], kinds=["enum"])["checked"] == 1
        assert c.call("type_catalog", **args, offset=3, count=3)["rows"] == old[3:6]
        c.python(f"""
import ida_typeinf as ti
assert ti.del_numbered_type(None,{old[0][0]})
""")
        c.declare("struct CatalogItemAdded { short extra; int values[4]; };")
        c.call("analysis_wait")
        delta = c.call("type_catalog", known=first["digests"], **args)
        assert len(delta["rows"]) == 1 and delta["rows"][0][1] == "CatalogItemAdded", delta
        assert delta["removed"] == ([str(old[0][0])] if delta["rows"][0][0] != old[0][0] else [])
        assert c.call("type_catalog", **args, if_digest=new["digest"], count=2)["next_offset"] == 2
        reject(c, "type_catalog", offset=-1)
        reject(c, "type_catalog", known={"1":"bad"})
        reject(c, "type_catalog", kinds=["bad"])


def test_analyze_batch(build, tmp_path):
    with live_session(workload(build, tmp_path)) as c:
        addresses = [c.exports["sample0"], c.exports["sample1"]]
        script = PAIRED + """
out=[]
for ea in mcp_data:
    a=read(ea)
    assert a==read(ea)
    out.append(a[:4])
print(json.dumps(out))
"""
        args = dict(addrs=addresses, match="return ", line_numbers=[2,3], context_lines=1)
        old, result = compare(c, script, "analyze_batch", args, [int(a,16) for a in addresses])
        page = result[0]
        assert page["checked"] == 2 and not page["partial"]
        for ea, (text, warnings, red, overlap) in zip(addresses, old):
            lines = text.splitlines()
            hits = {2,3} | {n for n, line in enumerate(lines,1) if "return " in line}
            assert len(hits) > 2
            expected = [[n,line] for n,line in enumerate(lines,1) if any(abs(n-x)<=1 for x in hits)]
            row = page["functions"][ea]
            assert row["lines"] == expected
            assert row.get("warnings",[]) == warnings and row.get("red",[]) == red
            assert [v[1] for v in row.get("overlaps", [])] == overlap
        delta = c.call("analyze_batch", **args, known_digests=page["digests"])[0]
        assert delta["checked"] == delta["unchanged"] == 2 and not delta["functions"]
        assert c.call("analyze_batch", **args, count=1)[0]["next_offset"] == 1
        assert c.call("analyze_batch", **args, offset=1)[0]["checked"] == 1
        none = dict(addrs=addresses, match="missing_selector")
        before = c.call("analyze_batch", **none, known_digests=page["digests"])[0]
        assert len(before["functions"]) == 2 and all(not row["lines"] for row in before["functions"].values())
        c.python(f"assert ida_name.set_name({addresses[0]},'changedOutsideSelection',ida_name.SN_NOWARN)")
        c.call("analysis_wait")
        after = c.call("analyze_batch", **none, known_digests=before["digests"])[0]
        assert after["unchanged"] == 1 and list(after["functions"]) == [addresses[0]]
        assert not after["functions"][addresses[0]]["lines"]
        assert c.call("analyze_batch", addrs=addresses[0], warnings_only=True)[0]["checked"] == 1
        assert c.call("analyze_batch", addrs=addresses[0], max_output_chars=0)[0]["decompiled"]
        error = c.call("analyze_batch", addrs=["0"], pseudocode_only=True)[0]
        assert error["errors"] and error["partial"] and error["unchanged"] == 0
        truncated = c.call("analyze_batch", addrs=addresses, pseudocode_only=True, max_output_chars=500)
        assert truncated["truncated"] and truncated["partial"] and truncated["cache_id"]
        reject(c, "analyze_batch", **args, warnings_only=True)
        reject(c, "analyze_batch", addrs=addresses, line_numbers=[0])
        reject(c, "analyze_batch", addrs=addresses, context_lines=1)
        reject(c, "analyze_batch", **args, known_digests={addresses[0]:"bad"})


def test_paired_evidence_excludes_unstable_and_failed_reads(build):
    with live_session(build("decomp_scan")) as c:
        addr = c.exports["raw_record"]
        options = dict(addrs=addr, match="missing_selector")
        stable = c.call("analyze_batch", **options)[0]
        assert stable["checked"] == 1
        c.python("""
from ida_auto_mcp.ida_mcp import api_pseudocode as m
m._native = m.hx.decompile
m._visits = 0
def wrapped(ea, failure, flags):
    assert flags & m.hx.DECOMP_NO_CACHE
    m._visits += 1
    if m._visits == 3:
        raise ValueError("first read failed")
    cf = m._native(ea, failure, flags)
    cf.get_pseudocode()
    if m._visits == 2:
        cf.get_lvars()[0].set_overlapped_var()
    return cf
m.hx.decompile = wrapped
""")
        try:
            changed = c.call("analyze_batch", known_digests=stable["digests"], **options)[0]
            assert not changed["unchanged"] and not changed["digests"]
            assert changed["unstable_functions"][addr][1]["overlaps"]
            failed = c.call("local_evidence", addrs=addr, max_output_chars=0)
            assert failed["errors"][0]["error"] == "first read failed"
            assert "tree" in failed["unstable_functions"][addr][1]
            for partial in (failed, changed):
                assert partial["partial"] and partial["checked"] == 0 and not partial["functions"]
            assert c.python("from ida_auto_mcp.ida_mcp import api_pseudocode as m; print(m._visits)") == "4"
        finally:
            c.python("""
from ida_auto_mcp.ida_mcp import api_pseudocode as m
m.hx.decompile = m._native
del m._native, m._visits
""")


def test_evidence_protected_placeholders(build):
    with live_session(build("decomp_extended", optimization="/Od")) as c:
        addr = c.exports["repeat"]
        c.types(repeat="int __cdecl repeat(int a1, int count);")
        def observe(**kw):
            return c.call("local_evidence", addrs=addr, context_lines=1,
                          timeout_sec=120, **kw)["functions"][addr]
        default = observe()
        candidate = next(r for r in default["rows"] if r[1].startswith("v") and r[3])
        renamed = c.call("rename", batch=dict(local=[dict(func_addr=addr, old=candidate[0], new="a77")]),
                         timeout_sec=120)
        assert renamed["local"][0]["ok"], renamed
        assert not any(r[1] in ("a1", "a77") for r in observe()["rows"])
        result = observe(include_placeholders=True)
        assert {r[1] for r in result["rows"] if r[0] in result["protected_ids"]} == {"a1", "a77"}
        assert "count" not in [r[1] for r in result["rows"]]
        focused = observe(include_placeholders=True, names=["a77"])
        assert focused["protected_ids"] == [candidate[0]]
        assert focused["rows"] == [r for r in result["rows"] if r[1] == "a77"]
        assert focused["missing_names"] == []


def test_compact_local_evidence_compares_hidden_fields(build):
    with live_session(build("decomp_scan")) as c:
        addr = c.exports["raw_record"]
        opts = dict(addrs=addr, all_locals=True, include_placeholders=True, max_output_chars=0)
        full = c.call("local_evidence", **opts)
        assert not full["partial"] and full["functions"][addr]["rows"]
        for detail, size in (("assignments", 4), ("bindings", 3)):
            page = c.call("local_evidence", detail=detail, **opts)
            reference = full["functions"][addr]
            reduced = dict(reference, rows=[row[:size] for row in reference["rows"]])
            del reduced["lines"]
            assert page["columns"] == full["columns"][:size]
            assert page["functions"][addr] == reduced
        import hashlib
        combined = c.call("local_evidence", detail="bindings", include_code=True, **opts)
        assert not combined["partial"]
        result = combined["functions"][addr].copy()
        code = result.pop("code")
        assert code and hashlib.sha256(code.encode()).hexdigest() == result["text_sha256"]
        diagnostics = c.call("pseudocode_check", addrs=addr, include_digests=True)
        assert diagnostics["digests"] == [[addr, result.pop("text_sha256"), result.pop("tree_digest")]]
        assert result == reduced
        reject(c, "local_evidence", addrs=addr, detail="invalid")
        c.python("""
from ida_auto_mcp.ida_mcp import api_bulk as m
m._original_rows = m._local_rows
m._reads = 0
def drift(*args):
    fields = m._original_rows(*args)
    m._reads += 1
    if m._reads == 2:
        fields["rows"][0][5].append([42, "changed field"])
    return fields
m._local_rows = drift
""")
        try:
            page = c.call("local_evidence", detail="bindings", **opts)
            assert page["partial"] and not page["functions"] and page["checked"] == 0
            second = page["unstable_functions"][addr][1]
            assert second["projection"]["rows"][0][5][-1] == [42, "changed field"]
            c.python("from ida_auto_mcp.ida_mcp import api_bulk as m; m._reads = 0")
            page = c.call("local_evidence", names=["not_a_local"], detail="bindings", **opts)
            assert page["partial"] and not page["functions"] and page["checked"] == 0
            assert page["unstable_functions"][addr][1]["projection"]["rows"][0][5][-1] == [42, "changed field"]
        finally:
            c.python("""
from ida_auto_mcp.ida_mcp import api_bulk as m
m._local_rows = m._original_rows
del m._original_rows, m._reads
""")


def test_local_evidence_saved_name_audit(build, tmp_path):
    saved = tmp_path / "saved-names.i64"
    with live_session(build("decomp_record64", "x64", "/O1")) as c:
        ea = c.exports["transform"]
        options = dict(addrs=ea, detail="bindings", names=["missing"], context_lines=0)
        def audit(client):
            page = client.call("local_evidence", audit_saved_names=True, **options)
            assert not page["partial"], page
            fields = page["functions"][ea]
            assert not fields["rows"] and fields["missing_names"] == ["missing"]
            return fields["saved_names"]
        # Prime the compiler-inferred prototype on 9.2 before both strict passes.
        c.code("transform")
        baseline = c.call("local_evidence", max_output_chars=0, **options)
        assert not baseline["partial"], str(baseline)[:800]
        assert "saved_names" not in baseline["functions"][ea]
        assert audit(c) == dict(checked=0, mismatches=0, conflicts=[])
        c.python(f"""
import ida_hexrays as h
cf=h.decompile({ea},flags=h.DECOMP_NO_CACHE)
cf.get_pseudocode()
v=next(x for x in cf.get_lvars() if not x.is_arg_var and x.is_reg1())
u=h.lvar_uservec_t()
for delta,name in ((0,"measuredValue"),(0x10000,"movedValue")):
 entry=h.lvar_saved_info_t()
 entry.ll=h.lvar_locator_t(v.location,v.defea+delta)
 entry.name=name
 u.lvvec.push_back(entry)
h.save_user_lvar_settings({ea},u)
h.mark_cfunc_dirty({ea})
""")
        result = audit(c)
        assert result["checked"] == 2 and result["mismatches"] == 1, result
        conflict, = result["conflicts"]
        assert conflict["saved_name"] == "movedValue" and not conflict["current_names"]
        assert c.call("idb_save", path=str(saved), verify_decompilation="sample", timeout_sec=120)["ok"]
    with live_session(saved, load_exports=False) as copy:
        copy.call("decompile", addr=ea)
        assert audit(copy) == result


def test_local_evidence_prototype_name_override(build, tmp_path):
    saved = tmp_path / "overridden.i64"
    with live_session(build("decomp_callsite")) as c:
        ea = c.exports["three_values"]
        c.types(three_values="int __cdecl three_values(int first, int middle, int last);")

        def audit(client):
            out = client.call("local_evidence", addrs=ea, detail="bindings", names=["first"],
                              audit_saved_names=True, context_lines=0)
            assert not out["partial"], out
            fields = out["functions"][ea]
            assert [r[1] for r in fields["rows"]] == ["first"]
            return fields["prototype_names"], fields["saved_names"]

        original, _ = audit(c)
        assert original == dict(status="checked", checked=3, mismatches=0, conflicts=[])
        c.python(f"""
import ida_hexrays as h
cf=h.decompile({ea},flags=h.DECOMP_NO_CACHE)
cf.get_pseudocode()
arg=cf.get_lvars()[cf.argidx[1]]
info=h.lvar_saved_info_t()
info.ll=h.lvar_locator_t(arg.location,arg.defea)
info.name="visibleMiddle"
assert h.modify_user_lvar_info({ea},h.MLI_NAME,info)
h.mark_cfunc_dirty({ea})
""")
        proto, local = audit(c)
        assert proto["checked"] == 3 and proto["mismatches"] == 1, (proto, local)
        conflict, = proto["conflicts"]
        assert conflict["index"] == 1 and conflict["saved_name"] == "middle"
        assert conflict["current_name"] == "visibleMiddle" and conflict["local_id"]
        assert local["checked"] >= 1 and not local["conflicts"]
        assert c.call("idb_save", path=str(saved), verify_decompilation="sample", timeout_sec=120)["ok"]
    with live_session(saved, load_exports=False) as copy:
        assert audit(copy) == (proto, local)


def test_local_evidence_increment_decrement(build, tmp_path):
    source = tmp_path / "counters.c"
    source.write_text(
        "__declspec(dllexport) int counters(int *p, int n) { int sum=0; "
        "while (n>0) { sum += *p++; --n; } return sum; }", encoding="ascii")
    with live_session(build(str(source), optimization="/Od")) as c:
        addr = c.exports["counters"]
        observed = json.loads(c.python(f"""
import ida_hexrays as h, ida_lines, json
cf=h.decompile({addr}, flags=h.DECOMP_NO_CACHE)
cf.get_pseudocode()
out=[]
for it in cf.treeitems:
    if it.op in (h.cot_preinc,h.cot_predec,h.cot_postinc,h.cot_postdec) and it.cexpr.x.op==h.cot_var:
        e=it.cexpr
        out.append([cf.get_lvars()[e.x.v.idx].name,ida_lines.tag_remove(e.print1(cf))])
print(json.dumps(out))
"""))
        assert any("++" in op for _, op in observed) and any("--" in op for _, op in observed)
        for detail in ("full", "assignments"):
            page = c.call("local_evidence", addrs=addr, all_locals=True, detail=detail, max_output_chars=0)
            assert not page["partial"]
            rows = page["functions"][addr]["rows"]
            for name, operation in observed:
                assert sum(r[3].count(operation) for r in rows if r[1] == name) == 1, observed
