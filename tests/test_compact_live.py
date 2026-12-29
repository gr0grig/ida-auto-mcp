"""Measure real MCP content, not repr or the duplicate structuredContent."""

import json
import os
import jsonschema

from test_decomp_scan_gui import build as build, live_session, pytestmark as pytestmark
from test_recovery_performance import workload


def request(client, tool, **args):
    reply = client.server.server.registry.methods["tools/call"](
        name=tool, arguments=dict(args, instance_id=client.instance))
    assert not reply["isError"], reply
    body = reply["structuredContent"]
    text = reply["content"][0]["text"]
    assert json.loads(text) == body
    from ida_auto_mcp.server import _load_static_ida_tools
    schema = next(t for t in _load_static_ida_tools() if t["name"] == tool).get("outputSchema")
    if schema:
        jsonschema.validate(body, schema)
    return body, text


def samples(c, compact):
    options = dict(max_output_chars=0, timeout_sec=120)
    if compact:
        options["compact"] = True
    code = """import ida_funcs,ida_hexrays,json
rows=[]
for ea in mcp_data:
    cf=ida_hexrays.decompile(ea,None,ida_hexrays.DECOMP_NO_CACHE)
    rows.extend({'function':hex(ea),'name':v.name,'type':str(v.type()),'width':v.width,'argument':v.is_arg_var} for v in cf.get_lvars())
"""
    targets = [c.exports[f"sample{i}"] for i in range(8)]
    py = dict(data=[int(a, 16) for a in targets], **options)
    yield "native", request(c, "py_eval", code=code+"rows", json_result=True, **py)
    yield "stdout", request(c, "py_eval", code=code+"print(json.dumps(rows))", **py)
    scan = dict(addrs=targets, kinds="all", count=8, include_reviewed=True, limit=90,
                verify_stability=True, use_cache=False, strict_legacy=True, stabilize=True, **options)
    offset = 0
    while True:
        page, text = request(c, "decomp_scan", finding_offset=offset, **scan)
        assert not page["errors"] and not page["unstable_functions"] and not page["timed_out"]
        assert len(page["ctree_digests"]) == page["functions_scanned"] == 8
        if offset:
            assert page["page_reused"] and scan["expected_page_digest"] == page["page_digest"]
        yield "scan", (page, text)
        offset += len(page["findings"])
        if page["next_finding_offset"] is None:
            assert offset == page["findings_total"] > 90
            break
        assert offset == page["next_finding_offset"]
        scan["expected_page_digest"] = page["page_digest"]


def test_compact_round_trip(build, tmp_path):
    from test_compact_output import unpack
    with live_session(workload(build, tmp_path)) as c:
        # Prime once so history_compared and priming metadata have the same baseline.
        list(samples(c, False))
        plain = list(samples(c, False))
        packed = list(samples(c, True))
        assert len(plain) == len(packed)
        if os.getenv("IDA_TOKEN_BENCH") == "1":
            import tiktoken
            enc = tiktoken.get_encoding("o200k_base")
            for kind in ("native", "stdout", "scan"):
                before, after = [
                    sum(len(enc.encode_ordinary(text)) for k, (_, text) in run if k == kind)
                    for run in (plain, packed)
                ]
                print(kind, "o200k_base", before, after)
                assert after < before
        for (key, (original, old)), (new_key, (data, new)) in zip(plain, packed):
            assert key == new_key and unpack(data) == original
            assert len(new) <= len(old)
        assert "result_format" in packed[0][1][0] and "stdout_format" in packed[1][1][0]
        assert "finding_columns" in packed[2][1][0]
        code = "import json\nprint(json.dumps([{'label':'alpha','id':i} for i in range(500)]))"
        original, _ = request(c, "py_eval", code=code, max_output_chars=0)
        ref, _ = request(c, "py_eval", code=code, compact=True, max_output_chars=300)
        assert ref["truncated"] and "stdout" not in ref
        cached = c.call("get_cached_output", cache_id=ref["cache_id"], offset=0, size=0)
        assert unpack(json.loads(cached["chunk"])) == original
        # A plain continuation can consume a compact page and vice versa.
        opts = dict(addrs=[c.exports["sample0"]], verify_stability=True, strict_legacy=True,
                    use_cache=False, limit=10, max_output_chars=0)
        first, _ = request(c, "decomp_scan", compact=True, **opts)
        opts.update(finding_offset=10, expected_page_digest=first["page_digest"])
        plain, _ = request(c, "decomp_scan", **opts)
        packed, _ = request(c, "decomp_scan", compact=True, **opts)
        assert plain["page_reused"] and unpack(packed) == plain


def test_plain_py_eval_preview_reports_truncation(build):
    with live_session(build("decomp_callsite")) as c:
        code = "import json\nprint(json.dumps(['abc' * 6000, 'конец'], ensure_ascii=False))"
        original = c.call("py_eval", code=code, max_output_chars=0)
        assert not original.get("truncated") and not original["stderr"]
        for limit in (10000, 256, 1):
            preview = c.call("py_eval", code=code, max_output_chars=limit)
            assert preview["truncated"] and preview["cache_id"]
            assert original["stdout"].startswith(preview["stdout"])
            if limit >= 256:
                assert preview["stdout"]
            full = c.call("get_cached_output", cache_id=preview["cache_id"], offset=0, size=0)
            assert len(full["chunk"]) == preview["total_chars"]
            assert json.loads(full["chunk"]) == original
        failed = c.call("py_eval", code="print('x'*12000)\nraise ValueError('bad value')",
                        max_output_chars=512)
        assert failed["truncated"] and "bad value" in failed["stderr"]
