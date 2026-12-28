"""Independent decoder and regression checks for the compact wire format."""

import json
import pytest

from ida_auto_mcp.compact_output import compact_python, compact_scan
from ida_auto_mcp.server import _scan_summary
from test_python_contexts import api as api, create


def decode(rows, meta):
    if "columns" in meta:
        names = meta["columns"]
        values = meta.get("values", {})
        result = []
        for row in rows:
            assert len(row) in (len(names), len(names) + 1)
            obj = {k: values[k][v] if k in values else v for k, v in zip(names, row)}
            if len(row) > len(names):
                assert not row[-1].keys() & obj.keys()
                obj.update(row[-1])
            result.append(obj)
        rows = result
    if "json" in meta:
        text = json.dumps(rows, ensure_ascii=meta["json"] == "ascii",
                          separators=(",", ":") if meta["tight"] else None)
        return text + ("\n" if meta["newline"] else "")
    return rows


def unpack(page):
    copy = page.copy()
    if "finding_columns" in copy:
        copy["findings"] = decode(copy["findings"], dict(
            columns=copy.pop("finding_columns"), values=copy.pop("finding_values", {})))
    for field in ("result", "stdout"):
        if field + "_format" in copy:
            copy[field] = decode(copy[field], copy.pop(field + "_format"))
    return copy


def test_sparse_scan_does_not_change_findings_or_treat_null_as_absent():
    rows = [dict(function=None, ea=hex(i), evidence="field α", status="review",
                 rule="global_name", review_id=str(i)) for i in range(60)]
    rows[3].update(related_addrs=["0x42"], review_note="", requires_reconfirmation=False)
    rows[19].update(callback_stub={"field": "v", "target": "0x0"})
    rows[-1]["function"] = "0x0"
    page = dict(findings=rows, counts={"global_name": 60}, errors=[{"error": "fail", "addr": None}],
                page_digest="a"*64, findings_total=90, next_finding_offset=70, next_offset=1)
    original = json.loads(json.dumps(page))
    packed = compact_scan(page)
    assert packed["finding_values"]["rule"] == ["global_name"]
    assert page == original == unpack(packed)
    preview = _scan_summary(packed, 1100, "test", 10)
    n = len(preview["findings"])
    assert 0 < n < len(rows) and preview["next_finding_offset"] == 10 + n
    assert unpack(preview)["findings"] == rows[:n]
    tiny = _scan_summary(packed, 25, "test", 10)
    assert tiny["next_finding_offset"] is tiny["next_offset"] is None
    assert not tiny["findings"] and "finding_columns" not in tiny
    assert tiny["cache_id"] == "test" and tiny["errors_total"] == 1
    assert compact_scan({"findings": rows[:1]}) == {"findings": rows[:1]}


@pytest.mark.parametrize("ascii_only", [False, True])
@pytest.mark.parametrize("tight", [False, True])
def test_printed_json_exact_round_trip(ascii_only, tight):
    records = [{"a": "Имя 🐾", "b": [None, False, i, 0.0, -0.0], "c": {"m": "b"}} for i in range(42)]
    text = json.dumps(records, ensure_ascii=ascii_only, separators=(",", ":") if tight else None)
    data = dict(stdout=text+"\n", result=text, stderr="")
    packed = compact_python(data, False)
    assert packed["stdout_format"]["values"]["a"] == ["Имя 🐾"]
    assert unpack(packed) == data
    assert len(json.dumps(packed)) < len(json.dumps(data))


@pytest.mark.parametrize("text", [
    "[not json" + "x"*80, '{"duplicate":1,"duplicate":2,"other":"' + "x"*90 + '"}',
    '[NaN, "' + "x"*120 + '"]', r'["\ud800", "' + "x"*100 + '"]',
    "[]"*40, "["*1200 + "]"*1200,
])
def test_noncanonical_stdout_stays_verbatim(text):
    data = dict(stdout=text, result="", stderr="")
    assert compact_python(data, False) == data


def test_tiny_relative_saving_keeps_original_text():
    # A few delimiters around a large scalar cost less than the format metadata.
    text = json.dumps(["z" * 150000] + ["word"] * 70)
    data = dict(stdout=text, result="", stderr="")
    assert compact_python(data, False) == data


def test_script_data_and_dictionary_labels_are_not_failures():
    from ida_auto_mcp.tools.debug_logs import _failed
    records = [{"error": "regular data", "id": i} for i in range(32)]
    original = dict(stdout=json.dumps(records), result=records, stderr="")
    packed = compact_python(original, True)
    assert "error" in packed["stdout_format"]["values"]
    reply = dict(result=dict(structuredContent=packed))
    assert not _failed(reply, "py_eval")
    packed["stderr"] = "failure"
    assert _failed(reply, "py_eval")


def test_native_output_executes_even_on_digest_hits(api):
    ctx = create(api)
    code = "hits+=1\n[{'name':'unchanged value', 'index':i} for i in range(50)]"
    api.py_eval("hits=0", context_id=ctx)
    def run(compact, digest="new", **kwargs):
        return api.py_eval(code, context_id=ctx, json_result=True, if_digest=digest,
                           compact=compact, **kwargs)
    original = run(False)
    packed = run(True)
    assert "result_format" in packed and unpack(packed) == original
    assert run(True, original["digest"])["unchanged"]
    for kw in (dict(save_as="stored"), dict(checkpoint="task")):
        assert "regular evaluation" in api.py_eval("hits+=1", context_id=ctx, compact=True, **kw)["stderr"]
    assert api.py_eval("hits", context_id=ctx)["result"] == "3"
    failed = api.py_eval("print('before'); assert False", compact=True, if_digest=original["digest"])
    assert failed["stdout"] == "before\n" and "AssertionError" in failed["stderr"]
    assert "stdout_format" not in failed
