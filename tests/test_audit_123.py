from test_review_10_cases import (
    copy_case as copy_case,
    live_session,
    pytestmark as pytestmark,
)
import json
import pytest


def test_19(copy_case):
    with live_session(copy_case("scan_nondet_pass3_vs_pass4"), load_exports=False) as c:
        addrs = json.loads(
            c.python(
                "print(json.dumps([hex(ida_funcs.getn_func(i).start_ea) for i in range(40)]))"
            )
        )
        for cap in [0, None, 1500]:
            args = dict(
                addrs=addrs, kinds="all", limit=500, finding_offset=0, timeout_sec=900
            )
            if cap is not None:
                args["max_output_chars"] = cap
            reply = c.server.server.registry.methods["tools/call"](
                name="decomp_scan", arguments=dict(instance_id=c.instance, **args)
            )
            page = reply["structuredContent"]
            assert page["functions_scanned"] == 40
            if cap == 0:
                full = page
                assert (
                    not full["partial"]
                    and len(full["findings"]) == full["findings_total"] > 30
                )
                continue
            assert page["partial"] and page["truncated"] and page["cache_id"]
            assert json.loads(reply["content"][0]["text"]) == page
            assert page["page_digest"] == full["page_digest"]
            if page["findings"]:
                assert page["next_finding_offset"] == len(page["findings"])
                args.update(
                    finding_offset=page["next_finding_offset"],
                    expected_page_digest=page["page_digest"],
                    max_output_chars=0,
                )
                assert (
                    page["findings"] + c.call("decomp_scan", **args)["findings"]
                    == full["findings"]
                )
            else:
                assert "max_output_chars" in page["coverage_warning"]


@pytest.mark.parametrize("first", [True, False])
def test_28(copy_case, first):
    with live_session(copy_case("rtti_items_split"), load_exports=False) as c:
        c.python("""ea=0x180851D88
t=ida_typeinf.tinfo_t()
assert ida_nalt.get_tinfo(t,ea) and t.get_size()==24
assert ida_bytes.del_items(ea,ida_bytes.DELIT_SIMPLE,24)
assert ida_bytes.create_struct(ea,24,t.get_tid())
ida_nalt.set_tinfo(ea,t)""")
        assert c.call("analysis_wait", timeout_sec=60)["finished"]
        row = c.call_result(
            "py_eval",
            code=f"""ea=0x180851D88
if {first}: ida_nalt.del_tinfo(ea)
assert ida_bytes.del_items(ea,ida_bytes.DELIT_SIMPLE,24)
assert ida_bytes.create_data(ea,ida_bytes.FF_DWORD,4,idaapi.BADADDR)
if not {first}: ida_nalt.del_tinfo(ea)""",
        )
        assert row["partial"] and not row["ok"] and row["status"] == "integrity_failed"
        (ex,) = row["data_integrity"]["examples"]
        assert (ex["addr"], ex["declared"], ex["physical"]) == ("0x180851d88", 24, 4)
        assert not ex["restored"] and ex["declaration_lost"]
        assert (
            c.call("operation_status")["last_integrity_failure"]["data_integrity"]
            == row["data_integrity"]
        )


@pytest.mark.parametrize(
    "point", ["create", "invalidate", "finish", "propagation", "failed_propagation"]
)
def test_52_late_commit(point, copy_case, tmp_path, monkeypatch):
    import os
    from pathlib import Path
    import shutil
    import ida_auto_mcp

    # Isolate a delayed SDK return in a disposable copy of the worker.
    root = tmp_path / "injection"
    worker = shutil.copytree(
        Path(ida_auto_mcp.__file__).parent,
        root / "ida_auto_mcp",
        ignore=shutil.ignore_patterns("__pycache__"),
    )
    module = worker / "ida_mcp" / "api_formats.py"
    source = module.read_text(encoding="utf-8")
    apply = {
        "failed_propagation": "        apply()",
        "propagation": "        apply()",
        "create": "        if checkpoint:",
        "invalidate": "        api_types._invalidate_type_users()",
        "finish": "        finished = compat.SDK.finish_undo(ida_undo, token)",
    }[point]
    assert apply in source
    module.write_text(
        source
        if point.endswith("propagation")
        else source.replace(
            apply,
            (
                apply + "\n        import time as clock\n        clock.sleep(1.7)"
                if point != "create"
                else "        import time as clock\n        clock.sleep(1.7)\n" + apply
            ),
            1,
        ),
        encoding="utf-8",
    )
    if point.endswith("propagation"):
        guard = worker / "ida_mcp" / "data_guard.py"
        prefix, sep, tail = guard.read_text(encoding="utf-8").rpartition(
            "    return result"
            if point == "propagation"
            else "    failed = [r for r in changed"
        )
        assert sep
        guard.write_text(
            prefix
            + "    if isinstance(result,list) and result and result[0].get('undo_token'):\n        import time\n        time.sleep(1.7)\n"
            + (
                "        propagation=RuntimeError('injected interruption')\n"
                if point == "failed_propagation"
                else ""
            )
            + sep
            + tail,
            encoding="utf-8",
        )
    monkeypatch.setenv(
        "PYTHONPATH", str(root) + os.pathsep + os.environ.get("PYTHONPATH", "")
    )
    import time
    from test_review_10_cases import THUNK_PROTOTYPES

    with live_session(copy_case("settype_timeout"), load_exports=False) as c:
        addr, signature = next(iter(THUNK_PROTOTYPES.items()))
        query = f"print(idc.get_type({addr}))"
        before = c.python(query)
        edit = dict(
            kind="function",
            addr=addr,
            signature=signature,
            preserve_locals=True,
            verify_locals=True,
            allow_rename=True,
            caller_limit=0,
        )
        start = time.monotonic()
        result = c.server.router.route_request(
            "tools/call",
            dict(
                name="set_type",
                arguments=dict(instance_id=c.instance, edits=[edit], timeout_sec=1),
            ),
        )
        assert time.monotonic() - start < 1.5, result
        assert (
            result.get("pending") and result["timed_out"] and result["applied"] is None
        ), str(result)[:700]
        for _ in range(60):
            status = c.call("operation_status")
            late = next(
                (
                    x
                    for x in status.get("recent_type_operations", [])
                    if x["operation_id"] == result["operation_id"]
                ),
                None,
            )
            if late:
                break
            time.sleep(0.1)
        assert late and late["rolled_back"] and late["applied"] is False, status
        if point == "failed_propagation":
            assert (
                late["integrity_failed"]
                and status["last_integrity_failure"]["data_integrity"][
                    "propagation_error"
                ]
                == "injected interruption"
            )
        assert c.python(query) == before
