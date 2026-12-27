"""Live regression checks for the follow-up audit of the 1.0 report."""

import json
from unittest.mock import patch

from ida_auto_mcp.filelock import FileLock
from test_review_10_cases import (
    _backup_copy,
    copy_case as copy_case,
    live_session,
    pytestmark as pytestmark,
)


def test_aligned_allocation(tmp_path, monkeypatch):
    with live_session(
        _backup_copy("at", tmp_path, monkeypatch), load_exports=False
    ) as c:
        args = dict(addrs=["0x1800102b0"], include_reviewed=True, max_output_chars=0)
        for group in ("layout", "all", "type_conflict"):
            page = c.scan(**args, kinds=group, limit=500)
            assert not page["partial"]
            rows = [
                r
                for r in page["findings"]
                if r["ea"] == "0x18001033f" and r["rule"] == "type_conflict"
            ]
            if group == "type_conflict":
                (row,) = rows
                assert row["status"] == "remnant" and "32-byte" in row["evidence"], row
            else:
                assert not rows, rows


def test_integrity(copy_case):
    with live_session(copy_case("rtti_items_split"), load_exports=False) as c:
        c.python("""ea=0x180851D88
t=ida_typeinf.tinfo_t()
assert ida_nalt.get_tinfo(t,ea) and t.get_size()==24
assert ida_bytes.del_items(ea,ida_bytes.DELIT_SIMPLE,24)
assert ida_bytes.create_struct(ea,24,t.get_tid())
ida_nalt.set_tinfo(ea,t)""")
        assert c.call("analysis_wait", timeout_sec=60)["finished"]
        code = """ea=0x180851D88
t=ida_typeinf.tinfo_t()
assert ida_nalt.get_tinfo(t,ea)
assert ida_bytes.del_items(ea,ida_bytes.DELIT_SIMPLE,24)
assert ida_bytes.create_data(ea,ida_bytes.FF_DWORD,4,idaapi.BADADDR)
ida_nalt.set_tinfo(ea,t)
assert idc.set_cmt(ea+12,'preserve this annotation',0)
print('X'*500)"""
        reply = c.server.server.registry.methods["tools/call"](
            name="py_eval",
            arguments=dict(
                instance_id=c.instance, code=code, timeout_sec=5, max_output_chars=400
            ),
        )
        status = reply["structuredContent"]
        last = c.call("operation_status").get("last_integrity_failure")
        assert last and last["tool"] == "py_eval" and last["operation_id"], (
            status,
            last,
        )
        raw = reply["content"][0]["text"]
        assert len(raw) <= 400 and json.loads(raw) == status
        assert (
            status["truncated"]
            and status["partial"]
            and not status["ok"]
            and status["cache_id"]
        )
        assert (
            status["status"] == "integrity_failed"
            and status["data_integrity"]["mismatches"] == 1
        )
        for report in (status["data_integrity"], last["data_integrity"]):
            (item,) = report["examples"]
            assert (item["addr"], item["declared"], item["physical"]) == (
                "0x180851d88",
                24,
                4,
            )
        assert c.python("print(idc.get_item_size(0x180851D88))") == "4"


def test_context_after_failed_read(copy_case):
    with live_session(copy_case("declare_this_param"), load_exports=False) as c:
        assert c.python("print(ida_nalt.get_root_filename().lower())") == "ctc.dll"
        ctx = c.call("py_context", action="create")["context_id"]
        assert (
            c.call("py_eval", code="x=77;print(x)", context_id=ctx)["stdout"].strip()
            == "77"
        )
        # This private registry is deliberately unreadable during request 43.
        # Full capture must still record the actual routing failure once.
        trace = c.server.debug_logs
        enabled = trace.configure(dict(action="enable", scope="global", level="full"), None)
        assert enabled["ok"], enabled
        with (
            FileLock(c.server.registry.lock_path),
            patch.object(
                c.server.registry, "_load", side_effect=OSError("test read failure")
            ),
        ):
            c.server.registry._cached_data = None
            result = c.server.server.registry.dispatch(
                {
                    "jsonrpc": "2.0",
                    "id": 43,
                    "method": "tools/call",
                    "params": {
                        "name": "py_eval",
                        "arguments": dict(
                            instance_id=c.instance,
                            context_id=ctx,
                            code="x=1",
                            timeout_sec=10,
                        ),
                    },
                }
            )
            assert "lock_timeout" in str(result)
        pair = [
            event
            for path in trace.root.glob("*/" + enabled["session_id"] + ".jsonl")
            for event in map(json.loads, path.read_text(encoding="utf-8").splitlines())
            if event["payload"].get("id") == 43
        ]
        assert [event["event"] for event in pair] == ["request", "response"]
        assert pair[0]["payload"]["params"]["arguments"]["code"] == "x=1"
        assert pair[1]["failed"] and pair[1]["payload"] == result
        assert pair[0]["call"] == pair[1]["call"] and not trace.last_error
        for i in range(2):
            assert (
                c.call("py_eval", code="print(x)", context_id=ctx, timeout_sec=10)[
                    "stdout"
                ].strip()
                == "77"
            )


def test_compare_entire_database_across_backends(copy_case, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    import shutil
    import pytest
    from test_decomp_scan_gui import HEADLESS, _headless_instance, Client

    if HEADLESS:
        pytest.skip("This paired test requires the isolated GUI runner")

    def read(client):
        result, total = [], 0
        for offset in range(0, 3904, 40):
            args = dict(
                kinds="all",
                count=40,
                limit=500,
                offset=offset,
                max_output_chars=0,
                timeout_sec=900,
            )
            rows = []
            while True:
                page = client.call("decomp_scan", **args)
                assert (
                    page["functions_total"] == 3904
                    and not page["errors"]
                    and not page["timed_out"]
                )
                assert not page["unstable_functions"] and not page["changed_findings"]
                assert len(page["ctree_digests"]) == min(40, 3904 - offset)
                rows.extend(page["findings"])
                if page["next_finding_offset"] is None:
                    break
                args.update(
                    finding_offset=page["next_finding_offset"],
                    expected_page_digest=page["page_digest"],
                )
            assert len(rows) == page["findings_total"]
            total += len(rows)
            result.append(
                json.dumps([page["page_digest"], page["ctree_digests"], rows])
            )
        assert total > 29000
        print("Full cross-backend pass", total, flush=True)
        return result

    source = copy_case("scan_nondet_pass3_vs_pass4")
    other = shutil.copyfile(source, source.with_name("headless.i64"))
    with (
        live_session(source, load_exports=False) as gui,
        monkeypatch.context() as settings,
    ):
        settings.delenv("IDAUSR", raising=False)
        settings.delenv("MCP_TEST_DIALOG_DIR", raising=False)
        with _headless_instance(other) as iid, ThreadPoolExecutor(2) as pool:
            other_client = Client(iid)
            assert other_client.call("analysis_wait", timeout_sec=60)["finished"]
            left, right = pool.map(read, [gui, other_client])
            changed = [
                i * 40
                for i, (a, b) in enumerate(zip(left, right, strict=True))
                if a != b
            ]
            assert not changed, changed


def test_52_late_native_return(copy_case, tmp_path, monkeypatch):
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
    module = worker / "ida_mcp" / "api_types.py"
    source = module.read_text(encoding="utf-8")
    apply = "success = ida_typeinf.apply_tinfo(func.start_ea, tif, ida_typeinf.TINFO_DEFINITE)"
    assert source.count(apply) == 1
    module.write_text(
        source.replace(
            apply,
            apply
            + "\n                import time as clock\n                clock.sleep(1.7)",
        ),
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
        assert c.python(query) == before


def test_53_conditional_nested_callbacks(copy_case):
    source = copy_case("rua_calls_uncertain")
    declaration = """#define CHOOSE 1
struct MyWrap {
  struct InnerTest { int (*call)(void *this, int number); } inner;
  union { void (*exec)(void *this, void *arg); void *ptr; } alt;
#if CHOOSE
  void (*go)(void *this, int right);
#else
  void (*go)(void *this, int wrong);
#endif
};"""
    verify = """import ida_typeinf as ti
t=ti.tinfo_t()
assert t.get_named_type(None,'MyWrap') and t.get_size()==24
names={}
for m in t.iter_udt():
    for item in (list(m.type.iter_udt()) if m.type.is_udt() else [m]):
        if not item.type.is_funcptr():
            continue
        args=ti.func_type_data_t()
        assert item.type.get_pointed_object().get_func_details(args)
        names[item.name]=[a.name for a in args]
assert names==dict(call=['this','number'], exec=['this','arg'], go=['this','right']),names"""
    with live_session(source, load_exports=False) as c:
        c.declare("struct OriginalCb { int (*Fn)(int original); };")
        (alias,) = c.call(
            "declare_type", decls="#define OriginalCb DifferentCb\nstruct OriginalCb { int (*Fn)(int changed); };"
        )
        assert alias["ok"] and alias["callback_names_warning"] and not alias.get("callback_names")
        c.declare(
            "#if 0\nstruct OriginalCb { int (*Fn)(int disabled); };\n#endif\nstruct ActiveCb { int (*Fn)(int active); };"
        )
        c.python("""import ida_typeinf as ti
for name, expected in [('OriginalCb','original'),('ActiveCb','active')]:
    record=ti.tinfo_t()
    assert record.get_named_type(None,name)
    fn=next(iter(record.iter_udt())).type.get_pointed_object()
    args=ti.func_type_data_t()
    assert fn.get_func_details(args) and args[0].name==expected, (name,str(fn))""")
        (row,) = c.call("declare_type", decls=declaration)
        assert (
            row["ok"] and sum(item["verified"] for item in row["callback_names"]) == 3
        ), row
        c.python(verify)
        assert c.call("idb_save")["ok"]
    with live_session(source, load_exports=False) as again:
        again.python(verify)


def test_18_reviews_gui_to_idalib(copy_case, monkeypatch):
    import pytest
    import shutil
    from test_decomp_scan_gui import HEADLESS, _headless_instance, Client

    if HEADLESS:
        pytest.skip("Save in the isolated GUI first")
    source = copy_case("libctc_db_repro_unstable")
    addr = "0x1802ebc50"
    args = dict(
        addrs=[addr], kinds="all", include_reviewed=True, max_output_chars=0, limit=500
    )

    def names(c):
        page = c.scan(**args)
        assert not page["partial"] and not page["unstable_functions"]
        rows = [
            r for r in page["findings"] if r["rule"] in {"local_name", "argument_name"}
        ]
        assert len(rows) == 5
        (var,) = [r for r in rows if r.get("subject") == "lvar 6"]
        assert var["ea"] == "0x1802ebc84" and var["evidence"] in {
            "v6: _QWORD[128]",
            "v6: _OWORD[64]",
        }
        return rows

    with live_session(source, load_exports=False) as c:
        rows = names(c)
        record = c.call(
            "review_batch",
            partial=True,
            verbose=True,
            items=[dict(r, note="GUI to IDA Library") for r in rows],
        )
        assert record["saved"] == 5
        assert c.call("idb_save")["ok"]
        ids = {r["review_id"] for r in names(c)}
    target = shutil.copyfile(source, source.with_name("copy.i64"))
    monkeypatch.delenv("IDAUSR", raising=False)
    monkeypatch.delenv("MCP_TEST_DIALOG_DIR", raising=False)
    with _headless_instance(target) as iid:
        lib = Client(iid)
        assert lib.call("analysis_wait", timeout_sec=60)["finished"]
        after = names(lib)
        assert {r["review_id"] for r in after} == ids
        assert all(
            r["review_state"] == "reviewed" and r["review_note"] == "GUI to IDA Library"
            for r in after
        ), after
