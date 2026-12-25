"""Public synthetic regressions for the 0.99 incident list."""

import json

from test_decomp_scan_gui import build as build, live_session, pytestmark as pytestmark


def test_03_preview_field(build):
    with live_session(build("decomp_callsite")) as c:
        c.declare("struct EntryRecord { int x; };")
        args = dict(struct="EntryRecord", field="x", name="counter")
        preview = c.call("rename_field", **args)
        assert preview["preview"] and not preview["applied"] and "preview=false" in preview["hint"]
        assert c.call("rename_field", preview=False, **args)["applied"]


def test_04_05_annotation_consent(build):
    with live_session(build("decomp_callsite")) as c:
        addr = c.exports["one_value"]

        def current():
            return c.python(f"print(ida_name.get_ea_name({addr}))")

        original = current()
        item = dict(addr=addr, name="renamedFixture", expected_name=original)
        preview = c.call("apply_annotations", items=[item])
        (row,) = preview["results"]
        assert preview["status"] == row["status"] == "preview"
        assert "ok" not in row and "name" in row["would_apply"] and preview["applied_count"] == 0
        assert current() == original
        out = c.call("apply_annotations", items=[item], dry_run=False)
        assert out["applied_count"] == 1 and current() == item["name"], out
        stale = c.call("apply_annotations", items=[dict(item, name="unexpected")], dry_run=False)
        assert not stale["ok"] and current() == item["name"]


def test_06_21_27_compact_and_partial_reviews(build):
    with live_session(build("decomp_evidence")) as c:
        c.python("""
import ida_bytes, ida_segment
assert ida_segment.add_segm(0, 0x30000000, 0x30000100, "review_data", "DATA")
for i in range(25):
    assert ida_bytes.create_dword(0x30000000+4*i, 4)
""")
        findings = c.call(
            "decomp_scan", kinds="globals", global_start="0x30000000", count=25, limit=25, max_output_chars=0
        )["findings"]
        items = [dict(row, note="Reviewed fixture. " * 44) for row in findings]
        assert len(items) == 25
        one = c.call("review_batch", items=items[:1], max_output_chars=800)
        assert one["saved"] == 1 and one["reviews"][0]["review_id"]
        response = c.server.server.registry.dispatch(
            dict(
                jsonrpc="2.0",
                id=9,
                method="tools/call",
                params=dict(name="review_batch", arguments=dict(instance_id=c.instance, items=items[1:23])),
            )
        )["result"]
        data = json.loads(response["content"][0]["text"])
        assert data == response["structuredContent"]
        assert data["saved"] == len(data["reviews"]) == 22
        mixed = [
            dict(items[23], evidence="stale"),
            items[24],
            dict(rule="warning", function="0x30000000", ea="0x30000000", note="gone"),
        ]
        output = c.call("review_batch", items=mixed, partial=True)
        assert output["saved"] == 1 and output["skipped"] == 2
        stale, valid, missing = output["reviews"]
        assert missing["status"] == "stale" and missing["current"] == []
        assert stale["index"] == 0 and stale["current"][0]["evidence"] == items[23]["evidence"]
        assert valid["index"] == 1 and valid["review_id"]
        assert c.call("review_finding", action="list", count=1)["total"] == 24


def test_08_explicit_timeout_across_rename(build):
    with live_session(build("decomp_nested_loops", optimization="/Od")) as c:
        ea = c.exports["weighted_sum"]
        code = f"""
import ida_hexrays as h, time
start = time.monotonic()
while time.monotonic()-start < 16:
    pass
assert h.rename_lvar({ea}, "i", "outerTimed")
print("done")
"""
        result = c.call("py_eval", code=code, timeout_sec=45)
        assert result["stdout"].strip() == "done", result
        assert "outerTimed" in {r["name"] for r in c.call("list_locals", addr=ea)["locals"]}
        for budget in (1, 0, 901):
            out = c.server.router.route_request(
                "tools/call",
                dict(name="py_eval", arguments=dict(instance_id=c.instance, timeout_sec=budget, code=code)),
            )
            assert out["isError"] and ("timed out" if budget == 1 else "timeout_sec") in str(out), out


def test_10_13_group_and_stale_locator(build):
    with live_session(build("decomp_nested_loops", optimization="/Od")) as c:
        addr = c.exports["weighted_sum"]
        ops = [dict(func_addr=addr, old=v, new=n) for v, n in [("i", "outerLoop"), ("j", "innerLoop")]]
        result = c.call("rename", batch=dict(local=ops), timeout_sec=60)
        assert result["local_verified"] == 2 and result["local_failed"] == 0, result
        (stale,) = c.call("rename", batch=dict(local=ops[:1]))["local"]
        assert not stale["ok"] and "list_locals" in stale["error"]
        assert any(v["name"] == "outerLoop" and v["local_id"] for v in stale["candidates"])


def test_17_create_snapshot_directory(build, tmp_path):
    with live_session(build("decomp_callsite")) as c:
        dest = tmp_path / "nested" / "sample.i64"
        failed = c.call_result("idb_save", path=str(dest))
        assert not failed["ok"] and "create_dirs" in failed["error"], failed
        assert not dest.exists()
        assert c.call("idb_save", path=str(dest), create_dirs=True)["ok"] and dest.is_file()


def test_23_safe_clock_and_json(build):
    with live_session(build("decomp_callsite")) as c:
        assert (
            c.python("import time\nprint(time.time()>0 and time.perf_counter()<=time.perf_counter())")
            == "True"
        )
        for code in ("open('sample')", "import json\njson.load(None)", "import json\njson.dump({}, None)"):
            failed = c.call("py_eval", code=code)
            assert "mcp_data" in failed["stderr"], failed


def test_15_busy_second_client(build):
    import concurrent.futures
    import time
    from ida_auto_mcp.router import InstanceRouter

    with live_session(build("decomp_callsite")) as c:
        second = InstanceRouter(c.server.registry)
        with concurrent.futures.ThreadPoolExecutor(1) as pool:
            future = pool.submit(
                c.server.router.route_request,
                "tools/call",
                dict(
                    name="py_eval",
                    arguments=dict(
                        instance_id=c.instance,
                        timeout_sec=40,
                        code="for i in range(500000000):\n    value = i+1",
                    ),
                ),
            )
            for _ in range(80):
                operations = c.call("operation_status")["operations"]
                if operations:
                    break
                time.sleep(0.05)
            op = operations[0]
            args = dict(name="server_health", arguments=dict(instance_id=c.instance))
            try:
                reply = second.route_request("tools/call", args)
                assert reply.get("reason") == "instance_busy" and reply["transient"], reply
                assert reply["operation_id"] == op["operation_id"] and reply["elapsed_sec"] >= 0
            finally:
                c.call("cancel_operation", operation_id=op["operation_id"])
            assert future.result(timeout=10)["isError"]
            assert not second.route_request("tools/call", args).get("error")


def test_19_qualified_on_native_database(build):
    with live_session(build("decomp_callsite")) as c:
        for declaration, name, size in [
            ("struct Fixture::Nest::Pair { int x, y; };", "Fixture::Nest::Pair", 8),
            ("struct PairList { Fixture::Nest::Pair pairs[2]; };", "PairList", 16),
        ]:
            (row,) = c.call("declare_type", decls=declaration, expected_layouts=dict(name=name, size=size))
            assert row["ok"], row


def test_18_saved_local_names_between_copies(build, tmp_path):
    with live_session(build("decomp_nested_loops", optimization="/Od")) as c:
        addr = c.exports["weighted_sum"]
        path = tmp_path / "before_rename.i64"
        assert c.call("idb_save", path=str(path))["ok"]
        ops = [dict(func_addr=addr, old=v, new=n) for v, n in [("i", "savedOuter"), ("j", "savedInner")]]
        assert c.call("rename", batch=dict(local=ops))["local_verified"] == 2
        snapshot = c.call("saved_local_names", addr=addr)
        assert {"savedOuter", "savedInner"} <= set(snapshot["names"].values()), snapshot
    with live_session(path, load_exports=False) as c:
        args = dict(addr=addr, snapshot=snapshot)
        preview = c.call("saved_local_names", **args)
        assert preview["would_apply"] == 2 and not preview["applied"]
        assert not c.call("saved_local_names", addr=addr)["count"]
        mismatch = c.server.router.route_request(
            "tools/call",
            dict(
                name="saved_local_names",
                arguments=dict(
                    instance_id=c.instance,
                    addr=addr,
                    snapshot=dict(snapshot, function_digest="bad"),
                    preview=False,
                ),
            ),
        )
        assert mismatch["isError"]
        result = c.call("saved_local_names", preview=False, **args)
        assert result["applied"] == 2 and result["status"] == "verified_storage"
        assert c.call("saved_local_names", addr=addr) == snapshot
        assert {"savedOuter", "savedInner"} <= {v["name"] for v in c.call("list_locals", addr=addr)["locals"]}


def test_25_idat_error_has_diagnostics(tmp_path, monkeypatch):
    from ida_auto_mcp.tools import database
    from pathlib import Path

    def fail(args, **kw):
        Path(args[2][2:]).write_text("idat load failed", encoding="utf-8")
        kw["stdout"].write(b"native error")
        from unittest.mock import MagicMock

        process = MagicMock(returncode=1)
        process.__enter__.return_value = process
        process.poll.return_value = 1
        return process

    path = tmp_path / "test.i64"
    path.write_bytes(b"fixture")
    monkeypatch.setattr(database.subprocess, "Popen", fail)
    out = database._verify(None, path, tmp_path / "idat.exe", 10, None)
    assert out["reason"] == "idat_exit" and out["exit_code"] == 1
    assert out["log_tail"] == "idat load failed" and out["console_tail"] == "native error"
