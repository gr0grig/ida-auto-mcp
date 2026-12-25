"""Live GUI regressions restricted to fresh synthetic fixtures and a private registry."""
import concurrent.futures
from pathlib import Path
import time

import pytest

from test_gui_exit import gui, build, pytestmark


def test_gui_open_and_verify(build, tmp_path):
    with gui(build("decomp_callsite"), create=True) as (c, path):
        version = c.python("print(idaapi.get_kernel_version())")
        snapshot = tmp_path / "копия.i64"
        assert c.call("idb_save", path=str(snapshot))["ok"]
        report = c.call("idb_verify", path=str(snapshot), version=version)
        assert report["compared"] and report["ok"] and report["functions"] > 0
        assert report["version"] == version
        def launch():
            return c.server.server.registry.methods["tools/call"]("gui_open", {
                "path": str(snapshot), "version": version, "timeout": 30})
        opened = launch()
        assert not opened["isError"], opened
        info = opened["structuredContent"]
        assert not info["reused"] and info["instance_id"] != c.instance
        assert Path(info["idb_path"]) == snapshot
        try:
            assert launch()["structuredContent"]["reused"]
        finally:
            closed = c.server.router.route_request("tools/call", {"name": "ida_close", "arguments": {
                "instance_id": info["instance_id"], "expected_path": str(snapshot)}})
            assert closed["structuredContent"]["close_scheduled"]
            from ida_multi_mcp.health import is_process_alive
            for _ in range(200):
                if not is_process_alive(info["pid"]):
                    break
                time.sleep(.1)
            assert not is_process_alive(info["pid"])


def test_operation_control(build):
    with gui(build("decomp_callsite"), create=True) as (c, path):
        data = {"text": "проверка 42"}
        result = c.call("py_eval", code="import json, re\nprint(re.findall('[0-9]+',json.dumps(mcp_data,ensure_ascii=False)))", data=data)
        assert result["stdout"].strip() == "['42']", result
        assert c.call("instance_dialogs") == {"dialogs": []}
        assert not c.call("operation_status")["operations"]
        with concurrent.futures.ThreadPoolExecutor(1) as pool:
            future = pool.submit(c.server.router.route_request, "tools/call", {
                "name": "py_eval", "arguments": {"instance_id": c.instance, "timeout_sec": 12,
                "code": "for n in range(50000000):\n    value = n + 1"}})
            for _ in range(50):
                operations = c.call("operation_status")["operations"]
                if any(op["tool"] == "py_eval" for op in operations):
                    break
                time.sleep(.04)
            active, = [op for op in operations if op["tool"] == "py_eval"]
            assert c.call("cancel_operation", operation_id=active["operation_id"])["cancel_requested"]
            assert future.result(timeout=5)["isError"]
        assert c.python("print(42)") == "42"
        assert not c.call("operation_status")["operations"]
        response = c.server.router.route_request("tools/call", {"name": "py_eval", "arguments": {
            "instance_id": c.instance, "timeout_sec": 1, "code": "for n in range(50000000):\n    value = n + 1"}})
        assert "timed out" in str(response)
        assert c.python("print(43)") == "43"


def test_audit_and_stats(build):
    with gui(build("decomp_callsite"), create=True) as (c, path):
        first = c.call("decomp_scan", kinds="audit", count=100, timeout_sec=30)
        assert not first["errors"] and first["functions_scanned"], first
        stats = c.call("recovery_stats", kinds="audit", use_cache=True)
        assert stats["counts"] == first["counts"] and stats["page_complete"]
        assert "findings" not in stats and stats["cache_mode"] == "allowed"
        for selector, key in [("hidden_function", "code"), ("data_audit", "global")]:
            page = c.call("decomp_scan", kinds=selector, count=1)
            assert not page["errors"]
            cursor = page["next_" + key + "_start"]
            if cursor:
                c.scan(kinds=selector, **{key + "_start": cursor})
        addr = c.python("print(hex(ida_funcs.getn_func(0).start_ea))")
        for name in ("unknown_libname_987", "sub_ABCDEF_suffix", "parse_sub_123abc"):
            assert c.python(f"print(ida_name.set_name({addr}, '{name}'))") == "True"
            assert c.scan(kinds="placeholder_name", addrs=addr)["findings_total"] == 1
        assert c.python(f"print(ida_name.set_name({addr}, 'subtract_value'))") == "True"
        assert not c.scan(kinds="placeholder_name", addrs=addr)["findings_total"]


def test_batch_review(build):
    with gui(build("decomp_callsite"), create=True) as (c, path):
        addr = c.python("print(hex(ida_funcs.getn_func(0).start_ea))")
        assert c.python(f"print(ida_name.set_name({addr}, 'unknown_libname_999'))") == "True"
        kinds = ["placeholder_name", "function_name"]
        findings = c.scan(addrs=addr, kinds=kinds)["findings"]
        items = [dict(row, note="Reviewed fixture label", subject=None) for row in findings]
        assert len(items) == 2
        failed = c.server.router.route_request("tools/call", {"name": "review_batch", "arguments": {
            "instance_id": c.instance, "items": [items[0], dict(items[1], evidence="stale")]}})
        assert failed["isError"] and not c.call("review_finding", action="list")["total"]
        assert len(c.call("review_batch", items=items)["reviews"]) == 2
        c.python(f"ida_funcs.set_func_cmt(ida_funcs.get_func({addr}), 'cosmetic change', False)")
        assert c.scan(addrs=addr, kinds=kinds)["reviewed_omitted"] == 2
        assert c.python(f"print(ida_name.set_name({addr}, 'unknown_libname_998'))") == "True"
        assert c.scan(addrs=addr, kinds=kinds)["findings_total"] == 2
