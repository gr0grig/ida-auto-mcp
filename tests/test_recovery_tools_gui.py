"""Live GUI regressions restricted to fresh synthetic fixtures and a private registry."""
import concurrent.futures
import time

import pytest

from test_gui_exit import gui, build, pytestmark


def test_operation_control(build):
    with gui(build("decomp_callsite"), create=True) as (c, path):
        data = {"text": "проверка 42"}
        result = c.call("py_eval", code="import json, re\nprint(re.findall('[0-9]+',json.dumps(mcp_data,ensure_ascii=False)))", data=data)
        assert result["stdout"].strip() == "['42']", result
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
