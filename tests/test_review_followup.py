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
        ctx = c.call("py_context", action="create")["context_id"]
        assert (
            c.call("py_eval", code="x=77;print(x)", context_id=ctx)["stdout"].strip()
            == "77"
        )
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
        for i in range(2):
            assert (
                c.call("py_eval", code="print(x)", context_id=ctx, timeout_sec=10)[
                    "stdout"
                ].strip()
                == "77"
            )
