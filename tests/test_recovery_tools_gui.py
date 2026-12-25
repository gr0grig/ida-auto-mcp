"""Live regressions restricted to fresh synthetic fixtures and a private registry."""

# ruff: noqa: F401, F811
import ast
import concurrent.futures
from pathlib import Path
import time

import pytest

from test_gui_exit import database, build, pytestmark


from test_decomp_scan_gui import HEADLESS


@pytest.mark.skipif(HEADLESS, reason="GUI launch and verification only")
def test_gui_open_and_verify(build, tmp_path, request):
    from ida_auto_mcp.tools import database as db

    with database(build("decomp_callsite"), create=True) as (c, path):
        version = c.python("print(idaapi.get_kernel_version())")
        snapshot = tmp_path / "копия.i64"
        assert c.call("idb_save", path=str(snapshot))["ok"]
        report = c.call("idb_verify", path=str(snapshot), version=version)
        assert report["compared"] and report["ok"] and report["functions"] > 0
        assert report["version"] == version
        def launch():
            return c.server.server.registry.methods["tools/call"]("gui_open", {
                "path": str(snapshot), "version": version, "timeout": 30})
        # gui_open deliberately leaves a pending process alive on timeout.
        # Only the child for this new test snapshot belongs to this fixture.
        def cleanup_pending():
            proc = db._pending.pop(snapshot.resolve(), None)
            if proc is not None and proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=10)

        request.addfinalizer(cleanup_pending)
        opened = launch()
        assert not opened["isError"], opened
        info = opened["structuredContent"]
        assert not info["reused"] and info["instance_id"] != c.instance
        assert Path(info["idb_path"]) == snapshot
        try:
            assert launch()["structuredContent"]["reused"]
            reopen = c.server.server.registry.methods["tools/call"]
            wrong = reopen("gui_reopen", dict(instance_id=info["instance_id"], expected_path=str(path)))
            assert wrong["isError"] and launch()["structuredContent"]["reused"]
            old = info
            response = reopen("gui_reopen", dict(instance_id=old["instance_id"], expected_path=str(snapshot), timeout_sec=90))
            assert not response["isError"], response
            info = response["structuredContent"]
            assert info["pid"] != old["pid"] == info["previous_pid"]
            assert info["input_fingerprint"] == old["input_fingerprint"]
            assert Path(info["idb_path"]) == snapshot
        finally:
            closed = c.server.router.route_request("tools/call", {"name": "ida_close", "arguments": {
                "instance_id": info["instance_id"], "expected_path": str(snapshot)}})
            assert closed["structuredContent"]["close_scheduled"]
            from ida_auto_mcp.health import is_process_alive
            for _ in range(200):
                if not is_process_alive(info["pid"]):
                    break
                time.sleep(.1)
            assert not is_process_alive(info["pid"])


def test_operation_control(build):
    with database(build("decomp_callsite"), create=True) as (c, path):
        data = {"text": "проверка 42"}
        result = c.call("py_eval", code="import json, re\nprint(re.findall('[0-9]+',json.dumps(mcp_data,ensure_ascii=False)))", data=data)
        assert result["stdout"].strip() == "['42']", result
        if HEADLESS:
            assert "Requires an IDA GUI" in str(c.call_result("instance_dialogs"))
        else:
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
    with database(build("decomp_callsite"), create=True) as (c, path):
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
    with database(build("decomp_callsite"), create=True) as (c, path):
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


def exports(c):
    return {name.lstrip("_").split("@")[0]: hex(ea)
            for _, _, ea, name in ast.literal_eval(c.python("import idautils\nprint(list(idautils.Entries()))"))}


def test_annotations_and_flags(build):
    with database(build("decomp_callsite"), create=True) as (c, path):
        symbols = exports(c)
        addr = symbols["one_value"]
        items = [dict(addr=addr, name="fixture_value", library=True, comment="проверка",
                      signature="int __cdecl fixture_value(int value);"),
                 dict(addr=symbols["active_kernel"], name="fixture_global", ty="unsigned int")]
        assert c.call("apply_annotations", items=items, on_conflict="overwrite")["valid"]
        assert c.python(f"print(ida_name.get_ea_name({addr}))") != "fixture_value"
        result = c.call("apply_annotations", items=items, dry_run=False, on_conflict="overwrite")
        assert result["ok"], result
        skipped = c.call("apply_annotations", items=[dict(addr=addr, name="other")], dry_run=False)
        assert skipped["results"][0]["skipped"]
        assert c.call("func_query", queries={"library": True, "filter": "fixture_value"})[0]["data"]
        glob = symbols["active_kernel"]
        assert c.python(f"""import idc
assert 'int value' in idc.get_type({addr})
assert ida_bytes.get_cmt({addr},False) == 'проверка'
assert ida_name.get_ea_name({glob}) == 'fixture_global'
assert 'unsigned' in idc.get_type({glob}) and ida_bytes.get_item_size({glob}) == 4
print('confirmed')""") == "confirmed"


def test_library_flag_roundtrip(build):
    with database(build("decomp_callsite"), create=True) as (c, path):
        addr = exports(c)["one_value"]
        for enabled in (True, False):
            c.edit("set_func_flags", addrs=addr, library=enabled, preview=False)
            listed = c.call("func_query", queries={"library": True, "filter": "one_value"})[0]["data"]
            assert any(row["addr"] == addr for row in listed) == enabled, (
                c.python(f"print(ida_funcs.get_func_name({addr}), ida_funcs.get_func({addr}).flags)"),
                [row for row in c.call("func_query", queries={})[0]["data"] if row["addr"] == addr],
            )
            assert c.python(f"print(bool(ida_funcs.get_func({addr}).flags & ida_funcs.FUNC_LIB))") == str(enabled)


def test_layout_tools(build):
    with database(build("decomp_callsite"), create=True) as (c, path):
        addr = exports(c)["one_value"]
        seg = dict(start="0x50000000", end="0x50001000", name="fixture_data")
        assert not c.call("segments", action="create", **seg)["applied"]
        assert c.call("segments", action="create", preview=False, **seg)["ok"]
        assert c.call("segments", action="edit", start=seg["start"], name="fixture2",
                      permissions="r", preview=False)["ok"]
        assert c.call("segments")["segments"][-1]["name"] == "fixture2"
        c.declare("struct EntryRecord { int x; void *dest; };")
        assert c.call("rename_field", struct="EntryRecord", field="x", name="counter", preview=False)["ok"]
        c.python(f"ida_bytes.patch_dword(0x50000004, {addr})")
        rows = c.call("read_table", addr=seg["start"], struct="EntryRecord", count=2)["records"]
        assert rows[0]["members"][0]["name"] == "counter"
        ptr = rows[0]["members"][1]
        assert ptr["target"] == addr and "one_value" in ptr["target_name"]
        info = c.call("edit_func", addr=addr, action="delete")
        assert not info["applied"] and info["before"] == info["current"]
        assert c.call("edit_func", addr=addr, action="delete", preview=False)["ok"]


def test_ctree_usage(build):
    with database(build("decomp_callsite"), create=True) as (c, path):
        symbols = exports(c)
        caller = symbols["separate_caller"]
        local = c.call("list_locals", addr=caller)["locals"][0]["local_id"]
        uses = c.call("local_usage", addr=caller, local=local)
        assert uses["total"] and uses["lifetimes"][local]["counts"] and uses["uses"]
        outgoing = c.call("call_arguments", addr=caller, mode="outgoing")["calls"]
        assert outgoing and outgoing[0]["arguments"]
        incoming = c.call("call_arguments", addr=outgoing[0]["target"])
        assert outgoing[0] in incoming["calls"] and len(incoming["calls"]) >= 2
        indirect = c.call("call_arguments", addr=symbols["one_value"], mode="outgoing")
        assert indirect["calls"][0]["arguments"]


def test_type_readback(build):
    with database(build("decomp_callsite"), create=True) as (c, path):
        symbols = exports(c)
        decl = "struct RawSlot { int tag; void *address; };"
        row, = c.call("declare_type", decls=decl, expected_layouts=dict(name="RawSlot", size=8, offsets={"address": 4}))
        assert row["ok"] and not row["layout"]["mismatches"]
        bad, = c.call("declare_type", decls="struct TestMismatch { int tag; };",
                      expected_layouts=dict(name="TestMismatch", size=16, offsets={"tag": 4}))
        assert not bad["ok"] and bad["parsed"] and len(bad["layout"]["mismatches"]) == 2
        bad, = c.call("set_type", edits=dict(addr=symbols["active_kernel"], kind="global", ty="int", expected_size=8))
        assert "Expected 8 bytes" in bad["error"]
        c.declare("typedef int (__fastcall *Unary)(int);")
        c.exports = symbols
        c.types(raw_value="int __cdecl f(RawSlot *slot, int value)")
        site = c.call("call_arguments", addr=symbols["raw_value"], mode="outgoing")["calls"][0]["site"]
        c.edit("set_type", edits=dict(kind="callsite", addr=site, ty="Unary"))
        c.edit("set_type", edits=dict(kind="callsite", addr=site, clear=True, preview=True))
        check = f"print(ida_nalt.get_op_tinfo(ida_typeinf.tinfo_t(), {site}, 0))"
        assert c.python(check) == "True"
        c.edit("set_type", edits=dict(kind="callsite", addr=site, clear=True))
        assert c.python(check) == "False"
        target = c.call("call_arguments", addr=symbols["separate_caller"], mode="outgoing")["calls"][0]["target"]
        row, = c.call("set_type", edits=dict(kind="function", addr=target,
                       signature="int __cdecl sample(int value)", caller_limit=1, verify_locals=True))
        assert row["ok"] and len(row["local_comparison"]) == 2 and row["more_callers"]
        assert all("changes" in r for r in row["local_comparison"])


def test_audit_evidence(build):
    with database(build("decomp_callsite", "x64"), create=True) as (c, path):
        target = "0x50000000"
        c.call("segments", action="create", start=target, end="0x50001000", name="fixture_code",
               permissions="rx", segment_class="CODE", preview=False)
        c.python("ida_bytes.patch_bytes(0x50000000, bytes.fromhex('488d0500000000488901488bc1c3'))\n"
                 "assert ida_bytes.create_byte(0x50000000, 14)")
        hidden = c.scan(kinds="hidden_function", code_start=target)
        assert any(row["ea"] == target for row in hidden["findings"]), hidden
        assert c.python(f"print(ida_bytes.is_data(ida_bytes.get_flags({target})))") == "True"
        c.declare("struct Owner { int first; int second; int third; };")
        c.call("segments", action="create", start="0x51000000", end="0x51001000",
               name="fixture_data", preview=False)
        c.python("assert idc.SetType(0x51000000,'struct Owner')")
        row, = c.call("set_type", edits=dict(kind="global", addr="0x51000000", ty="Owner *"))
        assert row["declaration_verified"] and not row["layout_matches"] and not row["ok"]
        assert c.scan(kinds="item_size_mismatch", global_start="0x51000000")["findings_total"] == 1
        assert c.python("print(hasattr(ida_funcs,'MOVE_FUNC_OK'))") == "True"


def test_script_and_json_files(build, tmp_path, monkeypatch):
    folder = tmp_path / "fixtures"
    folder.mkdir()
    (folder / "test.py").write_text("import json\nprint(json.loads(json.dumps(mcp_data))['label'])", encoding="utf-8")
    (folder / "data.json").write_text('{"label":"ёж"}', encoding="utf-8")
    monkeypatch.setenv("IDA_AUTO_MCP_SCRIPT_DIR", str(folder))
    with database(build("decomp_callsite"), create=True) as (c, path):
        out = c.call("py_eval", script_file="test.py", data_file="data.json")
        assert out["stdout"].strip() == "ёж"


def test_silent_rename_collision(build):
    with database(build("decomp_callsite"), create=True) as (c, path):
        addr = exports(c)["one_value"]
        # 9.5 accepts angle brackets that 9.2 rejects. A collision fails on both.
        c.python(f"ida_name.set_name({addr}, 'bad<name>', ida_name.SN_CHECK)")
        other = exports(c)["three_values"]
        assert c.python(f"print(ida_name.set_name({addr}, ida_name.get_ea_name({other}), ida_name.SN_CHECK))") == "False"
        if not HEADLESS:
            assert not c.call("instance_dialogs")["dialogs"]


def test_move_resize_and_tails(build):
    with database(build("decomp_callsite"), create=True) as (c, path):
        c.call("segments", action="create", start="0x50000000", end="0x50001000", name="fixture_code",
               permissions="rx", segment_class="CODE", preview=False)
        c.python("import ida_ua\nbase=0x50000000\n"
                 "ida_bytes.patch_bytes(base, bytes.fromhex('909090c3'))\n"
                 "ida_bytes.patch_bytes(base+32, bytes.fromhex('90c3'))\n"
                 "for i in [0,1,2,3,32,33]: ida_ua.create_insn(base+i)\n"
                 "assert ida_funcs.add_func(base,base+4)")
        assert c.call("edit_func", addr="0x50000000", action="move_start", new_start="0x50000001", preview=False)["ok"]
        assert c.call("edit_func", addr="0x50000001", action="resize", end="0x50000003", preview=False)["ok"]
        assert c.call("edit_func", addr="0x50000001", action="append_tail", tail_start="0x50000020",
                      end="0x50000022", preview=False)["ok"]
        assert c.call("edit_func", addr="0x50000001", action="remove_tail", tail_start="0x50000020", preview=False)["ok"]
