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
            cached = c.server.server.registry.methods["tools/call"](
                name="get_cached_output",
                arguments=dict(cache_id=page["cache_id"], offset=0, size=0),
            )
            recovered = json.loads(cached["structuredContent"]["chunk"])
            assert (
                recovered["findings"] == full["findings"]
                and recovered["ctree_digests"] == full["ctree_digests"]
            )
            assert not recovered["partial"]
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
    "point", ["create", "invalidate", "finish", "propagation", "failed_propagation", "integrity_propagation"]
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
        "integrity_propagation": "        apply()",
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
            + "    if isinstance(result,list) and result and result[0].get('undo_token'):\n"
            + ("        changed.append(dict(addr='0x10', restored=False))\n"
               if point == "integrity_propagation" else "        import time\n        time.sleep(1.7)\n")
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
        if point == "integrity_propagation":
            row, = c.call("set_type", edits=[edit], timeout_sec=60, max_output_chars=0)
            assert not row["ok"] and row["rolled_back"] and row["applied"] is False, row
            assert not row["timed_out"] and row["status"] == "integrity_failed"
            assert row["data_integrity"]["mismatches"] == 1 and "undo_token" not in row
            assert c.python(query) == before
            status = c.call("operation_status")["recent_type_operations"][0]
            assert status["integrity_failed"] and status["rolled_back"]
            return
        start = time.monotonic()
        reply = c.server.server.registry.methods["tools/call"](
            name="set_type", arguments=dict(instance_id=c.instance, edits=[edit], timeout_sec=1))
        assert reply["isError"]
        result = reply["structuredContent"]
        assert result["total"] == 1 and result["applied_count"] is None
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
        assert late["total"] == 1 and late["applied_count"] == 0 and late["timed_out"], late
        if point == "failed_propagation":
            assert (
                late["integrity_failed"]
                and status["last_integrity_failure"]["data_integrity"][
                    "propagation_error"
                ]
                == "injected interruption"
            )
        assert c.python(query) == before


@pytest.mark.parametrize("by", ["name", "id", "alias"])
def test_24_argument_batch_aliases(copy_case, by):
    path = copy_case("libctc_db_repro_argname_proto")
    addr = "0x18001b490"
    with live_session(path, load_exports=False) as c:
        c.python("""ea=0x18001b490
ida_hexrays.save_user_lvar_settings(ea,ida_hexrays.lvar_uservec_t())
ida_hexrays.mark_cfunc_dirty(ea)
assert '__int64 a1' in idc.get_type(ea)""")
        arg = next(
            v
            for v in c.call("list_locals", addr=addr)["locals"]
            if v["name"] == "a1" and v["argument"]
        )
        (row,) = c.call(
            "set_type",
            edits=dict(
                addr=addr,
                variable="a1",
                ty="Gambit::Collections::Array *",
                kind="local",
            ),
        )
        assert row["ok"] and row["prototype_synced"]
        assert "Array *a1" in c.python(f"print(idc.get_type({addr}))")
        duplicate = dict(id=arg["local_id"], name="a1", alias="array")[by]
        result = c.call(
            "rename",
            batch=dict(
                local=[
                    dict(func_addr=addr, old="a1", new="array"),
                    dict(func_addr=addr, old=duplicate, new="second"),
                ]
            ),
        )
        ok, bad = result["local"]
        assert result["local_verified"] == result["local_failed"] == 1, result
        assert (
            ok["prototype_synced"]
            and ok["name_after"] == "array"
            and not bad["ok"]
            and "already selected" in bad["error"]
        )
        assert "Array *array" in c.python(f"print(idc.get_type({addr}))")
        assert c.call("idb_save")["ok"]
    with live_session(path, load_exports=False) as c:
        assert "Array *array" in c.python(f"print(idc.get_type({addr}))")
        assert any(
            v["argument"] and v["name"] == "array" and "Array *" in v["type"]
            for v in c.call("list_locals", addr=addr)["locals"]
        )


def test_6_11_compare_after_restart_without_client_digest(copy_case):
    import shutil

    path = copy_case("derived_names")
    other = shutil.copyfile(path, path.with_name("unrelated.i64"))
    addr = "0x180014980"
    args = dict(
        addrs=[addr, "0x180698380"],
        kinds="argument_name,local_name",
        max_output_chars=0,
    )
    with live_session(path, load_exports=False) as c:
        first = c.call("decomp_scan", **args)
        assert (
            not first["errors"]
            and not first["history_compared"]
            and not first.get("history_warning")
        ), first
    with live_session(path, load_exports=False) as c:
        unchanged = c.call("decomp_scan", **args)
        assert (
            unchanged["history_compared"] == 2
            and not unchanged["changed_findings"]
            and not unchanged["changed_ctrees"]
        ), unchanged
        assert first["findings"] == unchanged["findings"]
        v = c.call("list_locals", addr=addr, max_output_chars=0)["locals"][0]
        (row,) = c.call(
            "rename",
            batch=dict(
                local=[dict(func_addr=addr, old=v["local_id"], new="observedInput")]
            ),
        )["local"]
        assert row["ok"] and c.call("idb_save")["ok"]
    with live_session(path, load_exports=False) as c:
        args["addrs"].reverse()
        changed = c.call("decomp_scan", **args)
        assert (
            changed["history_compared"] == 2
            and changed["changed_findings"] == [addr]
            and changed["changed_ctrees"] == [addr]
        ), changed
        assert not changed["unstable_functions"]
        assert not c.call("decomp_scan", **args)["changed_findings"]
    with live_session(other, load_exports=False) as c:
        unrelated = c.call("decomp_scan", **args)
        assert not unrelated["history_compared"] and not unrelated["changed_findings"]


def test_32_sixty_stock_sdk_sessions(copy_case):
    import os
    import sys
    import asyncio

    mcp = pytest.importorskip("mcp")
    from mcp.client.stdio import stdio_client

    with live_session(
        copy_case("stdio_init_connection_closed"), load_exports=False
    ) as c:
        config = str(c.server.registry.registry_path)
        env = {
            k: os.environ[k]
            for k in (
                "PYTHONPATH",
                "APPDATA",
                "TEMP",
                "TMP",
                "IDA_AUTO_MCP_DISABLE_DISCOVERY",
            )
            if k in os.environ
        }
        opts = mcp.StdioServerParameters(
            command=sys.executable,
            args=["-B", "-m", "ida_auto_mcp", "--registry", config],
            env=env,
        )

        async def execute():
            with open(os.devnull, "w") as log:
                for i in range(60):
                    async with stdio_client(opts, errlog=log) as (read, write):
                        async with mcp.ClientSession(read, write) as session:
                            assert (
                                await session.initialize()
                            ).serverInfo.name == "ida-auto-mcp"
                            out = await session.call_tool(
                                "py_eval",
                                dict(
                                    instance_id=c.instance,
                                    code="print(mcp_data[0], mcp_data[1])",
                                    data=[1, "?ReinitializeObjectFrom@"],
                                    timeout_sec=300,
                                    max_output_chars=0,
                                ),
                            )
                            assert (
                                not out.isError
                                and out.structuredContent["stdout"].strip()
                                == "1 ?ReinitializeObjectFrom@"
                            ), (i, out)

        asyncio.run(asyncio.wait_for(execute(), timeout=300))


@pytest.mark.parametrize("stage", ["before_close", "no_segments", "during_exit", "changed_digest"])
@pytest.mark.parametrize("persistent", [False, True])
def test_44_missing_root_on_owned_close(
    copy_case, tmp_path, monkeypatch, stage, persistent
):
    import os
    from pathlib import Path
    import shutil
    import ida_auto_mcp
    from test_decomp_scan_gui import HEADLESS, IdalibManager, InstanceRegistry, Client

    if not HEADLESS:
        pytest.skip("IDA Library process test")
    root = tmp_path / "fault"
    package = shutil.copytree(
        Path(ida_auto_mcp.__file__).parent,
        root / "ida_auto_mcp",
        ignore=shutil.ignore_patterns("__pycache__"),
    )
    marker = tmp_path / "missing_root"
    if stage in ("before_close", "no_segments"):
        module = package / "ida_mcp" / "api_resources.py"
        key = '   result = {"module": ida_nalt.get_root_filename(), "input_fingerprint": read_input_fingerprint()}'
        hook = f"   import os\n   if os.path.exists({str(marker)!r}):\n       return dict(module=None,input_fingerprint=None)\n"
        if stage == "no_segments":
            key = '   result["segments"] = ida_segment.get_segm_qty()'
            hook = f"   import os\n   if os.path.exists({str(marker)!r}):\n       return dict(result, segments=0)\n"
    else:
        module = package / "idalib_worker.py"
        key = '        identity = (ida_nalt.get_root_filename(), read_input_fingerprint())'
        hook = f'        if Path({str(marker)!r}).exists():\n            raise OSError("test root lost at shutdown")\n'
        if stage == "changed_digest":
            hook = f'        if Path({str(marker)!r}).exists():\n            read_input_fingerprint=lambda: dict(algorithm="sha256",digest="11"*32)\n'
    code = module.read_text(encoding="utf-8")
    assert code.count(key) == 1
    module.write_text(code.replace(key, hook + key), encoding="utf-8")
    monkeypatch.setenv(
        "PYTHONPATH", str(root) + os.pathsep + os.environ.get("PYTHONPATH", "")
    )
    manager = IdalibManager(InstanceRegistry())
    source = copy_case("derived_names")
    before = source.read_bytes()
    if persistent and os.name != "nt":
        pytest.skip("Windows persistent session events")
    session = manager.spawn_session(str(source), unsafe=True, persistent=persistent)
    if persistent:
        manager = IdalibManager(InstanceRegistry())
    iid = session["instance_id"]
    try:
        c = Client(iid)
        assert c.call("analysis_wait", timeout_sec=60)["finished"]
        c.python("assert idc.set_cmt(0x180014980,'test pending change',0)")
        marker.touch()
        result = manager.close_session(iid)
        assert "error" in result and not result.get("ok"), result
        marker.unlink()
        if stage in ("before_close", "no_segments"):
            assert manager.registry.get_instance(iid)
            assert (
                c.python("print(idc.get_cmt(0x180014980,0))") == "test pending change"
            )
            assert manager.close_session(iid)["ok"]
        else:
            assert "77" in result["error"] and source.read_bytes() == before
        with live_session(source, load_exports=False) as again:
            assert (
                again.python("print(idc.get_cmt(0x180014980,0))")
                == "test pending change"
            ) == (stage in ("before_close", "no_segments"))
    finally:
        marker.unlink(missing_ok=True)
        if persistent and manager.registry.get_instance(iid):
            manager.close_session(iid)
        manager.close_all_sessions()


def test_19_summary_cache_and_legacy_resume(copy_case):
    with live_session(copy_case("scan_nondet_pass3_vs_pass4"), load_exports=False) as c:
        args = dict(
            instance_id=c.instance,
            kinds="local_name,argument_name",
            whole=True,
            strict_legacy=False,
            count=2,
            addrs=["0x180059560", "0x18005f530", "0x180061bb0", "0x1800678b0"],
            timeout_sec=120,
        )
        call = c.server.server.registry.methods["tools/call"]
        brief = call(
            name="recovery_stats",
            arguments=dict(args, max_pages=1, max_output_chars=128),
        )["structuredContent"]
        assert not brief["complete"] and brief["partial"] and brief["truncated"]
        assert "resume" not in brief
        cached = call(
            name="get_cached_output",
            arguments=dict(cache_id=brief["cache_id"], offset=0, size=0),
        )
        first = json.loads(cached["structuredContent"]["chunk"])
        assert (
            first["pages"] == 1
            and first["page_limit"]
            and first["resume"]["cursor"] == {"offset": 2}
        )
        continuation = dict(args, resume=first["resume"], max_output_chars=0)
        assert call(
            name="recovery_stats", arguments=dict(continuation, strict_legacy=True)
        )["isError"]
        last = call(name="recovery_stats", arguments=continuation)["structuredContent"]
        assert last["complete"] and last["pages"] == 2 and last["legacy_unverified"] > 0
        strict = call(
            name="recovery_stats",
            arguments=dict(args, strict_legacy=True, max_output_chars=0),
        )["structuredContent"]
        assert (
            strict["complete"]
            and strict["history_compared"] == 4
            and not strict["legacy_unverified"]
        )
        count = lambda result: sum(result["coverage"][0]["counts"].values())
        assert count(strict) == count(last) + last["legacy_unverified"]


def test_44_raw_idat_repack_control(copy_case, tmp_path):
    """Reproduce a native save without the guard, exclusively on the fixture copy."""
    import subprocess, hashlib
    from test_decomp_scan_gui import HEADLESS

    if not HEADLESS:
        pytest.skip("IDA Library process test")
    from ida_auto_mcp.tools import database
    from ida_auto_mcp.identity import open_evidence
    from test_decomp_scan_gui import IdalibManager, InstanceRegistry

    path = copy_case("stdio_init_connection_closed")
    script = tmp_path / "inspect.py"
    script.write_text(
        """import json, os, ida_auto, ida_funcs, ida_pro, ida_nalt, ida_segment
def root():
    return [ida_nalt.get_root_filename(),bool(ida_nalt.retrieve_input_file_sha256()),ida_funcs.get_func_qty(),ida_segment.get_segm_qty()]
before=root()
ok=ida_auto.auto_wait()
with open(os.environ["REPORT"],"w") as f:json.dump([before,root()],f)
ida_pro.qexit(0 if ok and ida_funcs.get_func_qty() else 1)
""",
        encoding="utf-8",
    )
    exe = database._executable("", False)
    profile = tmp_path / "isolated"
    profile.mkdir()
    lost = False
    assert path.parent == tmp_path
    for i in range(65):
        if i == 64 and not lost:
            break
        before = open_evidence(path)
        h = hashlib.sha256(path.read_bytes()).hexdigest()
        log = tmp_path / f"{i}.log"
        report = tmp_path / f"{i}.json"
        result = subprocess.run(
            [str(exe), "-A", "-L" + str(log), "-S" + str(script), str(path)],
            cwd=tmp_path,
            env=database._child_environment(
                exe, IDAUSR=str(profile), REPORT=str(report)
            ),
            capture_output=True,
            timeout=120,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        state = report.read_text() if report.exists() else ""
        if not result.returncode:
            initial, final = json.loads(state)
            assert final[2:] == [14110, 5]
            lost = not final[0] and not final[1]
            if lost:
                print(
                    "Missing native root on successful open",
                    i + 1,
                    initial,
                    final,
                    flush=True,
                )
            continue
        if result.returncode:
            print(
                log.read_text(errors="replace")[-260:] if log.exists() else "no log",
                flush=True,
            )
            assert (
                lost and result.returncode == 4 and before["reason"] == "undetermined"
            )
            assert h == hashlib.sha256(path.read_bytes()).hexdigest()
            manager = IdalibManager(InstanceRegistry())
            r = manager.spawn_session(str(path), persistent=True, timeout=60)
            if "instance_id" in r:
                manager.close_session(r["instance_id"])
            print(
                "manager",
                r.get("reason"),
                str(r.get("error"))[:660],
                r.get("probe", {}).get("native_detail"),
                flush=True,
            )
            assert (
                r["reason"] == "empty_database"
                and "backup" in r["recovery"]
                and "Database is empty" in r["probe"]["native_detail"]
            ), str(r)[:500]
            return
    print("No persistent native loss in 64 raw opens", flush=True)
