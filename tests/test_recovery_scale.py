"""Opt-in scale regressions. Use generated PE inputs and isolated Windows test registries."""

# ruff: noqa: F401, F811
import os
import json
import pytest
from test_gui_exit import database, build, pytestmark as windows_only

pytestmark = [
    windows_only,
    pytest.mark.skipif(os.getenv("IDA_TEST_SCALE") != "1", reason="set IDA_TEST_SCALE=1 for large fixtures"),
]


def test_large_header_and_function(build, tmp_path, monkeypatch):
    monkeypatch.setenv("IDA_AUTO_MCP_SCRIPT_DIR", str(tmp_path))
    header = tmp_path / "scale.h"
    text = "".join(
        f"struct Scale{i} {{ unsigned int index; short flags; char name[10]; }};\n" for i in range(3600)
    )
    header.write_text(text, encoding="utf-8")
    assert len(text) > 230 * 1024
    src = tmp_path / "large.c"
    src.write_text(
        "__declspec(dllexport) __declspec(naked) int large(void){\n__asm {\n"
        + "nop\n" * 58000
        + "mov eax,5\nret\n}\n}\n",
        encoding="ascii",
    )
    with database(build(str(src), optimization="/Od"), create=True) as (c, path):
        c.edit(
            "declare_type",
            input_file=header.name,
            expected_layouts=dict(name="Scale3599", size=16, offsets={"name": 6}),
        )
        c.python(
            "import ida_typeinf as t\nfor i in range(3600):\n u=t.tinfo_t();assert u.get_named_type('Scale'+str(i)) and u.get_size()==16 and u.get_udm('name')[1].offset==48;del u"
        )
        c.call("ida_settings", action="set", name="MAX_FUNCSIZE", value=128)
        addr = c.python("print(hex(idc.get_name_ea_simple('large')))")
        size = int(c.python(f"f=ida_funcs.get_func({addr});print(f.end_ea-f.start_ea)"))
        assert 58000 <= size < 60000, size
        page = c.scan(kinds="decompile_failed", addrs=addr, timeout_sec=180)
        assert page["functions_scanned"] == 1 and not page["findings"] and not page["timed_out"], page
        assert c.call("server_health")["idb_path"] == str(path)


def test_bulk_reviews_and_literals(build, tmp_path):
    src = tmp_path / "batches.c"
    src.write_text(
        "".join(f"__declspec(dllexport) int rec{i}(int k){{return k+12345;}}\n" for i in range(4000)),
        encoding="ascii",
    )
    with database(build(str(src), optimization="/Od"), create=True) as (c, path):
        c.declare("enum BatchValue { BatchMarker=12345 };")
        reviewed = formatted = 0
        for start in range(0, 4000, 100):
            code = (
                "import json\nitems=[]\n"
                f"for i in range({start},{start + 100}):\n"
                " a=idc.get_name_ea_simple('rec'+str(i));assert ida_name.set_name(a,'unknown_libname_'+str(60000+i),ida_name.SN_NOWARN);items.append(hex(a))\nprint(json.dumps(items))"
            )
            addrs = json.loads(c.python(code))
            for j in range(0, 100, 25):
                block = addrs[j : j + 25]
                result = c.call("apply_constants", addrs=block, enum_name="BatchValue", preview=False)
                assert result["total"] == len(block) and all(x.get("changed") for x in result["results"]), (
                    str(result)[:450]
                )
                formatted += len(result["results"])
            page = c.scan(addrs=addrs, kinds="placeholder_name", limit=100, max_output_chars=100000)
            assert len(page["findings"]) == 100
            c.call(
                "review_batch",
                items=[dict(r, note="Reviewed synthetic scale fixture") for r in page["findings"]],
            )
            after = c.scan(addrs=addrs, kinds="placeholder_name", limit=100, max_output_chars=100000)
            assert not after["findings"] and after["reviewed_omitted"] == 100, str(after)[:400]
            reviewed += after["reviewed_omitted"]
        assert reviewed == formatted == 4000
        assert c.call("review_finding", action="list", count=1)["total"] == 4000


def test_bulk_local_transfer(build, tmp_path):
    import shutil
    from test_decomp_scan_gui import live_session

    total = 300
    src = tmp_path / "locals.c"
    body = "".join(f"int s{k}=x+{k + 1000}; use(&s{k});\n" for k in range(50))
    tail = "+".join(f"s{k}" for k in range(50))
    src.write_text(
        "__declspec(noinline) void use(int *p){*p+=1;}\n"
        + "".join(
            f"__declspec(dllexport) int rec{i}(int x){{{body}return {tail}+{10000 + i};}}\n"
            for i in range(total)
        ),
        encoding="ascii",
    )
    dll = build(str(src), optimization="/Od")
    target = tmp_path / "target.dll"
    shutil.copyfile(dll, target)
    with live_session(dll, load_exports=False) as left, database(target, create=True) as (right, db):
        for start in range(0, total, 10):
            left.python(f"""import ida_hexrays as h, ida_typeinf as t
for i in range({start},min({total},{start + 10})):
 ea=idc.get_name_ea_simple('rec'+str(i))
 cf=h.decompile(ea)
 cf.get_pseudocode()
 vars_=[v for v in cf.get_lvars() if v.is_stk_var() and not v.is_arg_var and v.width==4]
 assert len(vars_)==50,len(vars_)
 for j,v in enumerate(vars_):
  entry=h.lvar_saved_info_t()
  entry.ll=h.lvar_locator_t(v.location,v.defea)
  entry.name='slot_%d_%d'%(i,j)
  entry.type=t.tinfo_t('unsigned int',None,t.PT_SIL)
  assert h.modify_user_lvar_info(ea,h.MLI_NAME|h.MLI_TYPE,entry)
 h.mark_cfunc_dirty(ea)
""")
        plan = left.call(
            "transfer_functions",
            action="match",
            source_instance=left.instance,
            target_instance=right.instance,
        )
        assert plan["counts"]["identical_bytes"] >= total, plan["counts"]
        addresses = json.loads(
            left.python(
                f"import json\nprint(json.dumps([hex(idc.get_name_ea_simple('rec'+str(i))) for i in range({total})]))"
            )
        )
        for start in range(0, total, 3):
            pairs = [dict(source_addr=a, target_addr=a) for a in addresses[start : start + 3]]
            results = left.call(
                "transfer_functions",
                action="apply",
                plan_id=plan["plan_id"],
                pairs=pairs,
                metadata={"locals": True},
            )["results"]
            assert len(results) == len(pairs)
            for record in results:
                assert "metadata" in record, str(record)[:400]
                rows = record["metadata"]["locals"]
                assert len(rows) == 50, len(rows)
                for row in rows:
                    assert row.get("fields") == dict(name="applied", type="applied"), row
        assert right.call("idb_save")["ok"]
    with database(db) as (again, _):
        for start in range(0, total, 10):
            again.python(f"""import ida_hexrays as h, ida_typeinf as t
ty=t.tinfo_t('unsigned int',None,t.PT_SIL)
for i in range({start},min({total},{start + 10})):
 cf=h.decompile(idc.get_name_ea_simple('rec'+str(i)))
 cf.get_pseudocode()
 rows=[v for v in cf.get_lvars() if v.is_stk_var() and not v.is_arg_var and v.width==4]
 assert len(rows)==50
 assert all(v.name=='slot_%d_%d'%(i,j) and v.has_user_type and v.type().equals_to(ty) for j,v in enumerate(rows))
""")


def test_repeated_reopen(build):
    with database(build("decomp_callsite"), create=True) as (c, db):
        addr = c.python("print(hex(idc.get_name_ea_simple('one_value')))")
        assert int(addr, 0) < 0xFFFFFFFF
        assert c.call("idb_save")["ok"]
    for cycle in range(10):
        with database(db) as (c, observed):
            assert db == observed
            if cycle:
                assert (
                    c.python(f"print(ida_funcs.get_func_cmt(ida_funcs.get_func({addr}),False))")
                    == f"visit {cycle}"
                )
            page = c.scan(kinds="decompile_failed", addrs=addr)
            assert page["functions_scanned"] == 1 and not page["findings"] and not page["timed_out"]
            assert c.call(
                "apply_annotations",
                items=[dict(addr=addr, func_comment=f"visit {cycle + 1}")],
                dry_run=False,
                on_conflict="overwrite",
            )["ok"]
            assert c.call("idb_save")["ok"]


@pytest.mark.skipif(os.getenv("IDA_HEADLESS") != "1", reason="requires idalib")
def test_fresh_idalib_snapshots(build, tmp_path):
    """Route three independent scans immediately after reopening each new snapshot."""
    with database(build("decomp_callsite"), create=True) as (c, db):
        call = c.server.server.registry.methods["tools/call"]
        addr = c.python("print(hex(idc.get_name_ea_simple('one_value')))")
        for i in range(10):
            target = tmp_path / f"копия {i}" / "copy.i64"
            target.parent.mkdir()
            marker = f"unknown_libname_{67000 + i}"
            c.python(f"assert ida_name.set_name({addr},'{marker}',ida_name.SN_NOWARN)")
            assert c.call("idb_save", path=str(target))["ok"]
            result = call("idalib_open", {"input_path": str(target)})
            assert not result["isError"], result
            session = result["structuredContent"]
            iid = session["instance_id"]
            try:
                assert iid != c.instance and not session["py_eval_enabled"]
                for kind in ("placeholder_name", "decompile_failed", "function_boundary"):
                    page = call("decomp_scan", dict(instance_id=iid, kinds=kind, addrs=addr))
                    assert not page["isError"], page
                    report = page["structuredContent"]
                    assert (
                        report["functions_scanned"] == 1 and not report["errors"] and not report["timed_out"]
                    ), report
                    if kind == "placeholder_name":
                        assert marker in str(report["findings"]), report
                    else:
                        assert not report["findings"], report
            finally:
                assert call("idalib_close", dict(instance_id=iid))["structuredContent"]["ok"]
            assert c.call("server_health")["idb_path"] == str(db)


def test_mixed_versions(build, tmp_path, monkeypatch, request):
    """Use one MCP router and two isolated workers of different versions."""
    import shutil

    headless = os.getenv("IDA_HEADLESS") == "1"
    other = os.getenv("IDADIR_OTHER" if headless else "IDA_GUI_OTHER")
    if not other:
        pytest.skip("set IDADIR_OTHER (headless) or IDA_GUI_OTHER")
    dll = build("decomp_evidence")
    target = tmp_path / "destination.dll"
    shutil.copyfile(dll, target)
    with database(dll, create=True) as (left, _):
        parent_dir = os.environ["IDADIR"] if headless else os.path.dirname(os.environ["IDA_GUI"])
        if not headless:
            monkeypatch.setenv("IDA_GUI", other)
        monkeypatch.setenv("IDADIR", other if headless else os.path.dirname(other))
        with database(target, create=True) as (right, db):
            call = left.server.server.registry.methods["tools/call"]

            def health(instance):
                result = call("server_health", dict(instance_id=instance))
                assert not result["isError"], result
                return result["structuredContent"]["sdk_adapter"]

            adapters = health(left.instance), health(right.instance)
            expected_adapters = tuple("ida-" + client.python("print(idaapi.get_kernel_version())")
                                      for client in (left, right))
            assert adapters == expected_adapters and adapters[0] != adapters[1]
            addr = left.python("print(hex(idc.get_name_ea_simple('read_word')))")
            left.declare(
                "enum PageIndex { PageZero=0, PageTwo=2 };",
                "struct Page { PageIndex index; unsigned size; };",
            )

            def argument(client):
                return next(r for r in client.call("list_locals", addr=addr)["locals"] if r["argument"])

            key = argument(left)["local_id"]
            left.edit("set_type", edits=dict(kind="local", addr=addr, local_id=key, ty="PageIndex"))
            assert left.call("rename", batch={"local": dict(func_addr=addr, old=key, new="pageIndex")})[
                "local"
            ][0]["ok"]
            plan = left.call(
                "transfer_functions",
                action="match",
                source_instance=left.instance,
                target_instance=right.instance,
            )
            args = dict(
                plan_id=plan["plan_id"],
                source_addr=addr,
                target_addr=addr,
                metadata=dict(locals=True, types=["Page"]),
            )
            for action, expected in [("preview", "pending"), ("apply", "applied"), ("apply", "unchanged")]:
                result = left.call("transfer_functions", action=action, **args)["metadata"]
                assert result["types"]["Page"] == expected, result
                (row,) = result["locals"]
                assert row["fields"] == dict(name=expected, type=expected), result
            assert adapters == (health(left.instance), health(right.instance))
            assert right.call("idb_save")["ok"]
        if headless:
            with database(db) as (again, _):
                assert health(again.instance)==adapters[1]
                observed=argument(again)
                assert (observed["name"],observed["type"])==("pageIndex","PageIndex")
                assert again.python("import ida_typeinf as t\nprint(t.get_idati().get_named_type('Page').get_size())")=="8"
            monkeypatch.setenv("IDADIR", parent_dir)
            return
        import copy
        import time
        from ida_multi_mcp.health import is_process_alive

        monkeypatch.setenv("IDADIR", parent_dir)
        version = adapters[1].removeprefix("ida-")
        verified = left.call("idb_verify", path=str(db), version=version)
        assert verified["ok"] and verified["compared"] and verified["version"] == version, verified
        from ida_multi_mcp.tools import database as db_tools

        def cleanup_pending():
            proc = db_tools._pending.pop(db.resolve(), None)
            if proc is not None and proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=10)

        request.addfinalizer(cleanup_pending)
        opened = call("gui_open", dict(path=str(db), version=version))
        assert not opened["isError"], opened
        info = opened["structuredContent"]
        assert not info["reused"] and info["instance_id"] != left.instance
        again = copy.copy(left)
        again.instance = info["instance_id"]
        try:
            assert health(again.instance) == adapters[1]
            assert os.environ["IDADIR"] == parent_dir
            observed = argument(again)
            assert (observed["name"], observed["type"]) == ("pageIndex", "PageIndex")
            assert (
                again.python(
                    "import ida_typeinf as t\nprint(t.get_idati().get_named_type('Page').get_size())"
                )
                == "8"
            )
        finally:
            assert again.call("ida_close", expected_path=str(db))["close_scheduled"]
            for _ in range(200):
                if not is_process_alive(info["pid"]):
                    break
                time.sleep(0.1)
            assert not is_process_alive(info["pid"])
