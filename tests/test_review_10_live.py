"""End-to-end regressions on throwaway databases only."""
import hashlib
from test_decomp_scan_gui import build as build, live_session, pytestmark as pytestmark

from ida_auto_mcp.filelock import FileLock


def test_context_cache_and_snapshot(build, tmp_path):
    with live_session(build("decomp_callsite")) as c:
        addr = c.exports["one_value"]
        ctx = c.call("py_context", action="create")["context_id"]
        script = """class V(ida_hexrays.ctree_visitor_t):
    def count(self):
        i = 0
        for n in range(3):
            i += n
        while i < 5:
            i += 1
        return i
x = V(0).count()
print(x, re.match("a", "ab") is not None, "count" in dir(V))
"""
        response = c.call("py_eval", code=script, context_id=ctx)
        assert response["stdout"].strip() == "5 True True", response["stderr"]
        with FileLock(c.server.registry.lock_path):
            c.server.registry._cached_data = None
            assert c.call("py_eval", code="print(x)", context_id=ctx)["stdout"].strip() == "5"
        assert c.call("py_eval", code="print(x)", context_id=ctx)["stdout"].strip() == "5"
        c.call("refresh_caches")
        assert not c.call("server_health")["metadata_caches"]["functions"]["cache_dirty"]
        c.python(f"assert idc.set_name({addr}, 'rechecked_function')")
        assert c.call("server_health")["metadata_caches"]["functions"]["cache_dirty"]
        assert "rechecked_function" in str(c.call("list_funcs", queries=[dict(count=100)]))
        g = c.exports["active_kernel"]
        c.declare("struct OversizedRecord { unsigned char bytes[32]; };")
        c.python(f"""t=ida_typeinf.tinfo_t()
assert t.get_named_type(None, 'OversizedRecord')
assert ida_nalt.set_tinfo({g}, t)
assert idc.get_item_size({g}) < 32""")
        path = tmp_path / "snapshot.i64"
        saved = c.call("idb_save", path=str(path))
        assert saved["size_bytes"] == path.stat().st_size
        assert saved["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
        assert saved["verification"]["ok"] and saved["verification"]["stable_metadata"]
        receipt = c.call("operation_status")["last_save"]
        assert receipt["ok"] and receipt["verified"] and receipt["sha256"] == saved["sha256"]
        assert receipt["integrity_warning"] and "path" not in receipt
        side = path.with_suffix(".id0")
        side.write_bytes(b"working files")
        refused = c.call_result("idb_save", path=str(path))
        assert not refused["ok"] and "sidecars" in refused["error"]
        failure = c.call("operation_status")["last_save"]
        assert failure["operation_id"] != receipt["operation_id"] and not failure["ok"]
        assert "sha256" not in failure
        assert saved["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
        assert side.read_bytes() == b"working files"
        side.unlink()
        audit = saved["data_integrity"]
        assert audit["complete"] and audit["mismatches"] >= 1, saved
        assert any(row["addr"] == g and row["declared"] == 32 for row in audit["examples"])


def test_signature_names_and_atomic_errors(build):
    with live_session(build("decomp_callsite", "x64")) as c:
        addr = c.exports["three_values"]
        c.types(three_values="int __fastcall f(int first, int second, int third)",
                one_value="int __fastcall f(int value)")
        edit = dict(kind="function", addr=addr, preserve_locals=True, verify_locals=True)
        for signature in ("int __fastcall f(unsigned a1, int a2, int a3)",
                          "int __fastcall(unsigned, int, int)",
                          "int __fastcall A::B::B(unsigned first, int second, int third)",
                          "int __fastcall A::B::~B(unsigned first, int second, int third)"):
            row, = c.call("set_type", edits=dict(edit, signature=signature))
            assert row["ok"] and not row["lost_names"], row
            for name in ("first", "second", "third"):
                assert name in row["stored_signature"]
        edits = [dict(edit, signature="int __fastcall f(int first, int second, int third)"),
                 dict(edit, addr=c.exports["one_value"], signature="int __fastcall f(int renamed)")]
        rows = c.call("set_type", edits=edits, max_output_chars=0)
        assert all(not r["ok"] and r.get("rolled_back_by") == 1 and "stored_signature" not in r
                   for r in rows), rows
        assert "allow_rename" in rows[0]["error"]
        assert "unsigned" in c.python(f"print(idc.get_type({addr}))")


def test_declaration_diagnostics_and_templates(build):
    with live_session(build("decomp_callsite", "x64")) as c:
        c.declare("struct Demo::Node { int x; };")
        row, = c.call("declare_type", decls="struct Demo::Node;\nstruct Demo::Table { void (__fastcall *fn)(Demo::Node *this); };",
                      expected_layouts=dict(name="Demo::Table", size=8))
        assert row["ok"] and row["skipped_forwards"] == ["Demo::Node"], row
        row, = c.call("declare_type", decls="struct Demo::Slot { Demo::Missing *value; };")
        assert not row["ok"] and "Demo::Missing" in row["error"], row
        bad, = c.call("declare_type", decls="struct AuditOK { int one; };\nstruct AuditFail { MissingType *bad; };")
        assert not bad["ok"] and bad["rolled_back"], bad
        assert c.python("print(ida_typeinf.tinfo_t().get_named_type(None,'AuditOK'))") == "False"
        bad, = c.call("declare_type", decls="struct Demo::Node { int x,y; };",
                      expected_layouts=dict(name="Demo::Node", size=16))
        assert not bad["ok"] and bad["rolled_back"], bad
        assert c.python("t=ida_typeinf.tinfo_t(); assert t.get_named_type(None, 'Demo::Node'); print(t.get_size())") == "4"
        name = "Demo::Tree<unsigned __int64, unsigned int>"
        c.declare("struct " + name + " { unsigned __int64 key; };")
        row, = c.call("declare_type", decls="struct Holder { " + name + " tree; };",
                      expected_layouts=dict(name="Holder", size=8))
        assert row["ok"], row
        addr = c.exports["one_value"]
        for proto in ("Demo::Node *__fastcall Demo::Node::Node(Demo::Node *this)",
                      "__int64 __fastcall Demo::Node::~Node(Demo::Node *this)",
                      "__int64 __fastcall(Demo::Node *)"):
            c.edit("set_type", edits=dict(kind="function", addr=addr, signature=proto))


def test_hidden_local_and_global_identity(build):
    with live_session(build("decomp_callsite", "x64")) as c:
        addr = c.exports["three_values"]
        c.types(three_values="int __fastcall f(int first, int second, int third)")
        variables = c.call("list_locals", addr=addr)["locals"]
        hidden = next(v for v in variables if not v["name"] and not v["visible"])
        ops = [dict(func_addr=addr, old=v, new=n) for v, n in
               [(hidden["local_id"], "hiddenName"), ("first", "index2"), ("v99", "absent")]]
        result = c.call("rename", batch=dict(local=ops))
        assert result["local_verified"] == 1, result
        rows = result["local"]
        assert "not visible" in rows[0]["error"] and rows[1]["name_after"] == "index2"
        assert "hiddenName" not in str(rows[2]["candidates"]) and "index2" in str(rows[2]["candidates"])
        assert rows[1]["prototype_synced"], rows[1]
        local, = c.call("set_type", edits=dict(addr=addr, kind="local", variable="index2", ty="unsigned int"))
        assert local["ok"] and local["prototype_synced"], local
        actual = c.python(f"print(idc.get_type({addr}))")
        assert "unsigned int index2" in actual, (local, actual)
        edits = [dict(func_addr=addr, old=v, new=n) for v, n in
                 [("index2", "left"), ("second", "right")]]
        renamed = c.call("rename", batch=dict(local=edits))["local"]
        assert len(renamed) == 2 and all(r["prototype_synced"] for r in renamed), renamed
        actual = c.python(f"print(idc.get_type({addr}))")
        assert "unsigned int left" in actual and "int right" in actual and "int third" in actual
        glob = c.exports["active_kernel"]
        c.python(f"assert idc.set_name({glob}, 'keptGlobal')")
        c.declare("struct NamedGlobal { int a, b; };")
        row, = c.call("set_type", edits=dict(kind="global", addr=glob, ty="NamedGlobal"))
        assert row["ok"] and row["name"] == "keptGlobal", row


def test_scan_coverage_and_timeouts(build):
    with live_session(build("decomp_callsite")) as c:
        addr = c.exports["three_values"]
        page = c.call("decomp_scan", addrs=[addr]*40, kinds="function_prototype", limit=500, timeout_sec=900)
        assert page["functions_scanned"] == 40 and not page["partial"]
        assert page["rules_version"] == c.call("server_health")["plugin_version"]
        page = c.call("decomp_scan", addrs=[addr]*101, kinds="function_prototype", limit=500)
        assert page["next_offset"] == 100 and page["partial"] and page["coverage_warning"]
        page = c.call("decomp_scan", addrs=[addr], verify_stability=True, limit=1)
        assert page["next_finding_offset"] == 1 and page["partial"]
        assert not page["unstable_functions"] and page["ctree_digests"][addr]
        for budget in (0, 901):
            reply = c.server.router.route_request("tools/call", dict(name="decomp_scan",
                arguments=dict(instance_id=c.instance, addrs=[addr], timeout_sec=budget)))
            assert reply["isError"] and "timeout_sec" in str(reply)


def test_imul_sources_and_indirect_callee(build, tmp_path):
    from test_original_cases import assemble
    dll = assemble(tmp_path, """.code
mul3 proc
 imul rdx, rcx, 0e0h
 mov rax, rdx
 ret
mul3 endp
mulSelf proc
 imul rdx, rdx, 0e0h
 mov rax, rdx
 ret
mulSelf endp
mulAddr proc
 imul rdx, qword ptr [rdx+8], 0e0h
 mov rax, rdx
 ret
mulAddr endp
target proc frame
 sub rsp,28h
 .allocstack 28h
 .endprolog
 call rdx
 mov edx,15
 mov eax,edx
 add rsp,28h
 ret
target endp
typed proc frame
 sub rsp,28h
 .allocstack 28h
 .endprolog
 call r8
 mov edx,15
 mov eax,edx
 add rsp,28h
 ret
typed endp
""", "mul3 mulSelf typed mulAddr target")
    with live_session(dll) as c:
        sig = "__int64 __fastcall f(__int64 left, __int64 right)"
        c.types(mul3=sig, mulSelf=sig, mulAddr=sig, target=sig, typed="int __fastcall f(__int64 a, __int64 b, void *p)")
        args = [dict(addr=c.exports[k], indices=[1]) for k in ("mul3", "mulSelf", "typed")]
        rows = c.call("remove_unused_arguments", items=args, trust_callee_types=True)["rows"]
        assert rows[0]["liveness"][1]["removable"] and rows[1]["liveness"][1]["reads"], rows
        assert rows[2]["liveness"][1]["uncertain"]
        ea = int(c.exports["typed"], 0) + 4
        c.python(f"""t=ida_typeinf.tinfo_t('int (__fastcall *)(int)',None,ida_typeinf.PT_SIL)
assert ida_nalt.set_op_tinfo({ea}, 0, t)""")
        item = c.call("remove_unused_arguments", items=args[-1:], trust_callee_types=True)["rows"][0]["liveness"][1]
        assert item["removable"] and item["call_evidence"], item
        target = int(c.exports["target"], 0) + 4
        c.python(f"""t=ida_typeinf.tinfo_t('int (__fastcall *)(int)',None,ida_typeinf.PT_SIL)
assert ida_nalt.set_op_tinfo({target}, 0, t)""")
        cases = [dict(addr=c.exports[k], indices=[1]) for k in ("mulAddr", "target")]
        rows = c.call("remove_unused_arguments", items=cases, trust_callee_types=True)["rows"]
        assert all(r["liveness"][1]["reads"] and not r["liveness"][1]["removable"] for r in rows), rows


def test_idat_detects_decompiler_drift_with_unchanged_root(build, tmp_path, monkeypatch):
    from ida_auto_mcp.tools import database

    target = tmp_path / "verified.i64"
    with live_session(build("decomp_callsite")) as c:
        # Select a function outside all eight legacy sample positions.
        addr = c.python("""n=ida_funcs.get_func_qty()
assert n > 8, n
excluded={i*(n-1)//7 for i in range(8)}
print(hex(next(ida_funcs.getn_func(i).start_ea for i in range(n) if i not in excluded)))""")
        saved = c.call("idb_save", path=str(target))
        assert saved["ok"] and saved["verification"]["decompilation"]["status"] == "matched", saved
        assert saved["verification"]["decompilation"]["mode"] == "all"
        assert saved["verification"]["decompilation"]["compared"] > 8
        exe = database._executable("", False)
        script = database._VERIFY_SCRIPT
        monkeypatch.setattr(database, "_VERIFY_SCRIPT", script.replace("out = metadata()", """out = metadata()
from ida_auto_mcp.snapshot_sample import decompilation_snapshot
out["baseline"] = decompilation_snapshot("all")"""))
        baseline = database._verify(None, target, exe, 120, None)
        assert baseline["ok"]
        # Change only a throwaway idat process's working copy. Root metadata
        # and function counts must still compare equal.
        monkeypatch.setattr(database, "_VERIFY_SCRIPT", script.replace("out = metadata()", f"""out = metadata()
import idc
if not idc.set_name({addr}, "test_changed_only_in_verifier"):
    finish(dict(reason="test_setup_failed"))"""))
        result = database._verify(None, target, exe, 120, None, decompilation=baseline["baseline"])
        assert result["reason"] == "decompilation_mismatch" and not result["ok"], result
        assert addr in result["decompilation"]["examples"]
        assert result["functions"] == baseline["functions"]
        assert result["input_fingerprint"] == baseline["input_fingerprint"]
        assert hashlib.sha256(target.read_bytes()).hexdigest() == saved["sha256"]


def test_12_second_idat_failure_does_not_replace_backup(build, tmp_path):
    target = tmp_path / "chk.i64"
    with live_session(build("decomp_callsite")) as c:
        target.write_bytes(b"previous backup")
        # A marker in the idat working directory only survives when the
        # exact same disposable copy is used for both opens.
        c.python("""from ida_auto_mcp.tools import database
hook = '''from pathlib import Path
marker = Path(os.environ["IDA_VERIFY_RESULT"]).with_name("first_open")
if marker.exists():
    ida_pro.qexit(74)
marker.touch()
out = metadata()'''
assert "out = metadata()" in database._VERIFY_SCRIPT
database._VERIFY_SCRIPT = database._VERIFY_SCRIPT.replace("out = metadata()", hook)""")
        saved = c.call_result("idb_save", path=str(target), timeout_sec=240)
        assert (
            not saved["ok"] and saved["verification"]["reason"] == "second_open_failed"
        ), saved
        assert (
            saved["verification"]["exit_code"] == 74
            and saved["verification"]["opens"] == 2
        )
        assert target.read_bytes() == b"previous backup" and not list(
            tmp_path.glob(".ida-save-*")
        )

def test_save_refuses_empty_root_before_packing(build):
    with live_session(build("decomp_callsite")) as c:
        # Exercise the actual save implementation in the isolated worker
        # without touching the root or intercepting the transport identity.
        c.python("""from ida_auto_mcp.ida_mcp import api_core
import ida_loader
def reject_save(*args):
    raise AssertionError('Invalid native save')
old_root=ida_nalt.get_root_filename
old_save=ida_loader.save_database
try:
    ida_nalt.get_root_filename=lambda: None
    ida_loader.save_database=reject_save
    assert ida_funcs.get_func_qty()>0
    saved=api_core._save_database("")
    assert not saved['ok'] and saved['reason']=='empty_root',saved
finally:
    ida_nalt.get_root_filename=old_root
    ida_loader.save_database=old_save""")
        assert c.call("idb_save")["ok"]


def test_overlapping_selected_scans_keep_fresh_findings(build):
    with live_session(build("decomp_callsite")) as c:
        a, b = c.exports["three_values"], c.exports["one_value"]
        def scan(addrs):
            page = c.scan(addrs=addrs, verify_stability=True, include_reviewed=True, limit=500)
            assert not page["partial"] and not page["unstable_functions"]
            assert set(page["ctree_digests"]) == set(addrs)
            return page
        first = scan([a, b])
        small = scan([a])
        again = scan([a, b])
        assert first["findings"] == again["findings"]
        assert first["ctree_digests"] == again["ctree_digests"]
        assert small["findings"] == [r for r in first["findings"] if r["function"] == a]
        assert any(r["rule"] == "argument_name" for r in small["findings"])
        c.edit("set_type", edits=dict(kind="function", addr=a,
               signature="int __fastcall f(int firstValue, int secondValue, int thirdValue)"))
        changed = scan([a])
        assert not any(r["rule"] == "argument_name" for r in changed["findings"])
        assert changed["ctree_digests"][a] != small["ctree_digests"][a]
