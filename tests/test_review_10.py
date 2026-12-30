"""Regressions reported by 1.0 stdio clients."""
import os
from unittest.mock import Mock, patch

import pytest

from ida_auto_mcp import server
from ida_auto_mcp.filelock import FileLock
from ida_auto_mcp.registry import InstanceRegistry
from ida_auto_mcp.tools import database


def test_catalogue_and_startup_do_not_contact_ida(tmp_registry, monkeypatch):
    s = server.IdaAutoMcpServer(tmp_registry.registry_path)
    monkeypatch.setattr(s.registry, "list_instances", Mock(side_effect=AssertionError))
    monkeypatch.setattr(s, "_discover_ida_tools", Mock(side_effect=AssertionError))
    monkeypatch.setattr(s.server, "stdio", Mock())
    with FileLock(tmp_registry.lock_path):
        s.run()
        for _ in range(2):
            tools = {t["name"]: t["inputSchema"]["properties"]
                     for t in s.server.registry.methods["tools/list"]()["tools"]}
            assert tools["review_batch"]["timeout_sec"]["type"] == "integer"
            assert {"verbose", "partial"} <= tools["review_batch"].keys()
            assert "900" in tools["decomp_scan"]["timeout_sec"]["description"]
            shapes = tools["rename"]["batch"]["properties"]["local"]["anyOf"]
            assert {"array", "object"} <= {s["type"] for s in shapes}
            for shape in shapes:
                if shape["type"] == "null":
                    continue
                selector = shape.get("items", shape)["properties"]["old"]["anyOf"]
                assert {s["type"] for s in selector} == {"string", "object"}
                assert set(next(s["required"] for s in selector if s["type"] == "object")) == {
                    "position", "expected_type"}
    s.server.stdio.assert_called_once()
    s._discover_ida_tools.assert_not_called()


def test_read_during_writer_lock_and_retry_windows_sharing(tmp_registry, monkeypatch):
    replace = os.replace
    def publish(*args):
        if publish.first:
            publish.first = False
            err = PermissionError()
            err.winerror = 32
            raise err
        replace(*args)
    publish.first = True
    monkeypatch.setattr(os, "replace", publish)
    tmp_registry.register(pid=234, port=13337, idb_path="file.i64")
    with FileLock(tmp_registry.lock_path):
        assert InstanceRegistry(tmp_registry.registry_path).list_instances()


def test_disabled_and_unknown_file_arguments(tmp_registry, monkeypatch):
    monkeypatch.delenv("IDA_AUTO_MCP_SCRIPT_DIR", raising=False)
    with pytest.raises(ValueError, match="Unknown argument .data_file"):
        server._script_arguments(dict(code="1", data_file="bad.json"))
    s = server.IdaAutoMcpServer(tmp_registry.registry_path)
    with patch.object(s.router, "route_request") as route:
        for args in ({}, {"path": "x"}, {"output_dir": "", "path": "x"}, {"output_dir": " "}):
            result = s._handle_decompile_to_file(dict(args, instance_id="abcd", addrs=["0x1000"]))
            assert "output_dir" in result["error"]
        result = s._handle_decompile_to_file(dict(
            instance_id="abcd", addrs=["0x1000"], output_dir="valid", path="unexpected"))
        assert "Unknown argument 'path'" in result["error"]
        route.assert_not_called()


@pytest.mark.parametrize("reason", ["missing_digest", "missing_module", "no_segments", "unstable_metadata", "initialization_failed", "timeout"])
def test_verify_retries_only_empty_roots(tmp_path, monkeypatch, reason):
    path = tmp_path / "copy.i64"
    path.write_bytes(b"snapshot")
    probe = Mock(side_effect=[dict(ok=False, reason=reason), dict(ok=True)])
    monkeypatch.setattr(database, "_verify_once", probe)
    monkeypatch.setattr(database, "EMPTY_SNAPSHOT_BACKOFF", 0)
    out = database._verify(None, path, None, 10, None)
    assert out["ok"] == (reason != "timeout")
    assert out["attempts"] == probe.call_count == (1 if reason == "timeout" else 2)
    assert probe.call_args_list[0].args[2] == probe.call_args_list[-1].args[2]


@pytest.mark.parametrize("final", ["success", "second_open_failed", "missing_module", "decompilation_mismatch"])
def test_verify_repeated_empty_root_keeps_strict_boundary(tmp_path, monkeypatch, final):
    path = tmp_path / "copy.i64"
    path.write_bytes(b"snapshot")
    retry = dict(ok=False, reason="missing_module")
    last = dict(ok=True) if final == "success" else dict(ok=False, reason=final)
    probe = Mock(side_effect=[dict(ok=False, reason="metadata_read_failed"), retry, last.copy(), last.copy()])
    monkeypatch.setattr(database, "_verify_once", probe)
    monkeypatch.setattr(database, "EMPTY_SNAPSHOT_BACKOFF", 0)
    out = database._verify(None, path, None, 10, None, decompilation={"mode": "all"})
    assert out["ok"] == (final == "success")
    assert out["attempts"] == probe.call_count == (4 if final == "missing_module" else 3)
    assert out["first_attempt"]["reason"] == "metadata_read_failed"
    assert out["failed_attempts"][1] == {"reason": "missing_module"}
    assert len({c.args[2] for c in probe.call_args_list}) == 1


def test_verify_copies_only_decompiler_settings(tmp_path, monkeypatch):
    import sys
    profile = tmp_path / "profile"
    private = tmp_path / "private"
    (profile / "cfg").mkdir(parents=True)
    (profile / "plugins").mkdir()
    (profile / "plugins" / "example.py").touch()
    (profile / "cfg" / "idauser.cfg").touch()
    (profile / "cfg" / "hexrays.cfg").write_bytes(b"HEXOPTIONS = 0x831FF")
    private.mkdir()
    monkeypatch.setitem(sys.modules, "ida_diskio", Mock(get_user_idadir=lambda: str(profile)))
    database._copy_decompiler_config(private)
    assert list(x.relative_to(private).as_posix() for x in private.rglob("*") if x.is_file()) == ["cfg/hexrays.cfg"]
    assert (private / "cfg" / "hexrays.cfg").read_bytes() == b"HEXOPTIONS = 0x831FF"


def test_busy_scan_reports_running_operation(tmp_registry):
    fingerprint = dict(algorithm="sha256", digest="ab"*32)
    iid = tmp_registry.register(pid=234, port=13337, idb_path="file.i64",
                                binary_name="sample.dll", input_fingerprint=fingerprint)
    listener = dict(module="D:/sample.DLL", idb_path="file.i64", pid=234, input_fingerprint=fingerprint,
                    operations=[dict(state="queued"), dict(tool="decomp_scan", operation_id="abc",
                                                          state="running", elapsed_sec=12)])
    router = server.InstanceRouter(tmp_registry)
    with patch("ida_auto_mcp.router.query_binary_identity", side_effect=[None, listener]):
        result = router.route_request("tools/call", dict(name="server_health", arguments=dict(instance_id=iid)))
    assert result["reason"] == "instance_busy" and result["operation_id"] == "abc"
    assert result["tool"] == "decomp_scan" and result["elapsed_sec"] == 12


def test_compact_write_retains_cause_and_unsynced_flag():
    rows = [dict(ok=False, rolled_back_by=1, error="item 1 requires allow_rename", stored_signature="a"*2000),
            dict(ok=False, error="allow_rename", rolled_back_by=1)]
    out = server._write_summary("set_type", rows, 400, "cached")
    assert out[0]["rolled_back_by"] == 1 and "allow_rename" in out[0]["error"]
    out = server._write_summary("rename", dict(local=[dict(ok=True, prototype_synced=False)]), 400, "cached")
    assert out["unsynced"] == 1 and out["local"][0]["prototype_synced"] is False


def test_lazy_discovery_after_dead_instance(tmp_registry):
    tmp_registry.register(pid=234, port=13337, idb_path="file.i64")
    s = server.IdaAutoMcpServer(tmp_registry.registry_path)
    with patch("ida_auto_mcp.health.is_process_alive", return_value=False), \
            patch("ida_auto_mcp.server.rediscover_instances", return_value=[]) as discover:
        s.server.registry.methods["tools/call"](name="list_instances")
        discover.assert_called_once()
    assert not tmp_registry.list_instances()


def test_stdio_initialize_while_registry_is_locked(tmp_registry):
    import json
    import subprocess
    import sys
    from ida_auto_mcp import __version__

    messages = [dict(jsonrpc="2.0", id=1, method="initialize",
                     params=dict(protocolVersion="2024-11-05", capabilities={},
                                 clientInfo=dict(name="regression", version="1"))),
                dict(jsonrpc="2.0", id=2, method="tools/list", params={})]
    with FileLock(tmp_registry.lock_path):
        for _ in range(3):
            run = subprocess.run([sys.executable, "-B", "-m", "ida_auto_mcp", "--registry",
                                  tmp_registry.registry_path],
                                 input="".join(json.dumps(m)+"\n" for m in messages), timeout=12,
                                 capture_output=True, text=True, encoding="utf-8", check=True)
            out = {r["id"]: r["result"] for r in map(json.loads, run.stdout.splitlines())}
            assert out[1]["serverInfo"]["version"] == __version__, run.stderr
            catalog = {t["name"]: t["inputSchema"]["properties"] for t in out[2]["tools"]}
            assert {"timeout_sec", "verbose", "partial"} <= catalog["review_batch"].keys()


def test_startup_error_goes_to_stderr(capsys):
    with patch.object(server, "IdaAutoMcpServer", side_effect=RuntimeError("test initialization")):
        with pytest.raises(RuntimeError):
            server.serve()
    assert "test initialization" in capsys.readouterr().err


@pytest.mark.skipif(os.name != "nt", reason="Windows process marker")
def test_native_busy_marker_cannot_authorize_dispatch(tmp_registry):
    from types import SimpleNamespace
    import time
    from contextlib import closing
    from ida_auto_mcp.identity import OperationCheckpoint, busy_operation, publish_operation

    fp = dict(algorithm="sha256", digest="b8"*32)
    info = dict(pid=os.getpid(), port=25879, input_fingerprint=fp)
    iid = tmp_registry.register(**info, idb_path="private.i64", binary_name="fixture")
    listener = SimpleNamespace(server_address=("127.0.0.1", info["port"]), operation_identity=info)
    op = "8"*32
    router = server.InstanceRouter(tmp_registry)
    assert busy_operation(info) is None
    with publish_operation(listener, op, "decomp_scan"), closing(OperationCheckpoint(op)) as checkpoint:
        assert busy_operation(info)["operation_id"] == op
        assert not busy_operation(dict(info, port=25880))
        assert not busy_operation(dict(info, input_fingerprint=dict(fp, digest="ba"*32)))
        with patch.object(router, "_send_request") as forward, \
                patch("ida_auto_mcp.router.query_binary_identity", return_value=None) as probe:
            def request(tool):
                return router.route_request("tools/call", dict(name=tool, arguments=dict(instance_id=iid)))
            assert request("set_type")["reason"] == "instance_busy"
            assert request("operation_status")["structuredContent"]["operations"][0]["tool"] == "decomp_scan"
            assert probe.call_args.kwargs == {"control": True, "timeout": 0.35}
            checkpoint.update(dict(updated=time.monotonic(), phase="inspect", address="0x1234",
                                   offset=8, total=100, pass_number=2, ignored="private"))
            status = request("operation_status")["structuredContent"]
            assert status["partial"] and status["source"] == "local_operation_marker"
            row = status["operations"][0]
            assert (row["phase"], row["address"], row["offset"], row["total"]) == ("inspect", "0x1234", 8, 100)
            assert row["pass_number"] == 2 and row["since_progress_sec"] >= 0 and "ignored" not in row
            checkpoint.buffer[3] ^= 1
            assert "phase" not in request("operation_status")["structuredContent"]["operations"][0]
            assert request("set_type")["reason"] == "instance_busy"
            assert request("cancel_operation")["reason"] == "identity_unavailable"
            assert probe.call_args.kwargs == {"control": True}
            forward.assert_not_called()
    assert busy_operation(info) is None


def test_snapshot_diagnostics(tmp_path):
    from ida_auto_mcp.identity import database_open_diagnostic as diagnose
    path = tmp_path / "test.i64"
    path.write_bytes(b"IDA2")
    assert "truncated_header" in diagnose(path)
    path.write_bytes(b"!" * 32)
    assert "unexpected_header" in diagnose(path)
    path.write_bytes(b"IDA2" + bytes(28))
    assert "undetermined" in diagnose(path)
    side = path.with_suffix(".id0")
    side.write_bytes(b"test")
    assert "unpacked sidecars" in diagnose(path)
    if os.name == "nt":
        with side.open("rb"):
            assert "sharing_conflict" in diagnose(path)
        with path.open("rb"):
            assert "sharing_conflict" in diagnose(path)


@pytest.mark.parametrize("reason", ["missing_digest", "decompilation_mismatch", "source_changed", "deadline", "sidecar", "version"])
def test_failed_reopen_keeps_previous_backup(tmp_path, monkeypatch, reason):
    import ast
    import time
    from pathlib import Path
    from ida_auto_mcp import identity
    # Exercise the actual publishing function with a controlled native save
    # and failed subprocess report. No IDA installation is required here.
    src = Path(server.__file__).parent / "ida_mcp" / "api_core.py"
    tree = ast.parse(src.read_text("utf-8"))
    tree.body = [f for f in tree.body if getattr(f, "name", "") == "_verified_copy"]
    env = dict(__package__="ida_auto_mcp.ida_mcp", ida_loader=Mock(), compat=Mock(IDA_VERSION=(9, 5)),
               ida_funcs=Mock(), ida_nalt=Mock(), ida_segment=Mock(get_segm_qty=lambda: 1), os=os, time=time)
    exec(compile(tree, str(src), "exec"), env)
    env["ida_loader"].save_database.side_effect = lambda dest, flags: Path(dest).write_bytes(b"new")
    env["ida_nalt"].get_root_filename.return_value = "sample"
    env["ida_funcs"].get_func_qty.return_value = 10
    monkeypatch.setattr(identity, "read_input_fingerprint", lambda: "source")
    monkeypatch.setattr(database, "_executable", Mock())
    target = tmp_path / "backup_sample.i64"
    target.write_bytes(b"known good")
    def reopen(*a, **kw):
        if reason == "source_changed":
            env["ida_funcs"].get_func_qty.return_value = 11
        if reason == "sidecar":
            target.with_suffix(".id1").touch()
        return dict(ok=reason not in {"missing_digest", "decompilation_mismatch"}, module="sample", version="9.2" if reason=="version" else "9.5", error=reason)
    monkeypatch.setattr(database, "_verify", reopen)
    deadline = time.monotonic() + (30 if reason != "deadline" else -1)
    if reason in ("source_changed", "sidecar"):
        with pytest.raises(ValueError, match="changed|sidecars"):
            env["_verified_copy"](str(target), tmp_path, deadline, verify_decompilation="metadata")
    else:
        assert not env["_verified_copy"](str(target), tmp_path, deadline, verify_decompilation="metadata")["ok"]
    assert target.read_bytes() == b"known good"
    assert not list(tmp_path.glob(".ida-save-*"))


def _worker_function(file, name, env):
    import ast
    from pathlib import Path
    src = Path(server.__file__).parent / "ida_mcp" / file
    tree = ast.parse(src.read_text("utf-8"))
    tree.body = [f for f in tree.body if getattr(f, "name", "") == name]
    exec(compile(tree, str(src), "exec"), env)
    return env[name]


def test_shared_literals_require_complete_primary_members():
    from types import SimpleNamespace as NS
    members = {"a": (1, 10), "b": (2, 20), "alias": (3, 10), "c": (4, 30)}
    def lookup(tif, name):
        idx, value = members.get(name, (-1, 0))
        return idx, NS(value=value)
    tif = NS(is_bitmask_enum=lambda: False,
             get_edm_by_value=lambda v, mask, serial: ({10: 1, 20: 2, 30: 4}[v], None))
    check = _worker_function("api_annotations.py", "_shared_literal_labels", dict(
        compat=NS(SDK=NS(enum_member=lookup)), ida_typeinf=NS(DEFMASK64=0), IDAError=ValueError))
    assert check(tif, "b, a", {10, 20}) == {10: "a", 20: "b"}
    for names in ["a", "a,b,c", "a,", "a,a", "alias,b", "a,alias", "a,c", "b,missing"]:
        with pytest.raises(ValueError):
            check(tif, names, {10, 20})
    tif.is_bitmask_enum = lambda: True
    with pytest.raises(ValueError):
        check(tif, "a,b", {10, 20})


def test_return_reads_keep_statement_ea_for_synthetic_local():
    from types import SimpleNamespace as NS
    env = dict(BAD=-1, hx=NS(cit_return=11, cot_var=22, cot_cast=33))
    _worker_function("api_decomp_scan.py", "_bare", env)
    reads = _worker_function("api_decomp_scan.py", "_return_reads", env)
    local = NS(op=22, index=5, ea=-1, v=NS(idx=17))
    def ret(expr, ea):
        return NS(op=11, ea=ea, cinsn=NS(creturn=NS(expr=expr)))
    cf = NS(treeitems=[local, ret(NS(op=33, x=local), 123), ret(local, -1), ret(NS(op=44), 789)])
    assert list(reads(cf)) == [(5, 17, 123)]


def test_switch_detects_only_synthetic_abort_at_dispatch():
    from types import SimpleNamespace as NS
    hx = NS(cit_block=1, cit_expr=2, cot_call=3, cot_helper=4)
    check = _worker_function("api_workflow.py", "_switch_rendered_labels", {"hx": hx})
    def arm(labels, ea=100, helper="abort", op=4):
        expr = NS(ea=ea, op=3, x=NS(op=op, helper=helper))
        return NS(ea=100, op=1, values=labels, cblock=[NS(ea=100, op=2, cexpr=expr)])
    real = [arm([1], ea=102), arm([2], helper="other"), arm([3], op=5), arm([])]
    assert check(100, real) == ({1, 2, 3}, set())
    bad = arm([4, -1, 4])
    unsigned = (1 << 64) - 1
    assert check(100, real + [bad]) == ({1, 2, 3, 4, unsigned}, {4, unsigned})
    bad.cblock.append(NS(op=0))
    assert check(100, [bad]) == ({4, unsigned}, set())


def test_switch_label_maps_check_permutations_and_limit_diagnostics():
    compare = _worker_function("api_workflow.py", "_switch_label_changes", {})
    assert compare({0xffffffffffffffff: 20}, {-1: 20}) is None
    assert compare({0: 10, 1: 20}, {0: 20, 1: 10}) == {
        "changed_count": 2, "changed_cases": [[0, "0xa", "0x14"], [1, "0x14", "0xa"]]}
    assert compare({3: 10}, {4: 10})["changed_cases"] == [[3, "0xa", None], [4, None, "0xa"]]
    result = compare({i: i for i in range(50)}, {i: 49-i for i in range(50)})
    assert result["changed_count"] == 50 and len(result["changed_cases"]) == 8


def test_rva_state_captures_format_and_exact_reference_set():
    from types import SimpleNamespace as NS
    ri = NS(flags=0x92, base=0x1000, target=-1, tdelta=0)
    refs = [5, 2, 5]
    env = dict(ida_bytes=NS(get_flags=lambda ea: ea, is_off=lambda flags, op: bool(flags)),
               ida_nalt=NS(refinfo_t=lambda: ri, REFINFO_RVAOFF=16, get_refinfo=lambda *args: True),
               idautils=NS(DataRefsFrom=lambda _: iter(refs)))
    read = _worker_function("api_reviews.py", "_rva_state", env)
    assert read(0) is None
    before = read(1)
    assert before[-1] == [2, 5]
    refs.reverse()
    assert before == read(1)
    refs.append(7)
    assert before != read(1)
    refs.pop()
    ri.tdelta = 8
    assert before != read(1)
    ri.flags = 2
    env["ida_nalt"].get_imagebase = lambda: 0x2000
    assert read(1) is None
    ri.flags, ri.base, ri.tdelta = 0x89, 0x2000, 0
    env["ida_bytes"].is_dword = lambda flags: flags == 1
    env["ida_bytes"].get_item_size = lambda ea: 48
    explicit = read(1)
    assert explicit[1:3] == [0x89, 0x2000] and explicit[-1] == [2, 5]
    refs.append(42)
    assert read(1) != explicit
    assert read(2) is None
    env["ida_bytes"].get_item_size = lambda ea: 4
    assert read(1) is None


def test_rva_conflicts_distinguish_reference_encoding_from_edges():
    from types import SimpleNamespace as NS
    ri = NS(flags=0x89, base=0x1000, target=-1, tdelta=0)
    env = dict(ida_bytes=NS(get_flags=lambda ea: ea, is_off=lambda flags, op: bool(flags)),
               ida_nalt=NS(refinfo_t=lambda: ri, get_refinfo=lambda ri, ea, op: ea == 1),
               idc=NS(BADADDR=-1))
    diff = _worker_function("api_operand_offset.py", "_rva_format_diff", env)
    assert diff(0, 0x1000, 0x92) == {"offset": False}
    assert diff(2, 0x1000, 0x92) == {"refinfo": False}
    assert diff(1, 0x1000, 0x92) == {"flags": ["0x89", "0x92"]}
    ri.flags = 0x92
    assert not diff(1, 0x1000, 0x92)
    ri.target, ri.tdelta = 8, -4
    assert diff(1, 0x2000, 0x92) == {"base": ["0x1000", "0x2000"],
                                   "target": ["0x8", None], "delta": [-4, 0]}


def test_global_preview_reference_pairs_preserve_order_and_merge_owner():
    from types import SimpleNamespace as NS
    src = [NS(frm=16, type=1), NS(frm=16, type=3)]
    dst = [NS(to=32, type=4), NS(to=31, type=1)]
    env = dict(ida_bytes=NS(get_flags=lambda p: 1, is_head=bool, is_strlit=lambda f: False,
                            get_cmt=lambda *a: None, get_item_head=lambda p: p, get_item_size=lambda p: 1),
               idaapi=NS(getseg=lambda ea: NS(end_ea=100)), idc=NS(get_name=lambda p: ""),
               ida_typeinf=NS(tinfo_t=object), ida_nalt=NS(get_tinfo=lambda t, ea: False),
               idautils=NS(XrefsTo=lambda ea: src if ea==1 else [], XrefsFrom=lambda ea: dst if ea==2 else []))
    preview = _worker_function("api_types.py", "_global_resize_preview", env)
    tif = NS(get_size=lambda: 2)
    normal = preview(1, tif, 0)
    packed = preview(1, tif, 0, compact_refs=True)
    first, second = packed["items"]
    assert first.pop("incoming_pairs") == [["0x10", 1], ["0x10", 3]]
    assert second.pop("outgoing_pairs") == [["0x20", 4], ["0x1f", 1]]
    assert second["outgoing_owner_after_merge"] == "0x1"
    assert normal["items"][0].pop("incoming") == [{"from":"0x10","type":1},{"from":"0x10","type":3}]
    assert normal["items"][1].pop("outgoing") == [{"to":"0x20","type":4},{"to":"0x1f","type":1}]
    assert packed == normal


def test_rva_table_validates_complete_ordered_dwords():
    targets = _worker_function("api_operand_offset.py", "_rva_targets", dict(IDAError=ValueError))
    raw = b"".join(v.to_bytes(4, "little") for v in (4, 20, 4))
    assert targets(raw, 0x1000, {0x1004, 0x1014}.__contains__) == [0x1004, 0x1014, 0x1004]
    with pytest.raises(ValueError, match="index 1"):
        targets(raw, 0x1000, lambda v: v == 0x1004)
    for bad in (None, b"", bytes(4), raw[:-1], raw * 86):
        with pytest.raises(ValueError):
            targets(bad, 0, lambda _: True)


def test_switch_default_projection_checks_each_index():
    check = _worker_function("api_workflow.py", "_preserves_selector_cases", {})
    old = {1: 10, 2: 20, 3: 90, 4: 10}
    new = {1: 10, 2: 20}
    assert check(old, new, 90, 1, bytes([1, 2, 9, 1]))
    for order in [None, b"", bytes([1, 2]), bytes([2, 1, 9, 1]), bytes([1, 2, 1, 9])]:
        assert not check(old, new, 90, 1, order)
    assert not check(old, new, 90, 0, bytes([1, 2, 9, 1]))
    assert not check(old, new, 91, 1, bytes([1, 2, 9, 1]))
    assert not check(old, {**new, 3: 10}, 90, 1, bytes([1, 2, 9, 1]))


def test_nested_context_covers_native_switch_state():
    import hashlib
    import json
    from types import SimpleNamespace
    stamp = _worker_function("ctree_repairs.py", "_nested_context", dict(hashlib=hashlib, json=json))
    def info():
        return SimpleNamespace(flags=1, startea=2, defjump=3, regnum=4, regdtype=5, expr_ea=6,
                               ncases=7, get_lowcase=lambda: 8, marks=[9, 10], ind_lowcase=11)
    first, second = info(), info()
    original = stamp(first, second, [30, 20])
    assert original == stamp(first, second, [20, 30, 20])
    assert original != stamp(first, second, [20])
    for target in (first, second):
        for name in ("flags", "startea", "defjump", "regnum", "regdtype", "expr_ea", "ncases"):
            value = getattr(target, name)
            setattr(target, name, value + 1)
            assert stamp(first, second, [20, 30]) != original
            setattr(target, name, value)
        target.marks.reverse()
        assert stamp(first, second, [20, 30]) != original
        target.marks.reverse()
    second.ind_lowcase += 1
    assert stamp(first, second, [20, 30]) != original


def test_nested_loop_requires_exact_sparse_projection():
    check = _worker_function("ctree_repairs.py", "_nested_map", dict(IDAError=ValueError))
    assert check(8, [16, 24, 0, 40], 256, [11, 8, 9]) == [(8, 272), (9, 280), (11, 296)]
    for words, labels in (([16, 24, 0, 40], [8, 9, 10, 11]),
                          ([16, 24, 0, 40], [8, 9, 10]),
                          ([16, 24, 0, 40], [8, 9]),
                          ([16, 24, 0, 40], [8, 9, 11, 12]),
                          ([16, 24, 0, 24], [8, 9, 11])):
        with pytest.raises(ValueError):
            check(8, words, 256, labels)


def test_switch_table_checks_every_slot_and_reports_bounded_cases():
    check = _worker_function("api_workflow.py", "_check_jump_entries",
                             dict(IDAError=ValueError, BAD=0xffff))
    seen = []
    valid = lambda addr: seen.append(addr) is None and addr > 0
    assert check([1, 2, 1], bytes([2, 1, 0]), -1, 0x100, 4, valid) == {-1: 1, 0: 2, 1: 1}
    assert seen == [1, 2]
    with pytest.raises(ValueError) as err:
        check([1, 0, 0, -1, 0xffff], bytes([1]*6), 28, 0x100, 4, valid)
    msg = str(err.value)
    assert "4/5" in msg and "slot 1 at 0x104 -> 0x0 cases [28, 29, 30, 31]" in msg
    assert "slot 2 at 0x108 -> 0x0 cases []" in msg and seen == [1, 2, 1, 0]
    with pytest.raises(ValueError) as err:
        check([0]*100, range(100), 0, 0x100, 4, valid)
    assert "100/100" in str(err.value) and str(err.value).count("slot ") == 8
    assert "Referenced slots: 100, selector count: 100" in str(err.value)
    with pytest.raises(ValueError) as err:
        check([0]*10 + [0xffff, 1], bytes([11, 10, 10, 11, 10, 10, 10]), -2, 0x100, 4, valid)
    msg = str(err.value)
    assert "function at 0xffff." in msg and "Referenced slots: 1, selector count: 5" in msg
    assert "Sample: slot 10 at 0x128 -> 0xffff cases [-1, 0, 2, 3]" in msg
    assert msg.count("slot ") == 8
    with pytest.raises(ValueError, match="Referenced slots: 0, selector count: 0"):
        check([0, 1], bytes([1, 1]), 0, 0x100, 4, valid)


def test_audit_refs_refreshes_sources_groups_and_pages_without_decompiling():
    import hashlib
    import json
    from types import SimpleNamespace
    calls = []
    def refs(ea):
        calls.append(ea)
        return [(42, 3)] if ea == 1 else []

    def entity(ea, detailed, cache):
        assert not detailed
        return version[0]

    version = ["old"]
    env = dict(hashlib=hashlib, json=json, IDAError=ValueError, idc=SimpleNamespace(BADADDR=0xffff),
               _entity=entity, _incoming_references=refs)
    _worker_function("api_reviews.py", "_saved_links", env)
    audit = _worker_function("api_reviews.py", "_audit_refs", env)
    def digest(rows):
        return hashlib.sha256(json.dumps(rows).encode()).hexdigest()

    def record(entry):
        return dict(finding=dict(function=entry, ea="0x1"), related=[2],
                    components={"references:0x1": digest([(42, 3, "old")]),
                                "references:0x2": digest([])})
    rows = {0: record("0x2"), 1: record("0x2"), 2: record(None), 3: {}, 4: dict(record(None), related=[3])}
    assert audit(rows, 0, 1) == dict(checked=3, skipped=2, changed=0, total=0, groups=[], next_offset=None)
    assert sorted(calls) == [1, 2]
    version[0] = "new"
    assert audit(rows, 0, 1) == dict(checked=3, skipped=2, changed=3, total=2,
                                   groups=[dict(function="0x2", changed=2)], next_offset=1)
    assert audit(rows, 1, 1)["groups"] == [dict(function=None, changed=1)]


def test_review_page_exact_order_limits_and_changes():
    import hashlib
    import json
    import re
    env = dict(hashlib=hashlib, json=json, re=re, IDAError=ValueError,
               parse_address=lambda value: int(value, 0) if isinstance(value, str) else value,
               _key=lambda row: row["evidence"])
    for name in ("_review_page_digest", "_review_scope_keys", "_saved_links", "_expand_groups"):
        expand = _worker_function("api_reviews.py", name, env)
    scope = dict(function="0x0", rule="r")
    records = {str(i): dict(finding=dict(scope, evidence=str(i)), note=str(i), related=[i])
               for i in reversed(range(501))}
    keys = sorted(records)

    def page(start, size):
        digest = env["_review_page_digest"](records, keys[start:start+size])
        return dict(scope, review_page=[start, size, digest])

    group = page(1, 2)
    expected = {}
    records["0"]["note"] = "outside"
    assert [r["note"] for r in expand([group], records, expected)] == keys[1:3]
    assert expected == dict(enumerate(keys[1:3]))
    with pytest.raises(ValueError, match="duplicate"):
        expand([group, page(2, 1)], records, {})
    with pytest.raises(ValueError, match="500 total"):
        expand([page(i, 100) for i in range(0, 500, 100)] + [page(500, 1)], records, {})
    for start, size in ((-1, 2), (False, 2), (1, True), (1, 0), (1, 101)):
        with pytest.raises(ValueError, match="requires review_page"):
            expand([dict(scope, review_page=[start, size, "a"*64])], records, {})
    saved = records[keys[1]]
    for change in (dict(note="edited"), dict(related=[]), dict(components={}),
                   dict(finding=dict(scope, evidence="different"))):
        with pytest.raises(ValueError, match="saved review page changed"):
            expand([group], {**records, keys[1]: dict(saved, **change)}, {})
    with pytest.raises(ValueError, match="saved review page changed"):
        expand([group], {**records, "00": saved}, {})


def test_name_scan_stops_after_visible_candidates_and_preserves_order():
    from types import SimpleNamespace as NS
    env = dict(hx=NS(cot_var=1), _local_name_issue=lambda var: var.issue)
    inspection = _worker_function("api_decomp_scan.py", "Inspection", env)
    found = []
    scan = NS(locals=[NS(is_arg_var=i == 1, issue=issue)
                      for i, issue in enumerate(("defect", "review", None, "defect"))],
              selected={"local_name", "argument_name"}, cf=NS(),
              _add_name_issue=lambda i, var, rule, issue: found.append((i, rule, issue)))

    def tree():
        for i in (3, 3, 2, 0):
            yield NS(op=1, cexpr=NS(v=NS(idx=i)))
        raise AssertionError("all candidates already found")

    scan.cf.treeitems = tree()
    inspection._inspect_names(scan, lambda: None)
    expected = [(0, "local_name", "defect"), (1, "argument_name", "review"), (3, "local_name", "defect")]
    assert found == expected
    found.clear()
    scan.cf.treeitems = [next(tree())]
    inspection._inspect_names(scan, lambda: None)
    assert found == expected[1:]
    found.clear()
    del scan.cf.treeitems
    scan.locals[0].issue = scan.locals[3].issue = None
    inspection._inspect_names(scan, lambda: None)
    assert found == expected[1:2]


def test_compact_call_types_preserves_failures_and_rendering():
    import json
    compact = _worker_function("api_workflow.py", "_compact_call_types", dict(json=json))
    ev = dict(site="0x1", expression="read(i)", type="P", corrected_arguments=[], current=None)
    edit = dict(addr="0x1", kind="callsite", ty="P", preview=False, verify_narrow=[])
    result = dict(edit=edit, ok=True, addr="0x1", type="P", applied=True,
                  argument_count=1, expression="read(index)")
    reply = dict(preview=False, evidence=[ev, dict(ev, site="0x2")], results=[result])
    packed = compact(reply)
    assert len(packed["prototypes"]) == 1
    assert packed["rows"] == [["0x1", 0, "read(i)", True, 1, "read(index)"],
                              ["0x2", 0, "read(i)", None, None]]
    other = dict(result, type="Q", expression=ev["expression"], discarded_return_type="int")
    assert compact(dict(reply, results=[other]))["rows"][0][5:] == [
        None, {"type": "Q", "discarded_return_type": "int"}]
    for change in (dict(ok=False), dict(error="unknown"), dict(addr="0x3")):
        failure = dict(reply, results=[dict(result, **change)])
        assert compact(failure) is failure


def test_numbered_catalog_stops_at_last_requested_name_and_checks_unreadable_types():
    sdk, types, check = Mock(), Mock(), Mock()
    sdk.get_ordinal_limit.return_value = 101
    types.get_numbered_type_name.side_effect = lambda _, n: f"Item{n}"
    types.tinfo_t.return_value.get_numbered_type.return_value = True
    numbered = _worker_function("api_bulk.py", "_numbered", dict(
        compat=sdk, ti=types, IDAError=ValueError))
    rows = list(numbered(check, ["Item7", "Item2", "Item7"]))
    assert [row[0] for row in rows] == [2, 7]
    assert check.call_count == types.get_numbered_type_name.call_count == 7
    assert types.tinfo_t.call_count == 2
    missing = []
    assert len(list(numbered(check, ["Absent", "Item1"], missing=missing))) == 1
    assert missing == ["Absent"] and check.call_count == 107
    types.tinfo_t.return_value.get_numbered_type.return_value = False
    with pytest.raises(ValueError, match="Cannot load type 2"):
        list(numbered(check, ["Item2", "Absent"], missing=[]))


def test_exact_cases_check_all_names_at_selector_width():
    check = _worker_function("api_annotations.py", "_require_exact_cases", dict(IDAError=ValueError))
    values = {"A": 1, "B": 2, "Zero": 0, "Negative": -1}
    cases = [dict(value="0xff", label="T::Negative"), dict(value="0x0", label="Zero"), dict(label="default")]
    check(16, cases, 1, values, None)
    for width, aliases in ((2, None), (0, None), (1, {"collisions": 1})):
        with pytest.raises(ValueError):
            check(16, cases, width, values, aliases)
    for label in ("0", "Other", "T::A | T::B", "A", "A|B"):
        with pytest.raises(ValueError, match="Unmatched cases"):
            check(16, [dict(value="0x0", label=label, residual_bits="0x0")], 1, values, None)


def test_selector_index_domain_requires_complete_consistent_mapping():
    from types import SimpleNamespace as Obj
    info = Obj(ncases=5, defjump=99, get_lowcase=lambda: 1)
    mapping = Obj(cases=[[1, 3], [2], [4, 5]], targets=[10, 99, 20])
    sdk = Obj(calc_switch_cases=lambda ea, si: mapping)
    check = _worker_function("api_decomp_scan.py", "_selector_index_domain", dict(ida_xref=sdk, BAD=-1))
    data = bytes([0, 1, 0, 2, 2])
    labels = [0, 2, 3, 4]
    assert "4 non-default input indices" in check(16, info, labels, data)
    assert not check(16, info, labels, bytes([0, 1, 0, 0, 2]))
    assert not check(16, info, labels[:-1], data)
    assert not check(16, info, labels + [4], data)
    assert not check(16, info, [0, 1, 3, 4], data)
    for group in ([4], [4, 4], [4, 6], [0, 4], []):
        mapping.cases[-1] = group
        assert not check(16, info, labels, data)


def test_selector_counts_preserve_duplicate_bytes_but_not_alias_multiplicity():
    from types import SimpleNamespace as NS
    members = [NS(value=i) for i in [0, 0, 1, 2, 4]]
    element = NS(is_enum=lambda: True, get_size=lambda: 1, is_signed=lambda: False,
                 is_bitmask_enum=lambda: False, get_enum_details=lambda dest: True)
    table = NS(type=NS(get_array_element=lambda: element))
    count = _worker_function("api_decomp_scan.py", "_selector_counts",
                             dict(ida_typeinf=NS(enum_type_data_t=lambda: members)))
    data = bytes([0, 1, 2, 3, 4, 4, 5, 255])
    assert count(table, data, 1, 4) == dict(inside=3, outside_labeled=3, outside_unlabeled=2)
    for attr, result in (("is_enum", False), ("is_signed", True), ("is_bitmask_enum", True), ("get_size", 2)):
        original = getattr(element, attr)
        setattr(element, attr, lambda: result)
        assert count(table, data, 1, 4) == {}
        setattr(element, attr, original)
    members.append(NS(value=256))
    assert count(table, data, 1, 4) == {}
    members.clear()
    assert count(table, data, 1, 4) == {}


def test_direct_selector_requires_extra_edges_and_checked_storage():
    from types import SimpleNamespace as NS
    info = NS(flags=0, ncases=3, get_lowcase=lambda: 1, defjump=14)
    table = NS(obj_ea=16, type=NS(get_size=lambda: 5))
    refs = [11, 12, 13, 14]
    read = Mock(return_value=bytes([0, 1, 2, 3, 5]))
    sdk = NS(get_item_size=lambda ea: 5, get_bytes=read, is_loaded=lambda ea: True)
    gap = _worker_function("api_decomp_scan.py", "_direct_selector_gap", dict(
        ida_nalt=NS(SWI_SPARSE=1), ida_bytes=sdk, BAD=-1,
        idautils=NS(CodeRefsFrom=lambda *a: refs),
        ida_xref=NS(calc_switch_cases=lambda *a: NS(targets=[11, 12, 13]))))
    assert not gap(7, info, table, [1, 2, 3])
    read.assert_not_called()
    refs.extend([15, 15])
    evidence = gap(7, info, table, [1, 2, 3])
    assert "default (1)" in evidence and "1 below 1 and 1 above 3" in evidence
    assert not gap(7, info, table, [0, 1, 2])
    refs.remove(11)
    assert not gap(7, info, table, [1, 2, 3])
    refs.append(11)
    sdk.is_loaded = lambda ea: ea != 18
    assert not gap(7, info, table, [1, 2, 3])
    sdk.is_loaded = lambda ea: True
    read.return_value = bytes([1, 2, 3, 1, 2])
    assert not gap(7, info, table, [1, 2, 3])


def test_selector_window_excludes_padding_and_unloaded_bytes():
    from types import SimpleNamespace as Obj
    table = Obj(op=2, obj_ea=0x1000, type=Obj(get_size=lambda: 121, is_array=lambda: True))
    expr = Obj(op=1, x=table, type=Obj(get_size=lambda: 1))
    info = Obj(flags=8, values=0x1001, ncases=95,
               get_vtable_element_size=lambda: 1, get_jtable_size=lambda: 70)
    read = Mock(return_value=bytes([0, 69, 70, 255] + [4]*91))
    sdk = Obj(get_bytes=read, is_loaded=lambda ea: True)
    gap = _worker_function("api_decomp_scan.py", "_indexed_switch_gap", dict(
        hx=Obj(cot_idx=1, cot_obj=2), BAD=-1, _bare=lambda x: x, ida_bytes=sdk,
        ida_nalt=Obj(get_switch_info=lambda ea: info, SWI_INDIRECT=8)))
    assert not gap(16, expr, [0, 69])
    read.assert_not_called()
    assert "2 of 95 bytes" in gap(16, expr, [0, 70])
    read.assert_called_once_with(0x1001, 95)
    sdk.is_loaded = lambda ea: ea != 0x1010
    assert "Selector window" not in gap(16, expr, [0, 70])
    info.ncases = 121
    read.reset_mock()
    assert "Selector window" not in gap(16, expr, [0, 70])
    read.assert_not_called()


def test_switch_counts_zero_and_composite_even_with_no_residual():
    render = _worker_function("api_annotations.py", "_switch_result", {})
    rows = [dict(value=hex(v), label=label, target="0x20", residual_bits="0x0")
            for v, label in enumerate(["0", "Mode::A", "B", "Mode::A | Mode::B"])]
    rows.append(dict(label="default", target=None))
    changed = [dict(rows[0], label="Zero"), *rows[1:]]
    short = render(16, "Mode", rows, changed, True, changes_only=True)
    assert short["omitted_unchanged"] == 3
    assert short["rows"] == [["0x0", "0x20", "0", "Zero", "0x0"],
                             [None, None, "default", "default", None]]
    assert short["label_counts"] == {"numeric_or_other": 0, "composite": 1}
    for compact in (True, False):
        result = render(16, "Mode", rows, rows, compact)
        assert result["label_counts"] == {"numeric_or_other": 1, "composite": 1}
        exact = rows[1:3] + rows[-1:]
        assert "label_counts" not in render(16, "Mode", exact, exact, compact)


def test_cpp_address_only_argument_rejects_global_pointer_load(monkeypatch):
    import sys
    from types import SimpleNamespace
    monkeypatch.setitem(sys.modules, "ida_xref", SimpleNamespace(dr_O=1))
    refs = []
    check = _worker_function("api_cpp.py", "_address_only_argument", dict(
        idautils=SimpleNamespace(XrefsTo=lambda ea: refs),
        compat=SimpleNamespace(function_contains=lambda func, ea: ea in func)))
    caller = {0x100, 0x104}
    expr = Mock(refwidth=-1, obj_ea=0x200)
    expr.type.is_ptr.return_value = True
    refs.append(SimpleNamespace(frm=0x300, type=1, iscode=False))
    assert not check(caller, expr)
    refs.append(SimpleNamespace(frm=0x100, type=1, iscode=False))
    assert check(caller, expr)
    expr.refwidth = 8
    assert not check(caller, expr)
    expr.refwidth = -1
    refs.append(SimpleNamespace(frm=0x104, type=3, iscode=False))
    assert not check(caller, expr)
    refs.pop(1)
    assert not check(caller, expr)


def test_autoanalysis_lost_declaration_flags_entire_batch():
    watch = Mock(flexible={}, before={16: (24, 123, "S", True, {})})
    created = Mock(idle=False, auto={16}, records=set())
    created.protect.return_value = 0
    data = Mock()
    data.get_item_size.return_value = 4
    data.get_item_head.return_value = 16
    nalt = Mock()
    nalt.get_tinfo.return_value = False
    protect = _worker_function("data_guard.py", "protect_records", dict(
        _Records=lambda: watch, _Created=lambda: created, b=data, ti=Mock(), ida_nalt=nalt,
        ida_auto=Mock(peek_auto_queue=Mock(return_value=-1)), BADADDR=-1))
    out = protect(lambda: [dict(ok=True), dict(ok=False, error="first cause")])
    assert all(not r["ok"] and r["partial"] and r["data_integrity"]["mismatches"] == 1 for r in out)
    assert "first cause" in out[1]["error"]
    data.create_struct.assert_not_called()
    watch.unhook.assert_called_once()
    created.unhook.assert_called_once()


def test_priming_resumes_without_repeating_or_inheriting_exclusions(monkeypatch):
    import sys
    from types import SimpleNamespace
    pkg = "ida_auto_mcp.ida_mcp"
    loader = Mock()
    loader.get_path.return_value = "sample.i64"
    monkeypatch.setitem(sys.modules, "ida_loader", loader)
    monkeypatch.setitem(sys.modules, pkg + ".api_core", Mock())
    funcs = Mock()
    funcs.getn_func.side_effect = lambda i: SimpleNamespace(start_ea=i+1)
    clock = Mock()
    clock.monotonic.side_effect = [0, 0, 10, 0, 0, 0, 0]
    hx = Mock(DECOMP_NO_WAIT=1, DECOMP_NO_CACHE=2, DECOMP_GXREFS_NOUPD=4)
    state = {}
    prime = _worker_function("api_decomp_scan.py", "_prime_analysis", dict(
        __package__=pkg, _warm_state=state, time=clock, ida_funcs=funcs, hx=hx, operation_progress=Mock()))
    assert prime(3, 5, {2}) == 2
    assert prime(3, 5, {2}) == 3
    assert prime(3, 5, {2}) == 3
    assert prime(3, 5, set()) == 3
    assert [c.args[0] for c in hx.decompile.call_args_list] == [1, 3, 1, 2, 3]


@pytest.mark.parametrize("modern", [True, False])
@pytest.mark.parametrize("failure", ["transient", "persistent", "changed"])
def test_full_reference_requires_complete_stable_control_pass(monkeypatch, failure, modern):
    import sys
    from types import SimpleNamespace
    from ida_auto_mcp import snapshot_sample as snapshot

    entries = [0x1000, 0x1100]
    visits = []
    def visit(ea, _, flags):
        visits.append(ea)
        if ea == 0x1000 and (failure == "persistent" or len(visits) == 1):
            return None
        if failure == "changed" and len(visits) == 4:
            entries[0] = 0x1004  # same count, different function set
        return Mock()

    monkeypatch.setitem(sys.modules, "ida_auto", SimpleNamespace(auto_wait=lambda: True))
    funcs = SimpleNamespace(get_func_qty=lambda: len(entries))
    if modern:
        funcs.get_func_ea_by_num = entries.__getitem__
    else:
        funcs.getn_func = lambda i: SimpleNamespace(start_ea=entries[i])
    monkeypatch.setitem(sys.modules, "ida_funcs", funcs)
    monkeypatch.setitem(sys.modules, "ida_hexrays", SimpleNamespace(init_hexrays_plugin=lambda: True,
        DECOMP_NO_CACHE=1, DECOMP_NO_WAIT=2, DECOMP_GXREFS_NOUPD=4, decompile=visit,
        DecompilationFailure=RuntimeError))
    monkeypatch.setattr(snapshot, "ctree_digest", lambda cf, h: "digest")
    if failure == "transient":
        progress = Mock()
        result = snapshot.decompilation_snapshot("all", source=True, progress=progress)
        assert [(c.args[0], c.kwargs) for c in progress.call_args_list] == [
            (ea, dict(phase=phase, completed=i, total=2))
            for phase in ("snapshot_prepare", "snapshot_compare") for i, ea in enumerate(entries)]
        assert result["entries"] == {"0x1000": "digest", "0x1100": "digest"}
        assert visits == entries * 2
    elif failure == "persistent":
        with pytest.raises(snapshot.SourceUnavailable, match="0x1000"):
            snapshot.decompilation_snapshot("all", source=True)
        assert visits == entries + [0x1000]
    else:
        with pytest.raises(ValueError, match="Function set changed"):
            snapshot.decompilation_snapshot("all", source=True)


@pytest.mark.parametrize("has_repairs", [True, False])
def test_reopen_drops_previous_hexrays_registration(has_repairs):
    old, install = Mock(), Mock()
    node = Mock()
    node.netnode.exist.return_value = has_repairs
    env = dict(_hook=old, _NODE="saved", ida_netnode=node, install=install)
    restore = _worker_function("ctree_repairs.py", "restore", env)
    restore()
    old.unhook.assert_called_once_with()
    assert env["_hook"] is None
    assert install.call_count == int(has_repairs)


def test_isolated_verification_restores_saved_repairs_before_comparison(monkeypatch):
    import sys
    from types import SimpleNamespace
    from ida_auto_mcp.tools import database
    from ida_auto_mcp import snapshot_sample

    events = []
    repairs = SimpleNamespace(restore=lambda: events.append("restore"))
    monkeypatch.setitem(sys.modules, "ida_auto_mcp.ida_mcp", SimpleNamespace(ctree_repairs=repairs))
    def observe(mode):
        events.append(mode)
        return {"mode": mode, "total": 1, "entries": {"0x1": "digest"}}
    monkeypatch.setattr(snapshot_sample, "decompilation_snapshot", observe)
    script = database._VERIFY_SCRIPT
    start = script.index('    if request["decompilation"]:')
    block = "if True:\n" + script[start:script.index("except Exception", start)]
    for mode in (None, "sample", "all"):
        events.clear()
        expected = {"mode": mode, "total": 1, "entries": {"0x1": "digest"}} if mode else None
        out = {}
        exec(block, {"request": {"decompilation": expected}, "out": out})
        assert events == (["restore", mode] if mode else [])
        if mode:
            assert out["decompilation"]["ok"]


def test_ctree_digest_normalizes_gui_literal_spelling_only():
    from ida_auto_mcp.snapshot_sample import ctree_digest
    def digest(cf):
        return ctree_digest(cf, None)
    class Tree(str):
        def get_lvars(self):
            return []
        def get_warnings(self):
            return []
    assert digest(Tree("  v66 = nullptr;")) == digest(Tree("  v66 = 0;"))
    assert digest(Tree("return true;")) == digest(Tree("return 1;"))
    assert digest(Tree("if (false)")) == digest(Tree("if (0)"))
    assert digest(Tree('return "true";')) != digest(Tree('return "1";'))
    for text in ['"nullptr"', "'nullptr'", "my_nullptr", "// nullptr", "/* nullptr */"]:
        assert digest(Tree(text)) != digest(Tree(text.replace("nullptr", "0")))


@pytest.mark.parametrize("enabled", [False, True])
def test_pending_types_never_report_success_when_analysis_cannot_finish(enabled):
    watch, created = Mock(flexible={}, before={}), Mock(idle=False)
    auto = Mock()
    auto.peek_auto_queue.return_value = 0x401000
    auto.is_auto_enabled.return_value = enabled
    auto.auto_wait.return_value = False
    protect = _worker_function("data_guard.py", "protect_records", dict(
        _Records=lambda: watch, _Created=lambda: created, ida_auto=auto, BADADDR=-1))
    with pytest.raises(RuntimeError, match="Type propagation"):
        protect(lambda: dict(ok=True))
    assert auto.auto_wait.called == enabled
    watch.unhook.assert_called_once()
    created.unhook.assert_called_once()


@pytest.mark.parametrize("old, width, explicit, accept", [
    ("_OWORD[64]", 1024, False, True),
    ("unsigned __int64[128]", 1024, False, True),
    ("const uint32_t [16][16]", 1024, False, True),
    ("unsigned char[1024]", 1024, False, True),
    ("unsigned char[1023]", 1024, False, False),
    ("unsigned char[1024]", 1024, True, False),
    ("Widget[128]", 1024, False, False),
    ("_QWORD", 8, False, True),
    ("void *", 8, False, True),
    ("void *", 8, True, False),
    ("_DWORD", 8, False, False),
    ("void *[128]", 1024, False, False),
    ("_OWORD[64]", 512, False, False),
])
def test_review_reconstructs_entire_entity(monkeypatch, old, width, explicit, accept):
    import hashlib
    import json
    import re
    import sys
    import zlib
    from types import SimpleNamespace as Obj

    def pack(rows):
        return zlib.compress(json.dumps(rows, sort_keys=True).encode())

    pkg = "ida_auto_mcp.ida_mcp"
    monkeypatch.setitem(sys.modules, pkg + ".utils", Obj(local_id=lambda *args: "slot"))
    monkeypatch.setitem(sys.modules, pkg + ".api_analysis", Obj(_pack_snapshot=pack))
    ti = Mock()
    ti.tinfo_t.return_value.get_named_type.return_value = False
    env = dict(__package__=pkg, re=re, json=json, zlib=zlib, hashlib=hashlib, ida_typeinf=ti,
               _key=lambda row: "finding")
    array_bytes = _worker_function("api_reviews.py", "_array_bytes", env)
    env["_array_bytes"] = array_bytes
    reconstruct = _worker_function("api_reviews.py", "_previous_array_view", env)
    monkeypatch.setitem(sys.modules, "ida_ida", Obj(inf_is_64bit=lambda: True))
    var = Obj(name="v6", has_user_type=explicit, type=lambda: "Entry *" if width == 8 else "_QWORD[128]", width=width)
    cf = Obj(entry_ea=123, get_lvars=lambda: [var])
    locals_ = {"slot": [dict(type=var.type(), name="v6", user_type=explicit, definition="0x1")]}
    records = [dict(finding=dict(subject="lvar 0", evidence="v6: " + old))]
    def state():
        return ["bytes", dict(locals=hashlib.sha256(pack(locals_)).hexdigest(), calls="binding")]
    result = reconstruct(cf, pack(locals_), state(), records)
    assert bool(result) == accept
    if accept:
        locals_["slot"][0]["type"] = old
        original = state()
        assert result[0] == hashlib.sha256(json.dumps(original, sort_keys=True).encode()).hexdigest()
        original[-1]["calls"] = "different binding"
        assert result[0] != hashlib.sha256(json.dumps(original, sort_keys=True).encode()).hexdigest()


@pytest.mark.parametrize("mode, left, right, expected", [
    ("sample", None, None, "skipped"),
    ("sample", "a", None, "mismatch"),
    ("sample", "a", "b", "mismatch"),
    ("all", "a", "a", "matched"),
    ("all", None, None, "mismatch"),
])
def test_decompilation_comparison(mode, left, right, expected):
    from ida_auto_mcp.snapshot_sample import compare_decompilations
    def snapshot(value):
        return dict(mode=mode, total=1, entries={"0x1000": value})
    report = compare_decompilations(snapshot(left), snapshot(right))
    assert report["status"] == expected
    assert report["ok"] == (expected != "mismatch")
    if not report["ok"]:
        assert report["examples"] == ["0x1000"]


def test_scattered_names_use_exact_sdk_locator_without_saved_width():
    from types import SimpleNamespace as NS
    nalt = Mock()
    nalt.is_userti.return_value = False
    info = _worker_function("local_names.py", "name_info", dict(ida_nalt=nalt, ti=Mock()))
    # lvar_locator_t has a location and definition, but no live lvar width.
    ll = NS(defea=42, location="pair", compare=lambda v: int(v.location != "pair"))
    settings = NS(lvvec=[NS(name="pairValue", ll=ll)])
    def var(loc, ea=42):
        return NS(defea=ea, location=loc, name="pairValue", is_arg_var=False, has_user_name=True)
    cf = NS(entry_ea=40, get_lvars=lambda: [var("other"), var("pair"), var("pair", 43)])
    assert info(cf, settings) == [dict(name_source="derived"), dict(name_source="user", name_storage="lvar"),
                                  dict(name_source="derived")]


def test_raised_edit_finishes_type_propagation_under_both_hooks():
    watch, created = Mock(flexible={}, before={}), Mock(idle=True)
    auto = Mock()
    auto.peek_auto_queue.return_value = 0x401000
    def propagate():
        assert created.draining and not watch.unhook.called and not created.unhook.called
        return True
    auto.auto_wait.side_effect = propagate
    protect = _worker_function("data_guard.py", "protect_records", dict(
        _Records=lambda: watch, _Created=lambda: created, ida_auto=auto, BADADDR=-1))
    with pytest.raises(TimeoutError, match="after mutation"):
        protect(Mock(side_effect=TimeoutError("after mutation")))
    auto.auto_wait.assert_called_once()
    watch.unhook.assert_called_once()
    created.unhook.assert_called_once()


def test_timeout_summary_and_work_starting_during_identity_check(tmp_registry):
    rows = [dict(ok=False, timed_out=True, timeout_at=2, rolled_back=True, error="timeout") for _ in range(8)]
    summary = server._write_summary("set_type", rows, 400, "cached")
    assert summary[0]["timeout_at"] == 2 and summary[0]["timed_out"] and summary[0]["rolled_back"]
    iid = tmp_registry.register(pid=234, port=13337, idb_path="file.i64", binary_name="sample.dll",
                                input_fingerprint=dict(algorithm="sha256", digest="ab"*32))
    router = server.InstanceRouter(tmp_registry)
    marker = dict(tool="set_type", operation_id="abc", state="running")
    with patch("ida_auto_mcp.router.busy_operation", side_effect=[None, marker]), \
            patch("ida_auto_mcp.router.query_binary_identity", return_value=None):
        result = router.route_request("tools/call", dict(name="server_health", arguments=dict(instance_id=iid)))
    assert result["reason"] == "instance_busy" and result["operation_id"] == "abc"


@pytest.mark.parametrize("mnemonic,expected", [
    ("jrcxz", "read"), ("jecxz", "read"), ("loop", "read"), ("loopne", "read"),
    ("call", "read"), ("jmp", "read"), ("syscall", "unknown"), ("xbegin", "unknown"),
    ("cmovz", "unknown"), ("partial", "unknown"), ("cycle", "unused"), ("indirect", "unknown"),
])
def test_direct_input_trace_stops_on_uses_or_uncertain_edges(mnemonic, expected):
    from types import SimpleNamespace as NS
    # Fallthrough kills RDX. A conditional edge or a callee can still read it.
    def decode(ins, ea):
        op = mnemonic if ea == 1 else "kill" if ea == 2 else "read"
        if op == "cycle":
            op = "call"
        target = 1 if mnemonic == "cycle" else 3
        ins.get_canon_mnem = lambda: op
        ins.get_canon_feature = lambda: 0
        ins.ops = [NS(type=2 if op == "indirect" else 1, addr=target)]
        ins.size = 1
        return True
    def accesses(ins):
        op = ins.get_canon_mnem()
        return ({2}, {}) if op == "read" else (set(), {2: 8 if op == "partial" else 32})
    funcs = NS(get_func=lambda ea: NS(start_ea=ea), func_contains=lambda f, ea: ea != 3 or f.start_ea == 3 or mnemonic not in ("jmp", "call"))
    idp = NS(str2reg=lambda s: {"rcx": 1, "rdx": 2, "r8": 8, "r9": 9}[s], CF_STOP=1, CF_JUMP=2,
             is_call_insn=lambda i: i.get_canon_mnem() in ("call", "indirect"))
    trace = _worker_function("callee_inputs.py", "InputTrace", dict(
        ida_ida=NS(inf_is_64bit=lambda: True, inf_get_procname=lambda: "metapc"), ti=NS(FAI_HIDDEN=1, FAI_RETPTR=2),
        ida_ua=NS(o_near=1, o_mem=4, insn_t=NS, decode_insn=decode), ida_idp=idp, ida_funcs=funcs, compat=NS(function_contains=funcs.func_contains), ida_bytes=Mock(),
        _accesses=accesses, operation_progress=Mock(), idc=Mock()))()
    class Args(list):
        rettype = NS(is_void=lambda: True)
    args = Args([NS(flags=0, argloc=NS(reg1=lambda: 2))])
    result = trace.check(NS(start_ea=1), args, dict(index=0))
    assert result["removable"] == (expected == "unused"), result
    assert bool(result["reads"]) == (expected == "read"), result
    assert bool(result["uncertain"]) == (expected == "unknown"), result
    args.rettype = NS(is_void=lambda: False)
    args.retloc = NS(is_reg1=lambda: True, reg1=lambda: 2)
    assert not trace.check(NS(start_ea=1), args, dict(index=0))["removable"]


@pytest.mark.parametrize("index", [0, 5])
def test_rollback_cause_survives_minimal_summary(index):
    rows = [dict(ok=False, rolled_back=True, applied=False, rolled_back_by=index,
                 error=(f"Protected batch failed at item {index}: " if n != index else "")
                 + "Explicit argument rename requires allow_rename=true") for n in range(10)]
    summary, = server._write_summary("set_type", rows, 400, "cache")
    assert summary["rolled_back_by"] == index and summary["rolled_back"]
    assert summary["succeeded"] == 0 and summary["cache_id"] == "cache"


def test_guard_keeps_original_exception_and_propagation_failure():
    watch, created = Mock(flexible={}, before={}), Mock(idle=False)
    created.protect.return_value = 0
    auto = Mock()
    auto.peek_auto_queue.return_value = 42
    auto.auto_wait.return_value = False
    protect = _worker_function("data_guard.py", "protect_records", dict(
        _Records=lambda: watch, _Created=lambda: created, ida_auto=auto, BADADDR=-1))
    with pytest.raises(TimeoutError, match="before cleanup") as failure:
        protect(Mock(side_effect=TimeoutError("before cleanup")))
    assert "interrupted" in failure.value.data_integrity["propagation_error"]
    watch.unhook.assert_called_once()
    created.unhook.assert_called_once()


def test_failed_conditional_probe_never_rewrites_active_record():
    types = Mock(PT_QUOTED_NAMES=1)
    env = dict(ti=types, re=__import__("re"), _IGNORED=__import__("re").compile(r"//.*"))
    types.parse_decls.return_value = 1
    for name in ("_active_source", "_records", "preserve_names"):
        _worker_function("callback_names.py", name, env)
    env["_RECORD"] = env["re"].compile(r"\b(?:struct|union)\b\s*([\w$:]+)?\s*\{")
    preserve = env["preserve_names"]
    assert preserve("#if 0\nstruct Existing { void (*Fn)(int wrong); };\n#endif\nstruct Real { int n; };", str) == []
    types.tinfo_t.assert_not_called()
    types.free_til.assert_called_once()
    assert not list(env["_records"]("struct { void (*Fn)(int wrong); } Old;"))
    assert list(env["_records"]("typedef struct { int a; } New;")) == [("New"," int a; ")]


def test_idat_status_four_before_log_tail(tmp_path):
    log = tmp_path / "idat.log"
    log.write_bytes(b"x" * 65526 + b"Database initialization failed with error 4" + b"\n" * 8000)
    assert database._status_four(log)
    log.write_bytes(b"Database initialization failed with error 40")
    assert not database._status_four(log)
    log.write_bytes(b"Failed to initialize IDA as library (error code 4)\nCheck ida.log!")
    assert database._status_four(log)
    log.write_bytes(b"Failed to initialize IDA as library (error code 40)")
    assert not database._status_four(log)
    token = b"initialization failed with error 4"
    log.write_bytes(token.rjust(65536, b"_"))
    assert database._status_four(log)
    log.write_bytes(log.read_bytes() + b"0")
    assert not database._status_four(log)


def test_warm_scope_never_publishes_deadline_prefix(monkeypatch):
    import sys
    from types import SimpleNamespace as Obj
    pkg = "ida_auto_mcp.ida_mcp"
    monkeypatch.setitem(sys.modules, "ida_loader", Mock())
    monkeypatch.setitem(sys.modules, pkg + ".api_core", Mock())
    funcs = Mock()
    funcs.get_func.side_effect = lambda ea: Obj(start_ea=ea)
    funcs.calc_func_size.return_value = 10
    funcs.get_func_qty.return_value = 2
    hx = Mock(DECOMP_NO_WAIT=1, DECOMP_NO_CACHE=2, DECOMP_GXREFS_NOUPD=4)
    monkeypatch.setitem(sys.modules, "ida_auto", Obj(auto_is_ok=lambda: True))
    env = dict(__package__=pkg, _warm_state={}, time=Obj(monotonic=lambda: 10), _page_revision=lambda: None,
               ida_funcs=funcs, compat=Obj(function_size=funcs.calc_func_size), hx=hx, operation_progress=Mock(), parse_address=int,
               idautils=Obj(FuncItems=lambda ea: [ea], XrefsTo=lambda ea: [],
                            DataRefsFrom=lambda ea: [], CodeRefsFrom=lambda ea, _: [2]))
    _worker_function("api_decomp_scan.py", "_neighbors", env)
    prime = _worker_function("api_decomp_scan.py", "_prime_selection", env)
    assert prime([1], 5, {}) == (0, False)
    assert prime([1], 11, {}) == (2, True)
    assert [c.args[0] for c in hx.decompile.call_args_list] == [1, 2]


def test_real_bound_metadata_hook_invalidates_both_cursors(monkeypatch):
    import sys
    from types import SimpleNamespace as Obj
    class Hooks:
        def hook(self):
            return True
    pkg = "ida_auto_mcp.ida_mcp"
    server_stub = Obj()
    states = dict(whole={"cursor": 400}, selection={"cursor": 4})
    monkeypatch.setitem(sys.modules, pkg + ".rpc", Obj(MCP_SERVER=server_stub))
    monkeypatch.setitem(sys.modules, pkg + ".api_decomp_scan", Obj(_warm_state=states))
    explicit = Mock(side_effect=lambda ea: ea == 0x1234)
    _worker_function("api_core.py", "_observe_cache_changes", dict(
        __package__=pkg, idaapi=Obj(IDB_Hooks=Hooks), ida_nalt=Obj(is_userti=explicit), reset_caches=Mock()))()
    hook = server_stub._metadata_watch
    hook.ti_changed(0x5678, b"", b"")
    assert len(states) == 2
    hook.ti_changed(0x1234, b"", b"")
    explicit.assert_called_with(0x1234)
    assert not states
    for event in ("byte_patched", "ending_undo", "ending_redo"):
        states["whole"] = {"cursor": 400}
        getattr(hook, event)()
        assert not states


def test_new_name_signatures_bind_storage_and_explicit_dependencies(monkeypatch):
    import hashlib
    import json
    import sys
    from types import SimpleNamespace as Obj
    pkg = "ida_auto_mcp.ida_mcp"
    monkeypatch.setitem(sys.modules, pkg + ".utils", Obj(local_id=lambda ea, v: v.slot))
    env = dict(__package__=pkg, hashlib=hashlib, json=json)
    hx = Obj(cot_obj=1, cot_num=2, cot_ptr=3, cot_idx=4, cot_memptr=5, cot_call=6)
    env.update(ida_hexrays=hx, _pack_snapshot=lambda value: value,
               _function_warnings=lambda cf: [], _referenced_layout=lambda typ, _: None)
    snapshot = _worker_function("api_analysis.py", "_snapshot_function", env)
    bind = _worker_function("api_reviews.py", "_name_bindings", env)
    sign = _worker_function("api_reviews.py", "_name_signature", env)
    def signature(typ, *, explicit=False, width=8, slot=2, name="v6", calls="c",
                  layout="l", refs="r", source="bytes", status="defect", warning="w", arg=False, global_type="void *"):
        var = Obj(slot=slot, name=name, type=lambda: typ, has_user_type=explicit, width=width, is_arg_var=False)
        param = Obj(slot=1, name="a1", type=lambda: "int", has_user_type=True, width=4, is_arg_var=True)
        param.defea = var.defea = 16
        cf = Obj(entry_ea=16, type="void ()", get_lvars=lambda: [param, var],
                 treeitems=[Obj(is_expr=lambda: True, cexpr=Obj(op=1, type="int", obj_ea=0x4000))])
        locals_, objects = [], {}
        snapshot(cf, {}, explicit_callees=True, review_locals=locals_, review_objects=objects)
        assert list(objects) == [0x4000]
        env.update(hx=Obj(cot_obj=1), ida_nalt=Obj(is_userti=lambda ea: True),
                   ida_name=Obj(get_ea_name=lambda ea: "g"), idc=Obj(get_type=lambda ea: global_type))
        state = [source, dict(locals=typ, calls=calls, layouts=layout, warnings=warning, prototype="sig")]
        row = dict(function="0x10", ea="0x12", rule="argument_name" if arg else "local_name",
                   status=status, subject="lvar 0" if arg else "lvar 1", evidence="a1: int" if arg else name + ": " + typ)
        parts = {"entity:0x10": typ, "entity:0x12": typ, "evidence": [row["evidence"], status], "references:0x10": refs}
        return sign(row, parts, {("bindings", 16): bind(locals_, objects, state)})
    for arg in (True, False):
        before = signature("void *", arg=arg)
        assert before and before == signature("__int64", arg=arg)
        for kw in [dict(explicit=True), dict(slot=3), dict(width=4), dict(name="new"), dict(calls="changed"),
                   dict(layout="changed"), dict(refs="changed"), dict(source="changed"),
                   dict(warning="changed"), dict(global_type="__int64"), dict(status="remnant")]:
            assert before != signature("void *", arg=arg, **kw)


def test_review_xrefs_copy_mutating_cursor_without_filtering():
    from types import SimpleNamespace as Obj
    rows = [(0, 1), (0, 1), (0, 21), (19, 3)]
    class Cursor:
        def first_to(self, ea, flags):
            assert flags == 0
            self.edges = iter(rows if ea == 12 else [])
            return self.next_to()
        def next_to(self):
            try:
                self.frm, self.type = next(self.edges)
                return True
            except StopIteration:
                return False
    edges = _worker_function("api_reviews.py", "_incoming_references", dict(ida_xref=Obj(xrefblk_t=Cursor)))
    assert list(edges(0)) == []
    assert list(edges(12)) == rows


def test_components_reuse_only_after_batch_binding():
    import hashlib
    import json
    from types import SimpleNamespace as Obj
    entity = Mock(side_effect=lambda ea, detailed, cache, legacy=False: str((ea, detailed, legacy)))
    refs = Mock(side_effect=lambda ea: [(ea+1, 3)])
    parts = _worker_function("api_reviews.py", "_components", dict(
        hashlib=hashlib, json=json, _entity=entity, _incoming_references=refs))
    row = dict(function="0x10", ea="0x13", status="review", rule="warning", evidence="a")
    batch = {"batch_components": {}}
    first = parts(row, [22], batch)
    second = parts(dict(row, evidence="b"), [23], batch)
    assert refs.call_count == 4 and entity.call_count == 8
    assert first == parts(row, [22], {})
    assert second == parts(dict(row, evidence="b"), [23], {})
    assert first["evidence"] != second["evidence"]
    assert parts(row, [22], batch, True) == parts(row, [22], {}, True)
    first.clear()
    assert parts(row, [22], batch) == parts(row, [22], {})


def test_unused_stack_input_requires_active_unique_unread_esp(monkeypatch):
    from types import SimpleNamespace as Obj
    import sys
    pkg = "ida_auto_mcp.ida_mcp"
    monkeypatch.setitem(sys.modules, pkg + ".utils", Obj(local_id=lambda entry, var: "esp-id"))
    hx = Obj(WARN_UNDEF_LVAR=42, cot_var=10, reg2mreg=lambda reg: reg*8)
    check = _worker_function("ctree_repairs.py", "_unused_stack_inputs", dict(__package__=pkg, h=hx))
    var = Obj(name="espLow", width=4, defea=16, is_arg_var=False, is_reg1=lambda: True, get_reg1=lambda: 32)
    cf = Obj(entry_ea=8, get_lvars=lambda: [var])
    warning = dict(id=42, site="0x10", text="variable 'espLow' is possibly undefined")
    records = {"0x10": dict(anchor="0x9", local="array", offset=0)}
    seen = {("stack_addresses", "0x10")}
    def evidence(active=seen, refs=()):
        return list(check(cf, [warning], records, active, refs))
    assert evidence()[0]["local_id"] == "esp-id"
    assert not evidence(set())
    assert not evidence(refs=[Obj(op=10, v=Obj(idx=0))])
    for key, value in (("width", 8), ("is_arg_var", True), ("defea", 18), ("get_reg1", lambda: 21)):
        with patch.object(var, key, value):
            assert not evidence()
    cf.get_lvars = lambda: [var, var]
    assert not evidence()


@pytest.mark.parametrize("modern", [True, False])
def test_workflow_entry_lookup_keeps_strict_entry_checks(modern):
    from types import SimpleNamespace as Obj
    funcs = Obj(get_func_qty=lambda: 3)
    def entry(ea):
        if ea not in (0, 4, 8):
            raise ValueError("not entry")
        return Obj(start_ea=ea)
    if modern:
        funcs.get_func_start = lambda ea: ea & ~3
        funcs.get_func_ea_by_num = lambda i: i * 4
    else:
        funcs.getn_func = lambda i: entry(i*4)
    entries = _worker_function("api_workflow.py", "_entries", dict(
        ida_funcs=funcs, ida_idaapi=Obj(BADADDR=2**64-1), IDAError=RuntimeError,
        api_recovery=Obj(_entry=entry), parse_address=int))
    assert entries(None, 1, 1) == ([4], 2)
    assert entries(["0", 8, 8], 0, 3) == ([0, 8, 8], None)
    with pytest.raises(RuntimeError, match="addrs"):
        entries(["1"], 0, 1)


def test_current_scan_supersedes_related_entity():
    bind = _worker_function("api_reviews.py", "_bind_ctree", {})
    cache = {(20, True, False): "old", ("diagnostic", 20): "old", ("bindings", 20): "old",
             ("variant", 20): "old", ("prior_arrays", 20): "reviews", (21, True, False): "other"}
    bind(cache, 20, "new")
    assert cache == {("cf", 20): "new", ("prior_arrays", 20): "reviews", (21, True, False): "other"}


def test_null_layout_only_ignored_for_pointer_literal_in_review(monkeypatch):
    import sys
    from types import SimpleNamespace as Obj
    pkg = "ida_auto_mcp.ida_mcp"
    monkeypatch.setitem(sys.modules, pkg + ".utils", Obj(local_id=lambda a, v: "id"))
    hx = Obj(cot_num=1, cot_cast=2, cot_call=3, cot_memptr=4, cot_ptr=5, cot_idx=6)
    env = dict(__package__=pkg, ida_hexrays=hx, _pack_snapshot=lambda value: value,
               _function_warnings=lambda cf: [], _referenced_layout=lambda typ, _: ("T", [typ.size]) if typ else None)
    snapshot = _worker_function("api_analysis.py", "_snapshot_function", env)
    def capture(op=1, value=0, size=4, local=False, review=True, access=None):
        pointer = Obj(is_ptr=lambda: True, size=size)
        item = Obj(is_expr=lambda: True, cexpr=Obj(op=op, type=pointer, numval=lambda: value))
        var = Obj(type=lambda: pointer, name="p", defea=10, has_user_type=True)
        items = [item]
        if access:
            items.append(Obj(is_expr=lambda: True, cexpr=Obj(op=access, x=item.cexpr, type=None)))
        cf = Obj(type="void ()", entry_ea=8, treeitems=items, get_lvars=lambda: [var] if local else [])
        sections = snapshot(cf, {}, explicit_callees=review)
        assert ("pseudocode" in sections) == (not review)
        assert {"prototype", "calls", "locals", "layouts", "warnings"} <= sections.keys()
        return sections["layouts"]
    assert capture() == {}
    assert capture(review=False) == capture(op=hx.cot_cast) == capture(value=1) == {"T": [4]}
    assert capture(local=True) == {"T": [4]}
    assert capture(local=True, size=16) == {"T": [16]}
    for op in (hx.cot_memptr, hx.cot_ptr, hx.cot_idx):
        assert capture(access=op, size=24) == {"T": [24]}


def test_null_literal_evidence_preserves_names_strings_and_comments():
    from types import SimpleNamespace
    import re
    text = _worker_function("api_decomp_scan.py", "_text", dict(
        re=re, compat=SimpleNamespace(pseudocode_text=lambda s: s)))
    def show(s):
        return text(SimpleNamespace(print1=lambda cf: s), None)
    expr = r'func("nullptr", nullptr, obj->nullptr, this_nullptr, A::nullptr, "x\"nullptr") /* nullptr */'
    assert show(expr) == expr.replace(", nullptr,", ", 0,")
    assert show("f(nullptr, " + "x" * 250) == show("f(0, " + "x" * 250)
    assert show("x // nullptr") == "x // nullptr"
    assert show("x?ptr:nullptr") == "x?ptr:0"
    assert show("obj-> nullptr + a:: nullptr") == "obj-> nullptr + a:: nullptr"
    assert show("f(&A::\x60vftable', nullptr, 'x')") == "f(&A::\x60vftable', 0, 'x')"


@pytest.mark.parametrize("stage", ["unhook", "protect", "get_tinfo", "hook"])
def test_secondary_guard_failure(stage):
    watch = Mock(flexible={}, before={16: (24, 123, "S", True, {})})
    created = Mock(idle=True, auto={16}, records=set())
    created.protect.return_value = 0
    data = Mock(get_item_size=Mock(return_value=4), get_item_head=Mock(return_value=16))
    nalt = Mock(get_tinfo=Mock(return_value=False))
    getattr(nalt if stage == "get_tinfo" else created, stage).side_effect = RuntimeError(stage)
    protect = _worker_function("data_guard.py", "protect_records", dict(
        _Records=lambda: watch, _Created=lambda: created, b=data, ti=Mock(), ida_nalt=nalt,
        ida_auto=Mock(peek_auto_queue=Mock(return_value=-1)), BADADDR=-1))
    fn = Mock(side_effect=TimeoutError("original"))
    if stage == "hook":
        with pytest.raises(RuntimeError, match="hook"):
            protect(fn)
        fn.assert_not_called()
    else:
        with pytest.raises(TimeoutError, match="original") as exc:
            protect(fn)
        report = exc.value.data_integrity
        assert not report["complete"] and stage in str(report["guard_errors"])
        assert report["mismatches"] == 1 and report["examples"][0]["addr"] == "0x10"
        result, = protect(lambda: [])
        assert result["partial"] and not result["ok"] and result["data_integrity"] == report
    assert watch.unhook.called


@pytest.mark.parametrize("name", ["set_type", "apply_annotations", "rename", "declare_type", "py_eval"])
def test_short_integrity_report(name):
    item = dict(ok=False, status="integrity_failed", partial=True, stdout="x"*3000,
                data_integrity=dict(complete=True, mismatches=1, affected=1, protected=0,
                                    examples=[dict(addr="0x10", declared=24, physical=4, restored=False)]))
    is_list = name in ("set_type", "declare_type")
    brief = server._write_summary(name, {"result": [item]} if is_list else item, 1, "cache")
    out = brief["result"][0] if is_list else brief
    assert out["cache_id"] == "cache" and out["partial"] and not out["ok"]
    assert item["data_integrity"] == out["data_integrity"] and "stdout" not in out


@pytest.mark.parametrize("unresolved", [0, 3])
def test_save_summary_distinguishes_compatible_layouts(unresolved):
    report = dict(complete=True, checked=512, mismatches=16, explained=16-unresolved, unresolved=unresolved,
                  categories=dict(split_array=16-unresolved, array_conflict=unresolved),
                  examples=[dict(addr="0x100", declared=16, physical=4,
                                 category="array_conflict" if unresolved else "split_array")])
    result = dict(ok=True, data_integrity=report)
    if unresolved:
        result["integrity_warning"] = "Review conflicts"
    short = server._write_summary("idb_save", result, 1, "cache")
    assert short["data_integrity"] == report
    assert short.get("integrity_warning") == result.get("integrity_warning")


def test_minimal_local_batch_preserves_undo_or_preview():
    rows = [dict(local_batch=True, ok=True, undo_token="shared") for _ in range(31)]
    applied, = server._write_summary("set_type", rows, 1, "cache")
    assert applied["local_batch"] and applied["undo_token"] == "shared"
    rows[-1]["undo_token"] = "other"
    mixed, = server._write_summary("set_type", rows, 1, "cache")
    assert "undo_token" not in mixed
    rows = [dict(local_batch=True, ok=True, preview=True, rolled_back=True, applied=False) for _ in range(31)]
    preview, = server._write_summary("set_type", rows, 1, "cache")
    assert preview["local_batch"] and preview["preview"] and preview["rolled_back"] and not preview["applied"]
    assert "undo_token" not in preview


def test_alignment_requires_the_saved_base():
    h = Mock(cot_band=1, cot_num=2, cot_asg=3, cot_add=4, cot_var=5, cit_expr=6)
    match = _worker_function("pointer_evidence.py", "_aligned_allocation", dict(h=h, _uncast=lambda x:x))
    store, expr = Mock(op=3), Mock()
    store.x.type.get_size.return_value = expr.y.type.get_size.return_value = 8
    expr.x.v.idx = 1
    expr.y.op, expr.y.y.op = 1,2
    expr.y.y.numval.return_value = -32
    add = expr.y.x
    add.op, add.y.op = 4,2
    add.y.numval.return_value = 39
    add.x.type.is_ptr.return_value = False
    add.x.type.get_size.return_value = add.type.get_size.return_value = store.y.type.get_size.return_value = 8
    add.x.op = store.y.op = 5
    add.x.v.idx = store.y.v.idx = 2
    found = [Mock(cexpr=expr), Mock(op=6, cexpr=store)], 0, [(store.x,-8)]
    assert match(found,8)
    base = add.x
    add.x = Mock(op=h.cot_cast, x=base)
    add.x.type.get_size.return_value = 4
    add.x.type.is_ptr.return_value = False
    assert not match(found,8)
    add.x = base
    store.y.v.idx = 1
    assert not match(found,8)
    store.y.v.idx = 2
    for mask, bias in ((-31,39),(-32,31),(0,7)):
        expr.y.y.numval.return_value, add.y.numval.return_value = mask,bias
        assert not match(found,8)


@pytest.mark.parametrize("dependency", [True,False])
@pytest.mark.parametrize("old_type", ["void *", "_QWORD[8]"])
@pytest.mark.parametrize("current", ["old","now"])
def test_legacy_scalar_review_requires_unambiguous_storage(dependency, old_type, current):
    from types import SimpleNamespace as Obj
    env = dict(_key=lambda r:"review", _extended=lambda *a:False,
               _components=lambda *a:{"entity:0x10":current}, _variation=lambda *a:None, hx=Obj(cot_obj=7))
    cls = _worker_function("api_reviews.py","ReviewFilter",env)
    review = cls.__new__(cls)
    row = dict(function="0x10",ea="0x10",subject="lvar 0",rule="local_name",status="candidate")
    review.records={"review":dict(components={"entity:0x10":"old"}, finding=row.copy(),related=[],note="")}
    review.include_reviewed = True
    review.strict_legacy = True
    obj=Obj(is_expr=lambda:True,cexpr=Obj(op=7, obj_ea=0x5080))
    review.cache={("cf",16): Obj(treeitems=[obj] if dependency else []),
                  ("variant",16):("old",{"other":"v1: " + old_type})}
    assert review.visible(row)
    assert row["review_state"] == ("reopened" if dependency else "reviewed")
    if dependency:
        assert row["requires_reconfirmation"] and row["unverified_dependencies"] == ["0x5080"]


def test_repaired_items_survive_compaction():
    report = dict(complete=True, mismatches=0, affected=42, protected=17, examples=[
        dict(addr="0x10", declared=24, physical=4, restored=True)])
    for name in ("set_type", "declare_type", "py_eval", "rename"):
        value = dict(ok=True, data_integrity=report, stdout="x"*1000)
        batch = name in ("set_type", "declare_type")
        result = server._write_summary(name, [value] if batch else value, 1, "cache")
        row = result[0] if batch else result
        assert row["cache_id"] == "cache" and row["data_integrity"] == report

@pytest.mark.parametrize("propagated,queued", [(False, True), (True, False), (True, True)])
def test_whole_prime_reconciles_insertions_without_redecompiling(monkeypatch, propagated, queued):
    import sys
    from types import SimpleNamespace as Obj

    class Hooks:
        def hook(self):
            return True

    pkg = "ida_auto_mcp.ida_mcp"
    server_stub = Obj()
    states = {}
    entries = [20, 40, 60]
    visits = []
    waiting = [True] if queued else []
    monkeypatch.setitem(sys.modules, pkg + ".rpc", Obj(MCP_SERVER=server_stub))
    monkeypatch.setitem(sys.modules, pkg + ".api_decomp_scan", Obj(_warm_state=states))
    monkeypatch.setitem(sys.modules, "ida_loader", Obj(get_path=lambda _: "test.i64", PATH_TYPE_IDB=1))
    observe = _worker_function("api_core.py", "_observe_cache_changes", dict(
        __package__=pkg, idaapi=Obj(IDB_Hooks=Hooks), ida_nalt=Obj(is_userti=lambda _: False), reset_caches=Mock()))
    monkeypatch.setitem(sys.modules, pkg + ".api_core", Obj(_observe_cache_changes=observe))

    def insert(ea):
        entries.append(ea)
        entries.sort()
        server_stub._metadata_watch.func_added(Obj(start_ea=ea))

    def decompile(ea, failure, flags):
        assert flags == 7
        visits.append(ea)
        if ea == 40 and 10 not in entries:
            if propagated:
                server_stub._metadata_watch.ti_changed(40)
            insert(10)
            if not queued:
                insert(30)
        return Mock()

    def wait():
        waiting.clear()
        insert(30)
        return True

    monkeypatch.setitem(sys.modules, "ida_auto", Obj(auto_is_ok=lambda: not waiting, auto_wait=wait))
    env = dict(__package__=pkg, _warm_state=states, time=Obj(monotonic=lambda: 0),
               ida_funcs=Obj(getn_func=lambda i: Obj(start_ea=entries[i]), get_func_qty=lambda: len(entries)),
               hx=Obj(DECOMP_NO_CACHE=2, DECOMP_NO_WAIT=1, DECOMP_GXREFS_NOUPD=4,
                      decompile=decompile), operation_progress=Mock())
    _worker_function("api_decomp_scan.py", "_prime_analysis", env)
    prime = _worker_function("api_decomp_scan.py", "_prime_whole", env)
    assert prime(10, {}) == (5, 5, True)
    repeated = [20] if propagated and queued else []
    expected = [20, 40, 10] + repeated + [30] + ([40] if propagated else []) + [60]
    if not queued:
        expected = [20, 40, 30, 10, 40, 60]
    assert bool(states["whole"].get("restarted")) == (propagated and queued)
    assert visits == expected
    assert prime(10, {}) == (5, 5, True) and visits == expected
    # An external edit must invalidate even an otherwise identical index.
    server_stub._metadata_watch.byte_patched()
    assert prime(10, {}) == (5, 5, True)
    assert visits[len(expected):] == entries
    insert(90)
    assert prime(10, {}) == (6, 6, True)
    assert visits[len(expected) + 5:] == entries

def test_page_guard_invalidates_on_native_view_edits(monkeypatch):
    import sys
    from types import SimpleNamespace as Obj

    class ViewHooks:
        def hook(self):
            return True

    pkg = "ida_auto_mcp.ida_mcp"
    metadata = Obj()
    worker = Obj(_metadata_watch=metadata, _scan_epoch=0)
    state = {}
    monkeypatch.setitem(sys.modules, pkg + ".rpc", Obj(MCP_SERVER=worker))
    monkeypatch.setitem(sys.modules, pkg + ".api_core", Obj(_observe_cache_changes=Mock()))
    monkeypatch.setitem(sys.modules, "ida_loader", Obj(get_path=lambda _: "test.i64", PATH_TYPE_IDB=1))
    monkeypatch.setitem(sys.modules, "ida_kernwin", Obj(is_idaq=lambda: True))
    env = dict(__package__=pkg, _warm_state=state, hx=Obj(Hexrays_Hooks=ViewHooks),
               ida_ida=Obj(inf_get_database_change_count=lambda: 0))
    revision = _worker_function("api_decomp_scan.py", "_page_revision", env)
    original = revision()
    views = metadata.views
    for event in ("lvar_name_changed", "lvar_type_changed", "lvar_cmt_changed",
                  "lvar_mapping_changed", "cmt_changed"):
        state["page"] = object()
        state["selection"] = {"covered": frozenset({1, 2})}
        getattr(views, event)()
        assert "page" not in state and "selection" not in state
        assert original == revision() and metadata.views is views
    worker._scan_epoch += 1
    assert revision() != original


def test_metadata_review_cache_is_local_to_selected_entry():
    from types import SimpleNamespace
    calls = []
    hx = SimpleNamespace(DECOMP_NO_CACHE=8, decompile=lambda *args: calls.append(args))
    get = _worker_function("api_reviews.py", "_review_ctree", {"hx": hx})
    get(10, {})
    progress = []
    cache = {("allow_cached_ctree", 10): True,
             "review_progress": lambda ea, **kw: progress.append((ea, kw["phase"]))}
    get(10, cache)
    get(20, cache)
    cache["cf", 10] = "scanned"
    assert get(10, cache) == "scanned"
    assert progress == [(10, "review_decompile"), (20, "review_decompile")]
    assert calls == [(10, None, 8), (10, None, 0), (20, None, 8)]


def test_split_avx_incomplete_or_read_modify_write_is_not_a_definition():
    from types import SimpleNamespace as O
    hx = O(cot_memref=1, cot_idx=2, cot_num=3, cot_ref=4, cot_cast=5, cot_ptr=6,
           cot_asg=7, mreg2reg=lambda reg, width: reg)
    ops = [O(type=1, reg=r, dtype=32) for r in (1, 2, 3)] + [O(type=0)]
    ua = O(insn_t=lambda: O(ops=ops, get_canon_mnem=lambda: "vpxor"),
           o_void=0, o_reg=1, decode_insn=lambda *a: 4, get_dtype_size=lambda d: d)
    env = dict(hx=hx, ida_ua=ua, BAD=-1, ida_ida=O(inf_get_procname=lambda: "metapc"),
               ida_bytes=O(get_item_head=lambda ea: 10))
    check = _worker_function("api_decomp_scan.py", "_split_vector_definition", env)
    var = O(width=32, defea=11, get_reg1=lambda: 1)
    member = O(op=1, index=2, type=O(is_array=lambda: True, get_size=lambda: 32),
               x=O(type=O(is_union=lambda: True)))
    ptr = O(op=6, index=4, type=O(get_size=lambda: 16))
    parents = {1: member, 2: O(op=5, index=3), 3: ptr, 4: O(op=7, x=ptr, ea=10)}
    uses = [O(index=1), O(index=5)]
    parents.update({5: O(**{**vars(member), "index": 6}),
                    6: O(op=2, index=7, y=O(op=3, numval=lambda: 2), type=O(get_size=lambda: 8)),
                    7: O(op=4, index=8), 8: O(op=5, index=9),
                    9: O(op=6, index=10, type=ptr.type), 10: O(op=7, x=O(index=10), ea=10)})
    assert check(var, 10, uses, parents) == "vpxor"
    assert check(var, 10, uses[:1], parents) is None
    parents[10].ea = 14
    assert check(var, 10, uses, parents) is None
    parents[10].ea = 10
    ops[1].reg = 1
    assert check(var, 10, uses, parents) is None
    ops[1].reg = 2
    parents[6].y.numval = lambda: 1
    assert check(var, 10, uses, parents) is None


def test_suffix_scan_scales_with_assigned_names():
    choose = _worker_function("api_modify.py", "_next_local_suffix", {})
    class Names(set):
        probes = 0

        def __contains__(self, value):
            self.probes += 1
            return super().__contains__(value)

    taken = Names(["entry", "entry_2", "entry_10"])
    hints = {}
    for i in range(3, 20001):
        if i != 10:
            name = choose("entry", taken, hints)
            assert name == f"entry_{i}"
            taken.add(name)
    assert taken.probes == 19999


def test_callsite_index_preserves_all_renderings_and_ignores_non_calls():
    from types import SimpleNamespace as O
    index = _worker_function("api_types.py", "_calls_by_site", {"ida_hexrays": O(cot_call=7)})
    items = [O(op=7, ea=42, cexpr="branch1"), O(op=6, ea=42),
             O(op=7, ea=43, cexpr="other"), O(op=7, ea=42, cexpr="branch2"),
             O(op=7, ea=44, cexpr="last")]
    assert index(O(treeitems=iter(items)), {42: 0, 44: 1}) == {42: ["branch1", "branch2"], 44: ["last"]}


@pytest.mark.parametrize("name", [None, "v24"])
def test_local_conflicts_survive_summary_when_they_fit(name):
    expected = dict(index=34, local_id="180001000:180001044:r72",
                    observed_type="unsigned __int64", observed_at="apply")
    if name:
        expected["observed_name"] = name
    rows = [dict(ok=True, name_after="var" * 100) for _ in range(34)]
    rows.append(dict(ok=False, error="Current local type differs from expected_type", **expected))
    for limit in (600, 3000):
        short = server._write_summary("set_type", rows, limit, "cache")
        assert short[0]["type_conflicts"] == [expected]
        assert short[0]["cache_id"] == "cache"
    tiny, = server._write_summary("set_type", rows, 1, "cache")
    assert tiny["failed_indices"] == [34] and "type_conflicts" not in tiny
    full = server._write_summary("set_type", rows, 100000, "cache")
    assert all(full[34][key] == value for key, value in expected.items())


def test_review_snapshot_compares_exact_bytes_and_respects_migration():
    import functools
    import json
    from types import SimpleNamespace

    calls = []
    data = {"current": b'{"a":{"note":"one"}}', "old": b'{"b":2}'}
    migrated = [True]

    def node(name):
        return SimpleNamespace(getblob=lambda *_: data[name], altval=lambda _: migrated[0])

    env = dict(functools=functools, ida_netnode=SimpleNamespace(netnode=node),
               _NODE="current", _PREVIOUS_NODE="old",
               json=SimpleNamespace(loads=lambda b: calls.append(b) or json.loads(b)))
    decode = _worker_function("api_reviews.py", "_decoded_reviews", env)
    read = _worker_function("api_reviews.py", "_records", env)
    snapshot = read()
    token = read(indexed=True)[1]["page_identity"]
    assert read(indexed=True)[1]["page_identity"] is token
    assert read(indexed=True)[1]["review_blob"] == data["current"]
    del snapshot["a"]
    assert read()["a"]["note"] == "one" and len(calls) == 1
    data["current"] = b'{"a":{"note":"two"}}'
    assert read()["a"]["note"] == "two" and len(calls) == 2
    assert read(indexed=True)[1]["page_identity"] is not token
    data["current"] = calls[0]
    assert read()["a"]["note"] == "one" and len(calls) == 3
    assert read(indexed=True)[1]["page_identity"] is not token
    migrated[0] = False
    assert read()["b"] == 2
    assert "review_blob" not in read(indexed=True)[1]
    data["old"] = b'{"b":3}'
    assert read()["b"] == 3
    migrated[0] = True
    assert "b" not in read()
    data["current"] = b"{bad"
    with pytest.raises(json.JSONDecodeError):
        read()
    data["current"] = b"{}" + b" " * (16 * 1024 * 1024)
    assert read() == {}
    assert read(indexed=True)[1]["review_blob"] is data["current"]
    assert decode.cache_info().currsize == 1 and decode.cache_info().misses == 4
    data["current"] = None
    assert read() == {"b": 3}


def test_review_snapshot_is_scoped_to_one_read_and_never_reuses_evidence():
    import pytest
    reads = []

    def read(*, indexed):
        reads.append(indexed)
        return {}, {}

    make = _worker_function("api_reviews.py", "ReviewFilter", {"_records": read})
    with pytest.raises(RuntimeError):
        with make.read_snapshot():
            first = make(False)
            first.cache["failed_ctrees"][7] = "failure"
            first.omitted = 2
            with make.read_snapshot():
                assert make(False).records is not first.records
            second = make(False)
            assert first.records is second.records
            assert not second.cache["failed_ctrees"] and second.omitted == 0
            raise RuntimeError("cancel")
    assert make(False).records is not first.records
    with make.read_snapshot():
        assert make(False).records is not first.records
    assert reads == [True] * 4


def test_review_filter_indexes_only_persisted_name_signatures():
    records = {
        "caller": dict(finding=dict(function="0x1", rule="warning"), related=[2]),
        "callee": dict(finding=dict(function="0x2", rule="argument_name"), name_signature="abc"),
        "legacy": dict(finding=dict(function="0x3", rule="local_name"), components={"x": "y"}),
    }
    make = _worker_function("api_reviews.py", "ReviewFilter", {"_records": lambda *, indexed: (records, {})})
    first = make(False)
    assert first.cache["name_entries"] == {2}
    assert first.cache["prior_arrays", 3] == [records["legacy"]]
    records.pop("callee")
    assert make(True).cache["name_entries"] == set()


def test_review_save_checks_exact_utf8_bytes_before_migration():
    import json
    from unittest.mock import Mock
    node = Mock()
    node.altval.side_effect = [0, 1]
    module = Mock()
    module.netnode.return_value = node
    save = _worker_function("api_reviews.py", "_save", dict(
        ida_netnode=module, _NODE="fixture", json=json, IDAError=ValueError))
    records = {"1": {"note": "Пример 🔎"}}
    payload = json.dumps(records, ensure_ascii=False, separators=(",", ":")).encode()
    node.getblob.return_value = payload[:-1]
    with pytest.raises(ValueError, match="readback"):
        save(records)
    node.altset.assert_not_called()
    node.getblob.return_value = payload
    save(records)
    node.setblob.assert_called_with(payload, 0, "R")
    node.altset.assert_called_once_with(0, 1)


def test_saved_local_index_preserves_duplicate_and_shared_definitions():
    from types import SimpleNamespace as NS
    index = _worker_function("api_types.py", "_saved_local_index", {})
    entries = [NS(ll=NS(defea=ea, slot=slot)) for ea, slot in
               [(0, 1), (12, 2), (0, 3), (0, 1), (2**64 - 1, 4)]]
    grouped = index(NS(lvvec=iter(entries)))
    assert [loc.slot for loc in grouped[0]] == [1, 3, 1]
    assert grouped[12] == [entries[1].ll]
    assert grouped[2**64 - 1] == [entries[-1].ll]
    assert index(NS(lvvec=[])) == {}


def test_register_binding_diagnostics():
    reason = _worker_function("api_types.py", "_binding_change_reason", {})
    slot = (4, "value", False, False, None)
    old = {"id": slot}
    for explicit in (True, False):
        before = {"id": (*slot, explicit)}
        after = {"id": (4, "v5", False, False, None, explicit)}
        message = reason(before, after)
        assert ("assign an explicit name" in message) == (not explicit)
        assert "id changed name" in message
    assert reason(old, None) == "ambiguous or unsupported location"
    assert reason(old, {}) == "missing id"
    assert reason({}, old) == "added id"
    assert reason(old, old) == "selected slots changed"
    assert reason(old, {"id": (8, "value", False, True, "size_t")}) == (
        "id changed width, split, explicit type"
    )
    assert len(reason(old, {"id": (4, "x" * 1000, False, False, None)})) < 100


@pytest.mark.parametrize("modern", [True, False])
def test_review_batch_reuses_exact_ranges_only_within_one_request(monkeypatch, modern):
    import hashlib
    import json
    import sys
    from types import SimpleNamespace as Obj
    pkg = "ida_auto_mcp.ida_mcp"
    monkeypatch.setitem(sys.modules, pkg + ".api_analysis", Obj(_snapshot_function=None))
    reads, lookups = [], []
    end, content = 24, "original"
    env = dict(__package__=pkg, hashlib=hashlib, json=json,
               ida_funcs=Obj(get_func=lambda ea: lookups.append(ea) or Obj(start_ea=16)),
               ida_name=Obj(get_ea_name=lambda _: "test"),
               idautils=Obj(Chunks=lambda _: [(16, end)]),
               ida_nalt=Obj(is_type_guessed_by_hexrays=lambda _: False),
               idc=Obj(get_type=lambda _: "int ()"),
               _range_digest=lambda a, b: reads.append((a, b)) or [a, b, content],
               _review_ctree=lambda *_: None)
    if modern:
        env["idc"].BADADDR = 2**64-1
        env["ida_funcs"] = Obj(get_func_start=lambda ea: lookups.append(ea) or 16)
    entity = _worker_function("api_reviews.py", "_entity", env)
    env["_records"] = lambda *, indexed: ({}, {})
    make = _worker_function("api_reviews.py", "ReviewFilter", env)

    def fresh():
        return make(False).cache

    cache = fresh()
    shallow = entity(17, False, cache)
    deep = entity(17, True, cache)
    assert deep != shallow and entity(18, True, cache) == deep
    assert reads == [(16, 24)] and lookups == [17, 18]
    assert entity(17, True, {}) == deep and entity(17, False, {}) == shallow
    content = "changed"
    assert entity(17, True, fresh()) != deep
    end = 25
    assert entity(17, True, cache, legacy=True) != deep
    assert reads[-1] == (16, 25)


def test_stack_tail_gap_reports_frame_and_local_width_before_writing():
    from types import SimpleNamespace as Obj
    hx = Mock()
    frame = Obj(iter_udt=lambda: iter([Obj(offset=48 * 8, size=8)]))
    env = dict(_overlap_ids=lambda *_: {}, ida_hexrays=hx,
               ida_funcs=Obj(get_func=lambda _: Obj(frsize=272)),
               ida_typeinf=Obj(tinfo_t=lambda: frame), ida_frame=Obj(get_func_frame=lambda *_: True))
    apply = _worker_function("api_types.py", "_apply_local_type", env)
    byte = Obj(is_integral=lambda: True, get_size=lambda: 1)
    def array(size):
        return Obj(is_array=lambda: True, get_array_element=lambda: byte, get_size=lambda: size)
    old = array(208)
    var = Obj(name="buffer", width=208, is_reg1=lambda: False, is_reg2=lambda: False,
              is_stk_var=lambda: True, is_arg_var=False, is_split_var=lambda: False,
              location=Obj(compare=lambda _: 0), defea=10, get_stkoff=lambda: 48, type=lambda: old)
    cf = Obj(get_lvars=lambda: [var], get_stkoff_delta=lambda: 0)
    with pytest.raises(ValueError, match=r"0x30.*208 bytes.*1 byte"):
        apply(10, dict(expected_type=str(old), stack_tail_gap=6), cf, var, array(202), resize_allowed=True)
    hx.modify_user_lvar_info.assert_not_called()


def test_mixed_register_plan_rejects_overlapping_and_split_stack_slots():
    from types import SimpleNamespace as Obj
    env = dict(idaapi=Obj(BADADDR=-1), local_id=lambda ea, v: v.name)
    env["_independent_locals"] = _worker_function("api_types.py", "_independent_locals", env)
    bind = _worker_function("api_types.py", "_register_batch_slots", env)

    def var(name, offset, stack=True):
        return Obj(name=name, defea=10, width=4, is_stk_var=lambda: stack, is_reg1=lambda: not stack,
                   get_reg1=lambda: offset, get_stkoff=lambda: offset, is_arg_var=False,
                   is_split_var=lambda: False, has_user_type=False, has_user_name=True)

    variables = [var("r1", 8, False), var("r2", 8, False), var("s", 16)]
    cf = Obj(get_lvars=lambda: variables)
    keys = {"r1", "s"}
    assert bind(10, cf, keys)[0].keys() == keys
    variables.append(var("other", 18))
    assert bind(10, cf, keys) == ({}, None)
    variables.pop()
    variables[-1].is_split_var = lambda: True
    assert bind(10, cf, keys) == ({}, None)


def test_review_callee_cache_is_per_snapshot_and_preserves_site_types(monkeypatch):
    import sys
    from types import SimpleNamespace as Obj

    monkeypatch.setitem(sys.modules, "fixture.utils", Obj(local_id=None))
    get_type = Mock(side_effect={0: "known", 8: "inferred", 16: None}.get)
    guessed = Mock(side_effect=lambda ea: ea == 8)
    hx = Obj(cot_obj=1, cot_num=2, cot_ptr=3, cot_idx=4, cot_memptr=5, cot_call=6)
    env = dict(__package__="fixture", ida_hexrays=hx, idc=Obj(get_type=get_type),
               ida_nalt=Obj(is_type_guessed_by_hexrays=guessed), _pack_snapshot=lambda value: value,
               _function_warnings=lambda cf: [], _referenced_layout=lambda typ, _: None)
    snapshot = _worker_function("api_analysis.py", "_snapshot_function", env)
    sites = []
    for i, ea in enumerate([0, 8, 16, 0, 8, 16, None]):
        target = Obj(op=hx.cot_obj if ea is not None else hx.cot_ptr, obj_ea=ea, type=f"site{i}")
        sites.append(Obj(is_expr=lambda: True, cexpr=Obj(op=hx.cot_call, x=target, ea=32, type="int")))
    cf = Obj(type="void ()", treeitems=sites, get_lvars=lambda: [])
    for explicit, inferred in [(True, None), (False, "inferred")]:
        calls = snapshot(cf, {}, explicit_callees=explicit)["calls"]
        expected = ["known", inferred, None] * 2 + [None]
        assert calls == {"0x20": [[f"site{i}", value] for i, value in enumerate(expected)]}
        assert get_type.call_count == 3 and guessed.call_count == (2 if explicit else 0)
        get_type.reset_mock()
        guessed.reset_mock()


def test_review_single_pass_preserves_order_duplicate_slots_and_diagnostics(monkeypatch):
    import hashlib
    import json
    import sys
    from types import SimpleNamespace as Obj
    from unittest.mock import Mock
    pkg = "ida_auto_mcp.ida_mcp"
    local_id = Mock(return_value="same")
    monkeypatch.setitem(sys.modules, pkg + ".utils", Obj(local_id=local_id))
    hx = Obj(cot_obj=1, cot_num=2, cot_ptr=3, cot_idx=4, cot_memptr=5, cot_call=6)
    env = dict(__package__=pkg, ida_hexrays=hx, hashlib=hashlib, json=json,
               _pack_snapshot=lambda value: value, _function_warnings=lambda cf: [],
               _referenced_layout=lambda typ, _: None)
    snapshot = _worker_function("api_analysis.py", "_snapshot_function", env)
    diagnostic = _worker_function("api_reviews.py", "_review_diagnostic", env)
    a = Obj(name="arg", type=Mock(return_value="int"), defea=10, has_user_type=True, width=4, is_arg_var=True)
    b = Obj(name="", type=Mock(return_value="char"), defea=11, has_user_type=False, width=1, is_arg_var=False)
    obj = Obj(is_expr=Mock(return_value=True), cexpr=Obj(op=1, obj_ea=32, type="int"))
    cf = Obj(type="void ()", entry_ea=8, treeitems=[obj, obj], get_lvars=Mock(return_value=[a, b]))
    rows, objects = [], {}
    sections = snapshot(cf, {}, explicit_callees=True, review_locals=rows, review_objects=objects)
    assert rows == [("same", "arg", "int", True, 4, True), ("same", "", "char", False, 1, False)]
    assert list(objects) == [32]
    assert [v["definition"] for v in sections["locals"]["same"]] == ["0xa", "0xb"]
    def digest(value):
        return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()[:24]
    assert diagnostic(rows, ["state"]) == {
        "explicit": digest([["state"], [("same", "", ""), ("same", "arg", "int")]]),
        "inferred": digest([("same", "char")])}
    assert local_id.call_count == obj.is_expr.call_count == 2
    for func in (cf.get_lvars, a.type, b.type):
        func.assert_called_once_with()


def test_truncated_global_preview_keeps_size_decision_at_tiny_limits():
    row = dict(ok=True, applied=False, addr="0x1000", physical_size=68, declared_size=None,
               requested_size=68, expected_size=64, size_matches=False, can_apply=False,
               warning="size mismatch", items=[{"comments": ["x" * 2048]}], next_offset=1024)
    for limit in (1, 512):
        out, = server._write_summary("set_type", {"result": [row]}, limit, "cache")["result"]
        assert out["truncated"] and out["cache_id"] == "cache"
        assert "items" not in out
        for key in ("applied", "physical_size", "declared_size", "requested_size", "expected_size",
                    "size_matches", "can_apply", "warning", "next_offset"):
            assert out[key] == row[key]
    mixed, = server._write_summary("set_type", [dict(ok=True, applied=True), row], 1, "cache")
    assert "applied" not in mixed and mixed["global_previews"] == 1
    assert mixed["size_mismatch_indices"] == [1] and mixed["size_mismatches"] == 1
    batch, = server._write_summary("set_type", [row] * 25, 1, "cache")
    assert batch["applied"] is False and batch["size_mismatches"] == 25
    assert batch["size_mismatch_indices"] == list(range(20))
    stale = dict(row, type_matches=False, size_matches=True, current_type="Row *", requested_type="Other *")
    combined, = server._write_summary("set_type", [row, stale, dict(row, type_matches=False)], 1, "cache")
    assert combined["size_mismatch_indices"] == [0, 2] and combined["size_mismatches"] == 2
    assert combined["type_mismatch_indices"] == [1, 2] and combined["type_mismatches"] == 2


@pytest.mark.parametrize("failure", ["missing", "reverse", "conflict", "unmapped"])
def test_structure_guard_does_not_trust_dref_write(failure):
    refs = {32: (1, False)}
    xr = Mock(XREF_USER=32, XREF_DATA=2)
    xr.xrefblk_t.return_value.first_to.return_value = False
    xr.add_dref.return_value = True
    outgoing = Mock(side_effect=[{32: (2, True)} if failure == "conflict" else {},
                                 {} if failure == "missing" else refs])
    restore = _worker_function("data_guard.py", "_restore_refs", dict(
        xr=xr, _outgoing=outgoing, b=Mock(is_mapped=Mock(return_value=failure != "unmapped"))))
    with pytest.raises(RuntimeError, match={"missing": "Missing outgoing", "reverse": "Missing reverse",
                                           "conflict": "Conflicting", "unmapped": "no longer mapped"}[failure]):
        restore(16, refs)
    if failure in ("conflict", "unmapped"):
        xr.add_dref.assert_not_called()


@pytest.mark.parametrize("event", ["stable", "revision", "unmonitored", "failed", "busy",
                                   "partial", "new_neighbor", "during", "excluded"])
def test_subset_reuses_only_complete_monitored_neighborhoods(monkeypatch, event):
    import sys
    from types import SimpleNamespace as Obj

    pkg = "ida_auto_mcp.ida_mcp"
    monkeypatch.setitem(sys.modules, "ida_loader", Obj(get_path=lambda _: "test.i64", PATH_TYPE_IDB=1))
    monkeypatch.setitem(sys.modules, pkg + ".api_core", Mock())
    monkeypatch.setitem(sys.modules, "ida_auto", Obj(auto_is_ok=lambda: event != "busy"))
    rev = [None if event == "unmonitored" else 1]
    visits = []
    def visit(ea, *args):
        visits.append(ea)
        if event == "during":
            rev[0] += 1
        return None if event == "failed" and ea == 1 else Mock()
    hx = Obj(DECOMP_NO_WAIT=1, DECOMP_NO_CACHE=2, DECOMP_GXREFS_NOUPD=4, decompile=visit)
    funcs = Obj(get_func=lambda ea: Obj(start_ea=ea), get_func_qty=lambda: 10)
    env = dict(__package__=pkg, _warm_state={}, time=Obj(monotonic=lambda: len(visits)),
               _page_revision=lambda: rev[0], ida_funcs=funcs, hx=hx,
               operation_progress=Mock(), parse_address=int,
               _neighbors=lambda entries, *_: sorted(entries | ({3} if event == "new_neighbor"
                                                                  and len(entries) == 1 else set())))
    prime = _worker_function("api_decomp_scan.py", "_prime_selection", env)
    partial = event == "partial"
    assert prime([1, 2], 1 if partial else 10, {}) == ((1, False) if partial else (2, True))
    if event == "revision":
        rev[0] += 1
    visits.clear()
    assert prime([1], 10, {9: "old"} if event == "excluded" else {}) == (
        2 if event == "new_neighbor" else 1, True)
    assert visits == ([] if event == "stable" else [1, 3] if event == "new_neighbor" else [1])


@pytest.mark.parametrize("event", ["stable", "resume", "edited", "interrupted_edit", "resume_failed",
                                   "busy", "unmonitored", "failed", "exception", "during"])
def test_repeat_selection_checks_revision_and_completion(monkeypatch, event):
    import sys
    from types import SimpleNamespace as Obj

    pkg = "ida_auto_mcp.ida_mcp"
    monkeypatch.setitem(sys.modules, "ida_loader", Obj(get_path=lambda _: "test.i64", PATH_TYPE_IDB=1))
    monkeypatch.setitem(sys.modules, pkg + ".api_core", Mock())
    monkeypatch.setitem(sys.modules, "ida_auto", Obj(auto_is_ok=lambda: event != "busy"))
    revision = [None if event == "unmonitored" else 1]
    calls = []
    neighbors = [1, 2]

    def decompile(ea, *args):
        calls.append(ea)
        if ea == 1 and len(calls) == 1:
            if event == "during":
                revision[0] += 1
            if event in ("failed", "resume_failed"):
                return None
            if event == "exception":
                raise ValueError
        return Mock()

    hx = Obj(DECOMP_NO_WAIT=1, DECOMP_NO_CACHE=2, DECOMP_GXREFS_NOUPD=4,
             DecompilationFailure=ValueError, decompile=decompile)
    env = dict(__package__=pkg, _warm_state={}, time=Obj(monotonic=lambda: len(calls)),
               _page_revision=lambda: revision[0], hx=hx,
               ida_funcs=Obj(get_func=lambda ea: Obj(start_ea=ea), get_func_qty=lambda: 3),
               operation_progress=Mock(), parse_address=int, _neighbors=lambda *_: neighbors.copy())
    prime = _worker_function("api_decomp_scan.py", "_prime_selection", env)
    partial = event in ("resume", "interrupted_edit", "resume_failed")
    assert prime([1], 1 if partial else 10, {}) == ((1, False) if partial else (2, True))
    if event in ("edited", "interrupted_edit"):
        revision[0] += 1
        neighbors[1] = 3
    boundary = len(calls)
    assert prime([1], 10, {}) == (2, True)
    assert calls[boundary:] == {"stable": [], "resume": [2], "resume_failed": [2]}.get(event, neighbors)
    if event == "resume_failed":
        assert prime([1], 10, {}) == (2, True)
        assert calls == [1, 2, 1, 2]


def test_review_blocks_match_full_serialization_after_edits_and_undo():
    import functools
    import json
    from types import SimpleNamespace
    from unittest.mock import Mock

    node = Mock()
    node.altval.return_value = 1
    state = [None]
    node.getblob.side_effect = lambda *_: state[0]
    def write(payload, *_):
        state[0] = payload
        return True

    node.setblob.side_effect = write
    env = dict(functools=functools, ida_netnode=SimpleNamespace(netnode=lambda *_: node),
               _NODE="current", _PREVIOUS_NODE="old", json=json, IDAError=ValueError)
    decode, read, _, save = [_worker_function("api_reviews.py", name, env)
                             for name in ("_decoded_reviews", "_records", "_save", "_save_batch")]

    def check(records):
        previous = read(indexed=True)[1].get("page_identity")
        expected = json.dumps(records, ensure_ascii=False, separators=(",", ":")).encode()
        save(records)
        assert expected == state[0] and read() == json.loads(expected)
        assert all(block.obj is state[0] for _, block in decode.saved[2])
        assert read(indexed=True)[1]["review_blob"] is state[0]
        assert read(indexed=True)[1]["page_identity"] is not previous

    # Exercise both thresholds and deletion back to a single JSON write.
    small = {str(i): {"note": str(i)} for i in range(63)}
    save(small)
    assert read() == small
    small["63"] = {"note": "64"}
    check(small)
    assert [len(keys) for keys, _ in decode.saved[2]] == [32, 32]
    small = read()
    small["33"] = {"note": "edit", "related": (2, 3)}
    with patch.object(json, "dumps", wraps=json.dumps) as dumps:
        save(small, replaced={"33"})
        assert dumps.call_count == 1 and len(dumps.call_args.args[0]) == 32
    assert read()["33"]["related"] == [2, 3]
    small = read()
    small.update({str(i): {"note": str(i)} for i in range(64, 511)})
    check(small)
    small = read()
    small["511"] = {"note": "512"}
    check(small)
    small = read()
    del small["511"]
    save(small, replaced=set())
    assert read() == small
    small = dict(list(read().items())[:63])
    save(small, replaced=set())
    assert read() == small and decode.saved is None

    source = {str(i): {"note": "Пример 🔎", "shape": (i, None)} for i in range(769)}
    check(source)
    original = state[0]
    source["0"]["note"] = "mutated input"
    assert read()["0"]["note"] == "Пример 🔎"
    # A warm write may reuse both neighbors of a changed block. The saved
    # snapshot must detach the outer mapping and the new nested input.
    modified = read()
    modified["240"] = {"note": "☀", "related": [1, 2]}
    expected_patch = json.dumps(modified, ensure_ascii=False, separators=(",", ":")).encode()
    save(modified, replaced={"240"})
    modified["240"]["related"].append(3)
    modified.clear()
    assert state[0] == expected_patch
    assert read() == json.loads(expected_patch)
    for i in (0, 127, 128, 511, 768, 769):
        data = read()
        data[str(i)] = {"note": f"changed {i}", "related": [0x1000+i]}
        check(data)
    data = read()
    for i in [3, *range(128, 256), 765]:
        del data[str(i)]
    expected = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode()
    with patch.object(json, "dumps", wraps=json.dumps) as dumps:
        save(data, replaced=set())
        assert dumps.call_count == 2
    assert state[0] == expected and read() == json.loads(expected)
    assert all(block.obj is state[0] for _, block in decode.saved[2])
    # After a deletion, preserve boundaries on the next mixed update too.
    data = read()
    data["300"] = {"note": "изменено", "shape": (1, 2)}
    data["added"] = {"note": "добавлено"}
    expected = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode()
    with patch.object(json, "dumps", wraps=json.dumps) as dumps:
        save(data, replaced={"300", "added"})
        assert dumps.call_count == 2
    assert state[0] == expected and read() == json.loads(expected)
    assert all(block.obj is state[0] for _, block in decode.saved[2])
    data = read()
    del data["120"]
    check(data)
    data = read()
    data["4"] = data.pop("4")
    check(data)
    state[0] = original
    assert read() == json.loads(original)
    assert decode.saved is None
    # Cold IDB load with one changed record. Only its block needs normalizing.
    data = read()
    data["256"] = {"note": "Новое", "shape": (1, 2), "related": [42]}
    expected = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode()
    with patch.object(json, "loads", wraps=json.loads) as loads:
        save(data, replaced={"256"})
        assert loads.call_count == 1
        assert list(json.JSONDecoder().decode(loads.call_args.args[0].decode())) == [str(i) for i in range(256, 384)]
    data["256"]["related"].clear()
    assert state[0] == expected and read() == json.loads(expected)
    state[0] = original
    check(read())
    snapshot = decode.saved
    node.setblob.side_effect = lambda *_: True
    with pytest.raises(ValueError, match="readback"):
        save(dict(read(), unexpected={"note": "never saved"}))
    assert decode.saved is snapshot and read() == json.loads(original)
    node.setblob.side_effect = KeyboardInterrupt
    with pytest.raises(KeyboardInterrupt):
        save(dict(read(), interrupted={}))
    assert decode.saved is snapshot and read() == json.loads(original)


def test_review_scope_preserves_legacy_empty_fields_and_order():
    scope = _worker_function("api_reviews.py", "_scope", {})
    fields = ("function", "rule", "ea", "global_ea", "subject")
    assert scope({}) == (None,) * 5
    for value in (None, "", 0, False, "0x0", "subject"):
        for field in fields:
            row = dict(zip(fields, fields))
            row[field] = value
            assert scope(row) == tuple(row.get(k) or None for k in fields)


def test_reconfirm_shared_evidence_indexes_each_scope_once():
    env = {}
    for name in ("_scope", "_extension_suffix", "_extended", "_review_matches", "_saved_matches"):
        _worker_function("api_reviews.py", name, env)
    env["_scope"] = Mock(wraps=env["_scope"])
    match = env["_saved_matches"]
    site, indexes = (16, 32, "global_name"), {}
    rows = [dict(function="0x10", ea="0x20", rule="global_name", evidence="shared",
                 global_ea=hex(i)) for i in range(100)]
    duplicate = rows[0].copy()
    alternate = [dict(row, evidence="other") for row in rows]
    candidates = rows + [duplicate] + alternate
    for i, row in enumerate(rows):
        assert match(candidates, row, site, indexes) == ([row, duplicate] if i == 0 else [row])
    assert env["_scope"].call_count == len(rows) * 2 + 1
    assert match(candidates, alternate[0], site, indexes) == [alternate[0]]
    assert match(candidates, dict(rows[0], evidence=""), site, indexes) == [
        rows[0], duplicate, alternate[0]]
    assert match(candidates, dict(rows[0], global_ea="0xffff"), site, indexes) == []


def test_saved_review_links_are_numeric_before_reconfirmation():
    links = _worker_function("api_reviews.py", "_saved_links", {"IDAError": ValueError})
    assert links({"related": [0, 0x180123456]}) == [0, 0x180123456]
    for malformed in (["renamed"], ["0x10"], [True], [None], 42, {}):
        with pytest.raises(ValueError, match="Invalid saved review addresses"):
            links({"related": malformed})


def test_failed_inspection_cannot_be_mistaken_for_stale_evidence(monkeypatch):
    import sys
    from types import SimpleNamespace as NS

    error = "failure" * 100
    row = dict(ea="0x10", rule="decompile_failed", evidence=error)
    inspection = NS(cf=None, rows={1: row}, inspect=Mock(return_value=error))
    scan = NS(Inspection=lambda *args: inspection, RULES={"warning", "ida_problem", "decompile_failed"},
              DATA_AUDIT=set(), _code_spans=None, _global_row=None, _unnamed_global=None,
              _data_audit_rows=None, _hidden_rows=None)
    monkeypatch.setitem(sys.modules, "fixture.api_decomp_scan", scan)
    env = dict(__package__="fixture", _key=lambda r: r["rule"], IDAError=ValueError,
               parse_address=lambda v: int(v, 16), ida_funcs=NS(get_func=lambda ea: NS(start_ea=ea)))
    for name in ("_review_matches", "_record_many"):
        _worker_function("api_reviews.py", name, env)
    run = env["_record_many"]
    items = [dict(ea="0x10", rule=r, note="note") for r in ("warning", "ida_problem")]
    with pytest.raises(ValueError, match="Decompilation failed at 0x10.*Nothing saved"):
        run(items, {})
    result = run(items, {}, persist=False, partial=True, verify_only=True, summary_only=True)
    assert result == [dict(index=i, status="decompile_failed") for i in range(2)]
    detail = run(items, {}, persist=False, partial=True)
    assert detail[0]["error"] == error[:240] and detail[1]["function"] == "0x10"
    assert run([dict(row, note="note")], {}, persist=False)[0]["review_id"] == "decompile_failed"
    assert inspection.inspect.call_count == 4


def test_scan_cannot_hide_a_matching_incomplete_dependency():
    row = dict(function="0x10", ea="0x15", rule="ida_problem", status="review")
    parts = {"entity:0x23": "unavailable"}
    record = dict(finding=row, note="note", related=[0x23], components=parts)
    env = dict(_records=lambda **kw: ({"id": record}, {}), _key=lambda r: "id",
               _extended=lambda *args: False, _components=lambda *args: parts)
    for name in ("_bind_ctree", "_failed_owner", "ReviewFilter"):
        _worker_function("api_reviews.py", name, env)
    review = env["ReviewFilter"](False)
    review.cache["batch_owners"].update({16: (16, True), 21: (16, True), 35: (32, True)})
    review.cache["failed_ctrees"][32] = "unavailable"
    for _ in range(2):
        test = row.copy()
        assert review.visible(test)
        assert test["review_state"] == "unverified" and test["failed_function"] == "0x20"
        assert "changed_components" not in test
    assert review.review_errors == {"0x20": "unavailable"} and review.omitted == 0
    env["_bind_ctree"](review.cache, 32, object())
    assert not review.cache["failed_ctrees"]
    assert not review.visible(row.copy()) and review.omitted == 1
    assert len(review.review_errors) == 1


def test_failed_related_ctree_preserves_old_ids_and_independent_rows(monkeypatch):
    import sys
    from types import SimpleNamespace as NS

    def components(row, related, cache):
        ea = int(row["ea"], 16)
        cache["batch_owners"][ea] = (ea, False)
        if related:
            cache["batch_owners"][0x23] = (0x20, True)
            cache["failed_ctrees"][0x20] = "unavailable"
        return {"entity": "fixture"}

    data = {n: dict(ea=hex(n), rule="fixture", evidence="test") for n in (1, 2, 3)}
    scan = NS(Inspection=None, RULES=set(), DATA_AUDIT={"fixture"}, _code_spans=None,
              _global_row=None, _unnamed_global=None, _hidden_rows=None,
              _data_audit_rows=lambda ea, rules: [data[ea].copy()])
    monkeypatch.setitem(sys.modules, "fixture.api_decomp_scan", scan)
    monkeypatch.setitem(sys.modules, "fixture.rpc", NS(MCP_SERVER=NS(version="test")))
    writes = Mock()
    env = dict(__package__="fixture", _save_batch=writes, _components=components,
               _name_signature=lambda *_: None, _key=lambda row: row["ea"], IDAError=ValueError,
               parse_address=lambda value: int(value, 16), ida_bytes=NS(is_mapped=lambda ea: True))
    for name in ("_review_matches", "_scope", "_saved_matches", "_saved_links", "_failed_owner", "_record_many"):
        _worker_function("api_reviews.py", name, env)
    items = [dict(row, note="note", related_addrs=[] if n == 2 else ["0x23"]) for n, row in data.items()]
    run = env["_record_many"]
    records = {"old1": {}, "old2": {}, "old3": {}}
    with pytest.raises(ValueError, match="Decompilation failed at 0x20"):
        run(items, records)
    writes.assert_not_called()
    report = run(items, records, partial=True, reconfirm_ids=["old1", "old2", "old3"])
    assert report[0]["failed_function"] == report[2]["failed_function"] == "0x20"
    assert report[1]["review_id"] == "0x2"
    assert set(records) == {"old1", "0x2", "old3"}
    writes.assert_called_once()


def test_review_extension_validates_prior_dependencies_before_writing(monkeypatch):
    import sys
    from types import SimpleNamespace as NS
    data = {n: dict(ea=hex(n), rule="fixture", evidence="test") for n in (1, 2)}
    scan = NS(Inspection=None, RULES=set(), DATA_AUDIT={"fixture"}, _code_spans=None,
              _global_row=None, _unnamed_global=None, _hidden_rows=None,
              _data_audit_rows=lambda ea, rules: [data[ea].copy()])
    monkeypatch.setitem(sys.modules, "fixture.api_decomp_scan", scan)
    monkeypatch.setitem(sys.modules, "fixture.rpc", NS(MCP_SERVER=NS(version="test")))
    writes = Mock()
    env = dict(__package__="fixture", _save_batch=writes, _components=lambda r, links, cache: list(links),
               _name_signature=lambda *_: None, _key=lambda row: row["ea"], IDAError=ValueError,
               parse_address=lambda value: int(value, 16), ida_bytes=NS(is_mapped=lambda ea: True),
               ida_netnode=NS(netnode=lambda _: NS(altval=lambda _: 1)), _NODE="node")
    for name in ("_review_matches", "_saved_links", "_record_many"):
        _worker_function("api_reviews.py", name, env)
    items = [dict(row, note="original", related_addrs=["0x4"]) for row in data.values()]
    records = {row["ea"]: dict(finding=row, note="original", related=[4], components=[4])
               for row in data.values()}
    run = env["_record_many"]
    records["0x2"]["components"] = []
    with pytest.raises(ValueError, match="dependencies changed"):
        run(items, records, extend_related_addrs=["0x3"])
    assert records["0x1"]["related"] == [4]
    writes.assert_not_called()
    records["0x2"]["components"] = [4]
    run(items, records, extend_related_addrs=["0x3", "0x4", "0x3"])
    assert all(r["related"] == r["components"] == [3, 4] for r in records.values())
    for item in items:
        item["related_addrs"] = ["0x3", "0x4"]
    run(items, records, extend_related_addrs=["0x3"])
    writes.assert_called_once()


    writes.reset_mock()
    for bad in ({"0x5": [0]}, {"0x5": [0, True]}, {"0x5": [0, 0]}, {"0x5": [0, 2]},
                {"0x5": [-1, 0]}, {"0x5": "01"}, {"0x5": []}):
        with pytest.raises(ValueError):
            run(items, records, extend_related_addrs=bad)
    links = {"0x5": [1], "0x6": [0], "0x7": [1, 0]}
    records["0x2"]["components"] = []
    with pytest.raises(ValueError, match="dependencies changed"):
        run(items, records, extend_related_addrs=links)
    assert records["0x1"]["related"] == [3, 4]
    writes.assert_not_called()
    records["0x2"]["components"] = [3, 4]
    run(items, records, extend_related_addrs=links)
    assert records["0x1"]["related"] == [3, 4, 6, 7]
    assert records["0x2"]["related"] == [3, 4, 5, 7]
    writes.assert_called_once()


def test_mixed_retry_rebuilds_all_fingerprints_and_reuses_equal_records(monkeypatch):
    import sys
    from types import SimpleNamespace as NS

    data = {n: dict(ea=hex(n), rule="fixture", evidence="test") for n in (1, 2, 3)}
    scan = NS(Inspection=None, RULES=set(), DATA_AUDIT={"fixture"}, _code_spans=None,
              _global_row=None, _unnamed_global=None, _hidden_rows=None,
              _data_audit_rows=lambda ea, rules: [data[ea].copy()])
    monkeypatch.setitem(sys.modules, "fixture.api_decomp_scan", scan)
    monkeypatch.setitem(sys.modules, "fixture.rpc", NS(MCP_SERVER=NS(version="test")))
    writes = Mock()
    components = Mock(side_effect=lambda row, *_: {"state": row["ea"]})
    env = dict(__package__="fixture", _save_batch=writes, _components=components,
               _name_signature=lambda *_: None, _key=lambda row: row["ea"],
               parse_address=lambda value: int(value, 16))
    for name in ("_review_matches", "_saved_links", "_record_many"):
        _worker_function("api_reviews.py", name, env)
    items = [dict(row, note="original") for row in data.values()]
    records = {}
    run = env["_record_many"]
    run(items, records)
    old = records.copy()
    items[0]["note"] = "edited"
    components.side_effect = lambda row, *_: {"state": "new" if row["ea"] == "0x3" else row["ea"]}
    compact = run(items, records, compact_success=True)
    assert compact == [{"review_id": hex(i)} for i in (1, 2, 3)]
    assert components.call_count == 6 and writes.call_count == 2
    assert records["0x2"] is old["0x2"]
    assert records["0x1"]["note"] == "edited"
    assert records["0x3"]["components"]["state"] == "new"
    assert writes.call_args.kwargs["replaced"] == {"0x1", "0x3"}
    # A verification run must not mutate even its in-memory record map.
    import copy
    saved = copy.deepcopy(old)
    env["_name_signature"] = lambda row, *_: "changed" if row["ea"] == "0x2" else None
    checked = run(items, old, verify_only=True, persist=False, summary_only=True, partial=True)
    assert checked == [dict(index=0, status="changed_record"), dict(index=1, status="changed_bindings"),
                       dict(index=2, status="changed_components")]
    assert old == saved and writes.call_count == 2
    changes = {}
    assert checked == run(items, old, verify_only=True, persist=False, summary_only=True,
                          partial=True, component_changes=changes)
    assert changes == {"state": [2]} and old == saved and writes.call_count == 2
    data[2]["evidence"] = "different"
    checked = run(items, old, verify_only=True, persist=False, summary_only=True, partial=True)
    assert checked[1] == dict(index=1, status="stale")
    assert old == saved and writes.call_count == 2


@pytest.mark.parametrize("event", ["alternate", "joint", "evict", "refresh", "subset_refresh", "edited", "failed", "partial",
                                   "busy", "unmonitored", "excluded", "detached"])
def test_alternating_prime_scopes_never_union_or_cross_revisions(monkeypatch, event):
    import sys
    from types import SimpleNamespace as Obj

    pkg = "ida_auto_mcp.ida_mcp"
    monkeypatch.setitem(sys.modules, "ida_loader", Obj(get_path=lambda _: "test.i64", PATH_TYPE_IDB=1))
    monkeypatch.setitem(sys.modules, pkg + ".api_core", Mock())
    auto = Obj(auto_is_ok=lambda: True)
    monkeypatch.setitem(sys.modules, "ida_auto", auto)
    visits, revision, state = [], [1], {}

    def visit(ea, *args):
        visits.append(ea)
        return None if ea == 2 and event == "failed" else Mock()

    hx = Obj(DECOMP_NO_WAIT=1, DECOMP_NO_CACHE=2, DECOMP_GXREFS_NOUPD=4, decompile=visit)
    env = dict(__package__=pkg, _warm_state=state, time=Obj(monotonic=lambda: len(visits)),
               _page_revision=lambda: revision[0], hx=hx,
               ida_funcs=Obj(get_func=lambda ea: Obj(start_ea=ea), get_func_qty=lambda: 10),
               operation_progress=Mock(), parse_address=int, _neighbors=lambda entries, *_: sorted(entries))
    prime = _worker_function("api_decomp_scan.py", "_prime_selection", env)
    assert prime([1], 10, {}) == (1, True)
    if event == "partial":
        assert prime([2, 3], 2, {}) == (1, False)
    else:
        assert prime([2], 10, {}) == (1, True)
    if event in ("refresh", "subset_refresh"):
        state.clear()
        hot = [1, 6] if event == "subset_refresh" else [1]
        for group in (hot, [2], [3], [4], [1], [5]):
            assert prime(group, 10, {}) == (len(group), True)
        visits.clear()
        assert prime(hot, 10, {}) == (len(hot), True)
        assert not visits
        assert prime([2], 10, {}) == (1, True)
        assert visits == [2]
        return
    if event in ("evict", "alternate"):
        for ea in range(3, 6 if event == "evict" else 5):
            assert prime([ea], 10, {}) == (1, True)
    if event == "edited":
        revision[0] += 1
    if event == "unmonitored":
        revision[0] = None
    if event == "busy":
        auto.auto_is_ok = lambda: False
    if event == "detached":
        state.clear()
    visits.clear()
    final = [1, 2] if event == "joint" else [1]
    assert prime(final, 10, {9: "excluded"} if event == "excluded" else {}) == (len(final), True)
    assert visits == ([] if event == "alternate" else final)


def test_compact_review_retains_all_skipped_indices():
    rows = [dict(index=i, status="recorded", review_id="x"*32) for i in range(500)]
    for i, status in [(23, "ambiguous"), (498, "duplicate"), (499, "stale")]:
        rows[i] = dict(index=i, status=status, ea="0x1", current=["x"*500])
    for page in (rows, [rows[23], *rows[498:]]):
        out = server._write_summary("review_batch", dict(saved=497, skipped=3, total=500,
                                    reviews=page), 256, "cached")
        assert out["skipped_indices"] == {"ambiguous": [23], "duplicate": [498], "stale": [499]}
        assert out["saved"] == 497 and out["cache_id"] == "cached"
        assert out["reviews_total"] == len(page)
        assert len(server._json_text(out)) <= 256


def test_split_rollback_checks_overrides_and_mapping_destinations():
    from types import SimpleNamespace as NS

    class Mapping(list):
        size = list.__len__

    def locator(addr, reg):
        return NS(defea=addr, location=NS(reg=reg, compare=lambda other: reg - other.reg))

    def settings():
        return NS(lvvec=["original"], lmaps=Mapping([(locator(10, 4), locator(20, 4))]))

    expected, actual = settings(), settings()
    sdk = NS(lvar_uservec_t=lambda: actual, restore_user_lvar_settings=lambda *args: None,
             lvar_mapping_begin=lambda mapping: (mapping, 0),
             lvar_mapping_first=lambda it: it[0][it[1]][0],
             lvar_mapping_second=lambda it: it[0][it[1]][1],
             lvar_mapping_next=lambda it: (it[0], it[1] + 1))
    verify = _worker_function("api_workflow.py", "_verify_split_rollback",
                              dict(hx=sdk, IDAError=ValueError))
    verify(1, expected)
    actual.lvvec[0] = "changed"
    with pytest.raises(ValueError, match="overrides"):
        verify(1, expected)
    actual = settings()
    actual.lmaps[0] = (locator(10, 4), locator(20, 5))
    with pytest.raises(ValueError, match="mappings"):
        verify(1, expected)
    actual.lmaps.clear()
    with pytest.raises(ValueError, match="mappings"):
        verify(1, expected)


def test_review_preview_stops_projection_but_counts_late_failure():
    class Outcome(dict):
        def __contains__(self, field):
            if self.get("index") == 400:
                pytest.fail("unreachable preview row projected")
            return super().__contains__(field)

    rows = [Outcome(index=i, status="recorded", review_id="x"*32) for i in range(500)]
    rows[-1] = Outcome(index=499, status="stale", current=["x"*500])
    out = server._write_summary("review_batch", dict(saved=499, skipped=1, total=500,
                                reviews=rows), 512, "cached")
    assert out["skipped_indices"] == {"stale": [499]}
    assert 0 < len(out["reviews"]) < 400
    assert out["reviews"] == rows[:len(out["reviews"])]
    assert len(server._json_text(out)) <= 512


def test_review_summary_dense_and_fragmented_skips_fit_budget():
    for reasons in [("stale",), ("stale", "duplicate", "ambiguous")]:
        rows = [dict(index=i, status=reasons[i % len(reasons)], current_total=9,
                     current=["a" * 1000]) for i in range(500)]
        value = dict(saved=0, skipped=500, total=500, reviews=rows)
        short = server._write_summary("review_batch", value, 256, "x" * 32)
        assert len(server._json_text(short)) <= 256
        assert short["cache_id"] == "x" * 32 and short["skipped"] == 500
        assert "skipped_indices" not in short
        if len(reasons) == 1:
            assert short["skipped_ranges"] == {"stale": [[0, 499]]}
        else:
            assert short["skipped_counts"] == {"stale": 167, "duplicate": 167, "ambiguous": 166}
            assert "skipped_ranges" not in short
        full = server._write_summary("review_batch", value, 4096, "x" * 32)
        assert sorted(i for group in full["skipped_indices"].values() for i in group) == list(range(500))


def test_review_ranges_stop_without_returning_a_partial_status():
    def indices():
        yield from [1, 2, 4, 8]
        pytest.fail("unnecessary scan after exceeding pair budget")

    assert server._index_ranges(indices(), 2) is None
    assert server._index_ranges([1, 2, 4, 5], 2) == [[1, 2], [4, 5]]
    summary = {}
    skipped = {"stale": list(range(250)), "duplicate": list(range(250, 500, 2))}
    server._add_skipped_summary(summary, skipped, 100)
    assert summary == {"skipped_counts": {"stale": 250, "duplicate": 125}}


def test_review_summary_ranges_preserve_original_positions_and_gaps():
    rows = [dict(index=i, status="stale") for i in [3, *range(12, 88), 99, 100]]
    value = dict(saved=101-len(rows), skipped=len(rows), total=101, reviews=rows)
    out = server._write_summary("review_batch", value, 256, "cache")
    assert out["skipped_ranges"] == {"stale": [[3, 3], [12, 87], [99, 100]]}
    assert out["reviews_total"] == len(rows) and len(server._json_text(out)) <= 256


def test_saved_name_audit_distinguishes_register_source_and_stack_destination():
    from types import SimpleNamespace as Obj
    from collections import defaultdict

    src = Obj(key="entry:def:r8", name="v10", is_stk_var=lambda: False, is_reg1=lambda: True)
    dest = Obj(key="entry:use:s58", name="after")
    settings = Obj(lvvec=[Obj(name="after", ll=src), Obj(name="", ll=dest)])
    hx = Obj(lvar_uservec_t=lambda: settings, restore_user_lvar_settings=lambda *_: True)
    audit = _worker_function("api_bulk.py", "_saved_name_audit", dict(
        hx=hx, local_id=lambda ea, v: v.key, defaultdict=defaultdict))
    cf = Obj(entry_ea=1, get_lvars=lambda: [src, dest])
    assert audit(lambda: None, cf) == dict(checked=1, mismatches=1, conflicts=[
        dict(local_id=src.key, saved_name="after", current_names=["v10"], visible_ids=[dest.key])])
    src.name = settings.lvvec[0].name = "requestedAfter"
    assert audit(lambda: None, cf) == dict(checked=1, mismatches=0, conflicts=[])


@pytest.mark.parametrize("positions", [[0], [0, 0], [0, -1], [1, 2], [0, 2]])
def test_prototype_audit_does_not_infer_missing_bindings(positions):
    from types import SimpleNamespace as Obj
    args = [Obj(name="input"), Obj(name="output")]
    typ = Obj(is_func=lambda: True, get_func_details=lambda _: True)
    api = Obj(tinfo_t=lambda: typ, func_type_data_t=lambda: args)
    nalt = Obj(get_tinfo=lambda *_: True)
    audit = _worker_function("api_bulk.py", "_prototype_name_audit", dict(ti=api, ida_nalt=nalt))
    cf = Obj(entry_ea=1, argidx=positions, get_lvars=lambda: [
        Obj(is_arg_var=True), Obj(is_arg_var=True), Obj(is_arg_var=False)])
    report = audit(lambda: None, cf)
    assert report["status"] == "unbound" and report["checked"] == 0
    assert report["declared"] == 2 and report["visible"] == len(positions)
    nalt.get_tinfo = lambda *_: False
    assert audit(lambda: None, cf)["status"] == "absent"
    nalt.get_tinfo = lambda *_: True
    typ.get_func_details = lambda _: False
    assert audit(lambda: None, cf)["status"] == "unreadable"


@pytest.mark.parametrize("name,argument,width,expected", [
    ("", True, 8, "defect"), ("v20", False, 8, "defect"), ("a2", True, 4, "defect"),
    ("items[4]", False, 4, "defect"), ("RCX0", True, 8, "review"),
    ("ecx0", True, 4, "review"), ("rcx0", True, 4, None),
    ("rcx0", False, 8, None), ("rcx0Used", True, 8, None),
    ("ecx0", True, 8, None), ("index", True, 8, None),
])
def test_local_name_issue_is_shared_by_scan_and_evidence(name, argument, width, expected):
    import re
    from types import SimpleNamespace as Obj

    env = dict(re=re, ida_ida=Obj(inf_get_procname=lambda: "metapc"),
               hx=Obj(mreg2reg=lambda reg, size: reg),
               ida_idp=Obj(get_reg_name=lambda reg, size: {8: "rcx", 4: "ecx"}[size]))
    _worker_function("utils.py", "has_subscript_in_name", env)
    _worker_function("api_decomp_scan.py", "_register_placeholder", env)
    issue = _worker_function("api_decomp_scan.py", "_local_name_issue", env)
    var = Obj(name=name, is_arg_var=argument, width=width, is_reg_var=lambda: True, get_reg1=lambda: 1)
    assert issue(var) == expected


def test_truncated_callsite_diagnostics_preserve_counts_and_undo():
    rows = [dict(ok=True, applied=True, expression="x"*800) for _ in range(50)]
    rows[3]["pointer_argument_mismatches"] = [{"index": 1}, {"index": 2}]
    rows[4]["pointer_return_mismatch"] = {"prototype_type": "A *", "expression_type": "char *"}
    rows[5]["enum_argument_mismatches"] = [{"index": 3}]
    rows[6]["discarded_return_type"] = "int"
    rows[-1].update(ok=False, applied=False, error="rollback")
    expected = {key: 1 for key in ("pointer_return_mismatch", "pointer_argument_mismatches",
                                   "enum_argument_mismatches", "discarded_return_type")}
    for limit in (1, 256, 2000, 10000):
        short = server._write_summary("set_type", {"result": rows}, limit, "cache")["result"][0]
        assert short["callsite_diagnostics"] == expected and short["cache_id"] == "cache"
        result = dict(preview=False, confirmed=False, applied=False, rolled_back=True, results=rows,
                      evidence=[{}]*52, undo_token="token", reason="rejected")
        limited = server._write_summary("apply_call_types", result, limit, "cache")
        assert limited["callsite_diagnostics"] == expected and limited["results_total"] == 50
        assert limited["failed"] == 1 and limited["first_failed_index"] == 49
        assert limited["evidence_total"] == 52 and not limited["confirmed"] and not limited["applied"]
        assert limited["rolled_back"] and limited["reason"] == "rejected" and limited["undo_token"] == "token"
    rows[-1]["data_integrity"] = dict(complete=False, mismatches=1)
    limited = server._write_summary("apply_call_types", result, 256, "cache")
    assert limited["data_integrity"]["mismatches"] == 1 and limited["callsite_diagnostics"] == expected


@pytest.mark.parametrize("size", [7, 8, 500])
def test_review_id_lookup_respects_filters_duplicates_and_revisions(monkeypatch, size):
    import sys
    from types import SimpleNamespace as NS

    data = [dict(ea="0x10", rule="fixture", subject=f"v{i}", evidence="shared") for i in range(size)]
    scan = NS(Inspection=None, RULES=set(), DATA_AUDIT={"fixture"}, _code_spans=None,
              _global_row=None, _unnamed_global=None, _hidden_rows=None,
              _data_audit_rows=lambda ea, rules: data)
    monkeypatch.setitem(sys.modules, "fixture.api_decomp_scan", scan)
    key = Mock(side_effect=lambda row: row["subject"])
    env = dict(__package__="fixture", _key=key, IDAError=ValueError, parse_address=lambda v: int(v, 16))
    for name in ("_review_matches", "_global_matches", "_review_preview", "_record_many"):
        _worker_function("api_reviews.py", name, env)
    items = [dict(ea="0x10", rule="fixture", review_id=f"v{i}", note="note") for i in range(size)]

    def run(request, **kw):
        return env["_record_many"](request, {}, persist=False, partial=True, **kw)

    result = run(items, summary_only=True)
    assert [r["review_id"] for r in result] == [r["review_id"] for r in items]
    if size >= 8:
        assert key.call_count == size
    data[-1]["subject"] = "v0"
    data[-1]["evidence"] = "other"
    data[-1]["global_ea"] = "0x27"
    data[0]["global_ea"] = "0x21"
    req = [items[0], items[-1], dict(items[0], evidence="shared", global_ea="0x27"),
           dict(items[0], subject="v1"), dict(items[0], global_ea="0x27"), items[1], items[1]]
    rows = run(req)
    assert rows[0]["status"] == "ambiguous" and rows[0]["current_total"] == size
    assert [rows[i]["status"] for i in (1, 2, 3, 6)] == ["stale", "stale", "stale", "duplicate"]
    assert rows[4]["finding"] == data[-1] and rows[5]["finding"] == data[1]
    assert rows[2]["current"][0] == data[-1]
    stale = dict(items[-2], evidence="obsolete")
    preview, = run([stale])
    assert preview["status"] == "stale" and preview["current"][0] == data[-2]
    by_global = dict(ea="0x10", rule="fixture", global_ea="0x27", note="note")
    assert run([by_global])[0]["finding"] == data[-1]
    assert run([dict(by_global, evidence="obsolete")])[0]["current"][0] == data[-1]
    with pytest.raises(ValueError, match="Matched 2"):
        env["_record_many"](req, {}, persist=False)


def test_review_id_cached_conversion_matches_original_json():
    import functools
    import hashlib
    import json
    env = dict(functools=functools, hashlib=hashlib, json=json)
    cached = _worker_function("api_reviews.py", "_text_review_id", env)
    key = _worker_function("api_reviews.py", "_key", env)
    row = dict(function=None, rule="local_name", ea="0x1", evidence="fallback")
    for value in (None, "", "a"*256, 'Пример 👀, "b"\\\n', "\ud800", "\x00\x7f"):
        row["subject"] = value
        identity = [None, "local_name", "0x1", None, value or "fallback"]
        expected = hashlib.sha256(json.dumps(identity).encode()).hexdigest()[:32]
        assert key(row) == key(dict(row)) == expected
    assert cached.cache_info().hits >= 6 and cached.cache_info().maxsize == 16384
    prior = cached.cache_info()
    for value in (1, True, 1.0, ["x"], {"key": 1}, "a"*257):
        row["subject"] = value
        identity = [None, "local_name", "0x1", None, value]
        assert key(row) == hashlib.sha256(json.dumps(identity).encode()).hexdigest()[:32]
    assert cached.cache_info() == prior
    row.update(subject="x", function="0x12")
    before = key(row)
    row["global_ea"] = "0x1234"
    assert key(row) != before


def test_out_argument_split_inference_and_explicit_bindings():
    from types import SimpleNamespace
    check = _worker_function("api_workflow.py", "_output_split_changes", {})

    class Type(str):
        def equals_to(self, other):
            return self == other

    def var(ty="__int64", name="", explicit=False, red=False):
        return SimpleNamespace(name=name, has_user_name=bool(name), has_user_type=explicit,
                               type=lambda: Type(ty), is_overlapped_var=red)

    before = {"s30": var(), "r72": var()}
    after = {"s30": var(), "new": var("Window *", explicit=True), "r72": var("Window *")}
    assert check(before, after) == [dict(local_id="r72", before="__int64", after="Window *")]
    assert check(before, before) == []
    assert check(before, {"s30": var()}) == [dict(local_id="r72", before="__int64", after=None)]
    assert check(before, dict(after, r72=var(red=True))) is None
    for protected in (var(name="offset"), var(explicit=True)):
        saved = dict(before, r72=protected)
        assert check(saved, after) is None
        assert check(saved, {"s30": var()}) is None
        assert check(saved, before) is None
        assert check(saved, dict(after, r72=protected)) == []


def test_set_type_misplaced_preview_never_routes(tmp_registry):
    router = server.InstanceRouter(tmp_registry)
    with patch.object(router, "_route") as route, patch.object(router, "_protected_request") as protected:
        for value in (True, False, None, "true"):
            for preserve in (True, False):
                args = dict(preview=value, edits=[dict(kind="function", preserve_locals=preserve)])
                result = router.route_request("tools/call", dict(name="set_type", arguments=args))
                assert result["applied"] is False and "top-level preview" in result["error"]
                assert "each object in edits" in result["hint"]
        route.assert_not_called()
        protected.assert_not_called()
        router.route_request("tools/call", dict(name="split_stack_local", arguments=dict(preview=True)))
        route.assert_called_once()


@pytest.mark.parametrize("size", [7, 8, 500])
def test_review_local_storage_lookup_is_linear_and_keeps_collisions(monkeypatch, size):
    import sys
    from types import SimpleNamespace as NS

    data = {i: dict(ea="0x10", rule="local_name", subject=f"lvar {i}", evidence="shared")
            for i in range(size)}
    locations = [f"slot{i}" for i in data]
    cf = NS(get_lvars=Mock(return_value=locations))
    inspection = NS(cf=cf, rows=data, inspect=lambda **kw: None)
    scan = NS(Inspection=lambda *args: inspection, RULES={"local_name"}, DATA_AUDIT=set(),
              _code_spans=None, _global_row=None, _unnamed_global=None, _hidden_rows=None,
              _data_audit_rows=None)
    identity = Mock(side_effect=lambda ea, location: location)
    monkeypatch.setitem(sys.modules, "fixture.api_decomp_scan", scan)
    monkeypatch.setitem(sys.modules, "fixture.utils", NS(local_id=identity))
    env = dict(__package__="fixture", _key=lambda row: row["subject"], IDAError=ValueError,
               parse_address=lambda v: int(v, 16), ida_funcs=NS(get_func=lambda ea: NS(start_ea=ea)))
    for name in ("_bind_ctree", "_review_matches", "_global_matches", "_review_preview", "_record_many"):
        _worker_function("api_reviews.py", name, env)
    items = [dict(ea="0x10", rule="local_name", local_id=loc, note="note") for loc in locations]
    run = env["_record_many"]
    steps = []
    result = run(items, {}, persist=False, progress=lambda ea, **kw: steps.append((ea, kw)))
    assert steps[0][1]["phase"] == "review_inspect"
    assert [kw["completed"] for _, kw in steps if kw["phase"] == "review_match"] == list(range(0, size, 32))
    assert all(kw["total"] == size for _, kw in steps)
    assert [r["review_id"] for r in result] == [r["subject"] for r in data.values()]
    assert identity.call_count == size
    cf.get_lvars.assert_called_once_with()
    locations[-1] = locations[0]
    first, last = run([items[0], items[-1]], {}, persist=False, partial=True)
    assert first["status"] == "ambiguous" and last["status"] == "stale"
    assert [r["subject"] for r in first["current"][:2]] == ["lvar 0", f"lvar {size - 1}"]
    assert identity.call_count == size * 2
    assert cf.get_lvars.call_count == 2
    assert all("local_id" not in row for row in data.values())
    if size < 9:
        return
    data[size - 1]["evidence"] = "distinct"
    shared = [dict(item, evidence="shared") for item in items[:-1]]
    # The last row shares storage with the first but has different evidence.
    mixed = run([*shared, items[0], dict(items[0], evidence="distinct")],
                {}, persist=False, partial=True)
    assert [r["review_id"] for r in mixed[:-2]] == [f"lvar {i}" for i in range(size - 1)]
    assert mixed[-2]["status"] == "ambiguous"
    assert mixed[-1]["review_id"] == f"lvar {size - 1}"


@pytest.mark.parametrize("size", [7, 8, 500])
def test_review_global_lookup_shares_preview_index_without_relaxing_matches(monkeypatch, size):
    import sys
    from types import SimpleNamespace as NS

    class Row(dict):
        reads = 0

        def get(self, field, default=None):
            if field == "global_ea":
                Row.reads += 1
            return super().get(field, default)

    rows = {i: Row(ea="0x10", rule="global_name", subject=str(i), global_ea=hex(i), evidence="ok")
            for i in range(size)}
    inspection = NS(cf=None, rows=rows, inspect=lambda **kw: None)
    scan = NS(Inspection=lambda *args: inspection, RULES={"global_name"}, DATA_AUDIT=set(),
              _code_spans=None, _global_row=None, _unnamed_global=None, _hidden_rows=None,
              _data_audit_rows=None)
    monkeypatch.setitem(sys.modules, "fixture.api_decomp_scan", scan)
    env = dict(__package__="fixture", _key=lambda row: row["subject"], IDAError=ValueError,
               parse_address=lambda v: int(v, 16), ida_funcs=NS(get_func=lambda ea: NS(start_ea=ea)))
    for name in ("_review_matches", "_global_matches", "_review_preview", "_record_many"):
        _worker_function("api_reviews.py", name, env)
    items = [dict(ea="0x10", function="0x10", rule="global_name", global_ea=hex(i), note="note")
             for i in rows]
    run = env["_record_many"]
    result = run([dict(items[-1], evidence="old"), *items], {}, persist=False, partial=True)
    assert result[0]["status"] == "stale" and result[0]["current"][0]["subject"] == str(size - 1)
    assert [r["review_id"] for r in result[1:]] == [str(i) for i in rows]
    if size >= 8:
        assert Row.reads == size
    rows[size - 1]["global_ea"] = "0x0"
    result = run([items[0], items[-1]], {}, persist=False, partial=True)
    assert [r["status"] for r in result] == ["ambiguous", "stale"]


def test_local_rename_resolves_each_spelling_and_address_once():
    from types import SimpleNamespace
    parse = Mock(side_effect=lambda x: 1 if x in ("symbol", "0x1") else int(x))
    api = SimpleNamespace(BADADDR=-1, get_func=Mock(return_value=SimpleNamespace(start_ea=4)))
    sdk = SimpleNamespace(get_func_start=Mock(side_effect=lambda ea: 0 if ea == 1 else -1))
    resolve = _worker_function("api_modify.py", "_local_function_entry",
                               dict(ida_funcs=sdk, idaapi=api, parse_address=parse))
    cache = {}
    assert [resolve(v, cache) for v in ("symbol", "symbol", "0x1", 1)] == [0] * 4
    assert parse.call_count == 2
    sdk.get_func_start.assert_called_once_with(1)
    with pytest.raises(ValueError, match="function address"):
        resolve(True, cache)
    with pytest.raises(ValueError, match="No function"):
        resolve(2, cache)
    assert 2 not in cache
    del sdk.get_func_start
    assert resolve("symbol", {}) == 4
    api.get_func.assert_called_once_with(1)


def test_review_literal_variants_do_not_change_evidence_or_identity():
    import re
    shape = _worker_function("api_reviews.py", "_literal_shape", dict(re=re))
    assert shape("allocate(320)") == shape("allocate(0x140u)") == shape("allocate(320ULL)")
    assert shape("allocate(320)") != shape("allocate(0x141u)")
    assert shape("allocate(320)") != shape("release(320)")
    for text in ('"320"', "'1'", "0x", "0320", "a320", "3.20", "3e20", "18446744073709551616"):
        assert shape(text) is None


def test_repeat_candidates_require_valid_ids_notes_and_links():
    key = Mock(side_effect=lambda finding: finding["evidence"])
    env = dict(_key=key, IDAError=ValueError)
    for symbol in ("_scope", "_saved_links", "_review_audit"):
        audit = _worker_function("api_reviews.py", symbol, env)
    def row(value, note="one", links=None, **kw):
        finding = dict(evidence=value, function="0x1", ea="0x2", rule="return_cast", status="review")
        return dict(finding=dict(finding, **kw), note=note, related=[] if links is None else links)
    rows = {k: row(k) for k in ("a", "b", "c")}
    rows.update(d=row("d", note="two"), e=row("e", links=[8]), f=row("f", function="0x2"),
                g=row("g", subject="field"), h=row("h", status="defect"), i=row("i", links=["8"]),
                j=row("bad"), z={})
    indexes = {}
    assert audit(rows, indexes, repeats=True) == [("b", "a"), ("c", "a")]
    calls = key.call_count
    assert audit(rows, indexes) == [("j", "bad"), ("z", None)]
    assert audit(rows, indexes, repeats=True) == [("b", "a"), ("c", "a")]
    assert key.call_count == calls
    assert audit({"a": rows["a"]}, {}, repeats=True) == []


def test_review_indexes_follow_exact_blob_undo_and_migration():
    import functools
    import json
    from types import SimpleNamespace

    def snapshot(addr):
        return json.dumps({
            "name": dict(finding=dict(function=addr, rule="local_name"), name_signature="abc"),
            "old": dict(finding=dict(function=addr, rule="argument_name"), components={"x": "y"}),
            "warning": dict(finding=dict(function=addr, rule="warning", evidence="old")),
        }).encode()

    data = {"current": snapshot("0x1"), "old": None}
    migrated = [True]

    def node(name):
        return SimpleNamespace(getblob=lambda *_: memoryview(data[name]).tobytes() if data[name] else None,
                               altval=lambda _: migrated[0])

    env = dict(functools=functools, ida_netnode=SimpleNamespace(netnode=node),
               _NODE="current", _PREVIOUS_NODE="old", json=json)
    for name in ("_decoded_reviews", "_records", "_scope", "_extension_suffix", "_extended", "ReviewFilter"):
        _worker_function("api_reviews.py", name, env)
    make = env["ReviewFilter"]
    row = dict(function="0x1", rule="warning", evidence="old. Reaching comparisons and input writes here")
    first = make(False)
    assert first._prior_key(row) == "warning"
    first.cache["name_entries"].clear()
    first.cache["prior_arrays", 1].clear()
    first.cache["cf", 1] = object()
    first.cache["failed_ctrees"][16] = "first scan only"
    first.cache["batch_owners"][17] = (16, True)
    first.cache["batch_ranges"][16, 24] = "first scan only"
    assert set(first._indexes["names"][1]) == {("prior_arrays", 1)}
    del first.records["name"]
    again = make(True)
    assert again._by_scope is first._by_scope
    assert again._prior_key(row) == "warning"
    assert again.cache == {"name_entries": {1}, ("prior_arrays", 1): [again.records["old"]],
                           "batch_owners": {}, "batch_ranges": {}, "failed_ctrees": {}}
    assert "name" in again.records
    data["current"] = snapshot("0x2")
    other = make(False)
    assert other.cache["name_entries"] == {2} and other._prior_key(row) is None
    data["current"] = snapshot("0x1")
    assert make(False)._prior_key(row) == "warning"
    migrated[0] = False
    data["old"] = b'{"extra":{"finding":{"rule":"local_name","function":"0x3"},"name_signature":"xyz"}}'
    assert make(False).cache["name_entries"] == {1, 3}
    data["old"] = None
    assert make(True).cache["name_entries"] == {1}

@pytest.mark.parametrize("entry", ["0x1000", 0])
def test_review_groups_resolve_each_entry_once(entry):
    parse = Mock(side_effect=lambda v: int(v, 0) if isinstance(v, str) else v)
    expand = _worker_function("api_reviews.py", "_expand_groups", dict(
        parse_address=parse, IDAError=ValueError, _key=lambda r: r["id"], _saved_links=lambda r: []))
    saved = {str(i): dict(finding=dict(function=entry, rule="fixture", evidence="ok", id=str(i)),
                          note="verified") for i in range(500)}
    group = dict(function=entry, rule="fixture", review_ids=list(saved))
    expected = {}
    rows = expand([group], saved, expected)
    assert len(rows) == 500 and expected == dict(enumerate(saved))
    parse.assert_called_once_with(entry)
    for value, reason in (("bad", "unknown"), ("0", "duplicate"), ([], "unknown")):
        groups = [dict(group, review_ids=list(saved)[:498]), dict(group, review_ids=["498", value])]
        with pytest.raises(ValueError, match=rf"Group 1 review_ids\[1\] \(item 499\).*{reason}"):
            expand(groups, saved, {})
    saved["499"]["finding"]["function"] = 0x2000
    with pytest.raises(ValueError, match=r"review_ids\[499\].*does not match"):
        expand([group], saved, {})
    # A Boolean must not share the integer zero cache key.
    saved["499"]["finding"]["function"] = False
    with pytest.raises(ValueError, match="function entry"):
        expand([group], saved, {})


def test_reconfirm_errors_include_list_and_flat_indexes():
    reconfirm = _worker_function("api_reviews.py", "_reconfirm", dict(
        IDAError=ValueError, _key=lambda r: r["id"], _saved_links=lambda r: []))
    saved = {"a": dict(finding=dict(id="a"), note="ok"), "b": dict(finding=dict(id="changed"), note="ok")}
    for value in ("b", "missing", []):
        with pytest.raises(ValueError, match=r"reconfirm\[1\] \(item 3\)"):
            reconfirm(["a", value], saved, fresh=[{}, {}])


def test_review_group_evidence_wrap_is_literal_and_scoped():
    expand = _worker_function("api_reviews.py", "_expand_groups", dict(IDAError=ValueError))
    base = dict(function="a", rule="r", rows=[["x", "", "1", "one"], ["y", "", "2", "two", []]])
    wrapped = dict(base, evidence_wrap=["{entry} ", " %s"], note_prefix="verified ")
    rows = expand([wrapped, base], {}, {})
    assert [r["evidence"] for r in rows] == ["{entry} 1 %s", "{entry} 2 %s", "1", "2"]
    assert rows[0]["related_addrs"] is None and rows[1]["related_addrs"] == []
    assert rows[1]["note"] == "verified two"
    assert base["rows"][0][2] == "1"
    for wrap in (None, [], ["x"], ["", ""], ["x", 0], ["x" * 1025, ""], "ab"):
        with pytest.raises(ValueError, match="evidence_wrap"):
            expand([dict(base, evidence_wrap=wrap)], {}, {})
    for invalid in (dict(wrapped, match=["", "text"]), dict(wrapped, rows=[["x", "", " ", "one"]]),
                    dict(rule="r", site=["x", "", "text"], evidence_wrap=["a", ""], rows=[["a", "note"]])):
        with pytest.raises(ValueError):
            expand([invalid], {}, {})


def test_shared_review_links_are_explicit_and_never_redirect_saved_ids():
    share = _worker_function("api_reviews.py", "_share_review_links", dict(IDAError=ValueError))
    rows = [{"related_addrs": None}, {"related_addrs": [42]}, {}]
    saved = {1: "original"}
    links = ["0x1000"]
    assert share(rows, None) is rows
    result = share(rows, links, saved)
    assert result[0]["related_addrs"] is result[2]["related_addrs"] is links
    assert result[1] is rows[1] and rows[0]["related_addrs"] is None and not rows[2]
    for bad in ([], 1, "a"):
        with pytest.raises(ValueError):
            share(rows, bad, saved)
    for conflict in ([], ["0x1000"]):
        with pytest.raises(ValueError, match="Item 1"):
            share([{}, dict(related_addrs=conflict)], links)
    with pytest.raises(ValueError, match="fresh"):
        share([rows[1]], links, {0: "saved"})


def test_review_mixed_groups_preserve_individual_fields_and_links():
    expand = _worker_function("api_reviews.py", "_expand_groups", dict(IDAError=ValueError))
    groups = [
        dict(rule="one", function="a", rows=[["x", "s", "ev", "first"]]),
        dict(rule="two", match=["", "same"], function="b", note_prefix="checked ",
             rows=[["y", "second", []], ["z", "third"]]),
        dict(rule="three", site=["w", "shared", "at site"],
             rows=[["c", "fourth", ["target"]], ["d", "fifth"]]),
    ]
    rows = expand(groups, {}, {})
    assert [(r["function"], r["ea"], r["subject"], r["evidence"], r["note"], r["related_addrs"])
            for r in rows] == [
        ("a", "x", "s", "ev", "first", None),
        ("b", "y", "", "same", "checked second", []),
        ("b", "z", "", "same", "checked third", None),
        ("c", "w", "shared", "at site", "fourth", ["target"]),
        ("d", "w", "shared", "at site", "fifth", None),
    ]
    for group in groups:
        row = group["rows"][-1]
        for invalid in (row + [None], row[:-1] + ["  "], row[:-1]):
            with pytest.raises(ValueError):
                expand([dict(group, rows=[row, invalid])], {}, {})


def test_related_audit_checks_only_links_once_per_request():
    from types import SimpleNamespace
    calls = []

    def entity(ea, detailed, cache):
        assert detailed
        calls.append(ea)
        return "now"

    env = dict(IDAError=ValueError, idc=SimpleNamespace(BADADDR=0xffff), _entity=entity)
    _worker_function("api_reviews.py", "_saved_links", env)
    audit = _worker_function("api_reviews.py", "_audit_refs", env)
    row = dict(finding=dict(function="0x1", rule="cast"), related=[3, 2],
               components={"entity:0x2": "old", "entity:0x3": "now"})
    rows = {"a": row, "b": row, "c": dict(row, related=[]), "d": dict(row, related=[False]),
            "e": dict(row, related=[4]), "f": dict(row, related=[3])}
    assert audit(rows, 0, 1, related=True, compact=True) == dict(
        checked=3, skipped=2, unlinked=1, changed=2, total=1, groups=[["0x1", 2]], next_offset=None)
    assert sorted(calls) == [2, 3]
    assert audit(rows, 1, 1, related=True, details=True)["changes"] == [
        dict(review_id="b", rule="cast", related_addrs=["0x2"])]
    assert len(calls) == 4
    other = dict(row, finding=dict(function="0x7", rule="cast"))
    multiple = {"b": other, "a": row}
    options = dict(related=True, details=True, across_functions=True)
    first = audit(multiple, 0, 1, compact=True, **options)
    assert first["changes"] == [["0x1", "a", "cast", ["0x2"]]]
    assert first["next_offset"] == 1 and first["changed"] == 2
    tail = audit(multiple, 1, 1, **options)
    assert tail["changes"] == [dict(function="0x7", review_id="b", rule="cast", related_addrs=["0x2"])]
    assert tail["next_offset"] is None
    assert audit(multiple, 2, 1, **options)["changes"] == []
    row["components"]["entity:0x2"] = "now"
    assert audit(rows, 0, 1, related=True)["changed"] == 0


def test_return_cast_boolean_rendering_requires_matching_typed_argument():
    import re
    from types import SimpleNamespace as Obj
    env = dict(re=re, hx=Obj(cot_num=1), compat=Obj(pseudocode_text=lambda s: s))
    normalize = _worker_function("api_decomp_scan.py", "_bool_call_text", env)
    show = _worker_function("api_decomp_scan.py", "_text", env)

    def arg(s, value=None, boolean=False, op=1):
        return Obj(op=op, formal_type=Obj(is_bool=lambda: boolean),
                   numval=lambda: value, print1=lambda cf: s)

    args = [arg('f("0, 1")', op=2), arg("1", 1, True), arg("0", 0, True),
            arg("1", 1), arg("nullptr", op=2)]
    call = Obj(a=args)
    raw = '(Pair *)read(f("0, 1"), 1, 0, 1, nullptr)'
    assert show(Obj(print1=lambda cf: raw), None, call) == '(Pair *)read(f("0, 1"), true, false, 1, 0)'
    assert normalize(raw + " /* unchanged */", call, None) == raw + " /* unchanged */"
    args[1] = arg("1", 1, True, op=2)
    args[2] = arg("0", 2, True)
    assert normalize(raw, call, None) == raw
    assert normalize("f(1)", Obj(a=[Obj(op=1)]), None) == "f(1)"


def test_scan_review_groups_cover_visible_exact_reopened_rows_only():
    import hashlib
    import json
    env = dict(hashlib=hashlib, json=json, IDAError=ValueError)
    for name in ("_saved_links", "_review_page_digest", "_review_scope_keys", "_scan_review_groups"):
        group = _worker_function("api_reviews.py", name, env)
    records = {}
    rows = []
    for i in range(110):
        key = str(1000+i)
        finding = dict(function="0x1", rule="local_name", subject="lvar %d" % i,
                       evidence="v%d: int" % i, status="defect", ea="0x2")
        records[key] = dict(finding=finding, note="Checked", related=[4])
        rows.append(dict(finding, review_id=key, review_note="Checked", related_addrs=["0x4"],
                         review_state="reopened"))
    rows[0]["review_state"] = "reviewed"
    rows[1]["evidence"] = "changed"
    rows[2]["review_note"] = "changed"
    rows[3]["related_addrs"] = []
    rows[4]["status"] = "remnant"
    groups = group(rows[0:7] + rows[8:] + [rows[6]], records, {})
    assert [g["review_page"][:2] for g in groups] == [[5, 2], [8, 100], [108, 2]]
    for g in groups:
        start, n, digest = g["review_page"]
        assert digest == env["_review_page_digest"](records, sorted(records)[start:start+n])
    assert not group([{}, rows[0], dict(rows[5], review_id="unknown")], records, {})


def test_verified_pages_track_exact_snapshot_and_sort_by_owner():
    import hashlib
    import json
    import re
    env = dict(hashlib=hashlib, json=json, re=re, IDAError=ValueError)
    _worker_function("api_reviews.py", "_review_page_digest", env)
    page = _worker_function("api_reviews.py", "_verification_page", env)
    records = {k: {"finding": {"function": f}, "note": "n"}
               for k, f in [("a", "0x2"), ("z", None), ("c", "0x1"), ("b", "0x1")]}
    indexes = {}
    keys, head = page(dict(count=2), records, indexes)
    assert keys == ["z", "b"] and head["next_offset"] == 2
    tail = dict(offset=2, digest=head["digest"])
    keys, info = page(tail, records, indexes)
    assert keys == ["c", "a"] and info["next_offset"] is None
    raw = json.dumps(records).encode()
    fast = {"review_blob": raw}
    first, info = page(dict(count=2, blob_digest=True), records, fast)
    assert first == ["z", "b"] and info["digest"] != head["digest"]
    assert "verification_digest" not in fast
    cont = dict(offset=2, digest=info["digest"], blob_digest=True)
    assert page(cont, records, fast)[0] == ["c", "a"]
    assert page(tail, records, fast)[1]["digest"] == head["digest"]
    with pytest.raises(ValueError, match="changed"):
        page(cont, records, {"review_blob": raw + b" "})
    with pytest.raises(ValueError, match="changed"):
        page(dict(cont, blob_digest=False), records, fast)
    assert page(dict(tail, blob_digest=True), records, {}) == page(tail, records, indexes)
    for invalid in (1, "true", None, []):
        with pytest.raises(ValueError, match="blob_digest"):
            page(dict(blob_digest=invalid), records, indexes)
    # Split around owners by total live chunk size, including scattered tails.
    from types import SimpleNamespace
    chunks = {1: [(1, 5), (10, 16)], 2: [(2, 6)]}
    env["idautils"] = SimpleNamespace(Chunks=chunks.get)
    for invalid in (True, "4", None, -1, 1 << 64, 1.5):
        with pytest.raises(ValueError, match="isolate_bytes"):
            page(dict(isolate_bytes=invalid), records, indexes)
    assert page(dict(isolate_bytes=0), records, indexes) == page({}, records, indexes)
    cursor = dict(isolate_bytes=10)
    for batch in (["z"], ["b", "c"], ["a"]):
        keys, info = page(cursor, records, indexes)
        assert keys == batch and info["digest"] == head["digest"]
        cursor.update(offset=info["next_offset"], digest=info["digest"])
    assert info["next_offset"] is None
    assert page(dict(tail, isolate_bytes=10), records, indexes)[0] == ["c"]
    chunks[1].pop()
    assert page(dict(tail, isolate_bytes=10), records, indexes)[0] == ["c", "a"]
    # Boundary-aware paging preserves exact ordering even on oversized groups.
    grouped = {str(i): {"finding": {"function": f}, "note": "n"}
               for i, f in enumerate(["a"] * 3 + ["b"] * 6 + ["c"] * 2)}
    for size in range(1, 13):
        seen, lengths, cursor, cache = [], [], dict(count=size), {}
        while True:
            batch, meta = page(cursor, grouped, cache)
            assert 0 < len(batch) <= size
            seen.extend(batch)
            lengths.append(len(batch))
            if meta["next_offset"] is None:
                break
            assert meta["next_offset"] == len(seen)
            cursor.update(offset=len(seen), digest=meta["digest"])
        assert seen == sorted(grouped, key=lambda k: (grouped[k]["finding"]["function"], k))
        if size == 4:
            assert lengths == [3, 4, 4]
    # Auto paging avoids four expensive scans of one 270-decision function.
    for lengths in ([251, 270, 250], [500, 500, 1], [1, 500, 35]):
        auto = {f"{i}:{j}": {"finding": {"function": hex(i)}, "note": "n"}
                for i, size in enumerate(lengths) for j in range(size)}
        cache, cursor, seen = {}, {}, []
        for n in lengths:
            batch, meta = page(cursor, auto, cache)
            assert len(batch) == n
            seen.extend(batch)
            cursor.update(offset=meta["next_offset"], digest=meta["digest"])
        assert meta["next_offset"] is None and seen == sorted(auto)
    compact = _worker_function("api_reviews.py", "_failure_runs", env)
    assert compact({}) == {}
    details = _worker_function("api_reviews.py", "_component_report", env)
    assert details({"references:0x2": [1], "entity:0x1": [0], "entity:0x4": [0, 1, 2]}, 2) == {
        "component_total": 3, "component_runs": {"entity:0x4": [[0, 3]], "entity:0x1": [0]}}
    assert details({}, 3) == {"component_total": 0, "component_runs": {}}
    assert page(dict(component_limit=100), grouped, {}) == page({}, grouped, {})
    for bad in (True, None, "8", -1, 101, 2.5):
        with pytest.raises(ValueError, match="component_limit"):
            page(dict(component_limit=bad), grouped, {})
    assert compact({"stale": [7, 0, 3, 5, 6], "ambiguous": [1, 2]}) == {
        "stale": [0, 3, [5, 3]], "ambiguous": [[1, 2]]}
    assert compact({"changed_components": list(range(500))}) == {"changed_components": [[0, 500]]}
    assert page(dict(compact_failures=True), grouped, {}) == page({}, grouped, {})
    assert page(dict(brief=True), grouped, {}) == page({}, grouped, {})
    for bad in (1, "true", None, []):
        with pytest.raises(ValueError, match="brief"):
            page(dict(brief=bad), grouped, {})
    for bad in (1, "true", None, []):
        with pytest.raises(ValueError, match="compact_failures"):
            page(dict(compact_failures=bad), grouped, {})
    for bad in (1, "true", None, []):
        with pytest.raises(ValueError, match="keep_functions"):
            page(dict(keep_functions=bad), grouped, {})
    # A small prefix used to force two decompilations of the middle function.
    heavy = {f"{i}:{j}": {"finding": {"function": hex(i)}, "note": "n"}
             for i, size in enumerate([80, 270, 310]) for j in range(size)}
    for keep, expected in [(False, [300, 300, 60]), (True, [80, 270, 300, 10])]:
        cursor, cache, seen = dict(count=300, keep_functions=keep), {}, []
        for n in expected:
            batch, meta = page(cursor, heavy, cache)
            assert len(batch) == n
            seen.extend(batch)
            cursor.update(offset=meta["next_offset"], digest=meta["digest"])
        assert meta["next_offset"] is None and seen == sorted(heavy)
    large = {str(i): {"finding": {"function": "0x1"}, "note": "n"} for i in range(1101)}
    assert page({}, large, {})[1]["next_offset"] == 500
    assert page(dict(count=100), large, {})[1]["next_offset"] == 100
    _worker_function("api_reviews.py", "_saved_links", env)
    linked = {k: dict(v, related=[]) for k, v in records.items()}
    linked["a"]["related"] = [1, 2]
    linked["b"]["related"] = [1]
    linked["z"]["finding"] = dict(ea="0x3", global_ea="0x1")
    cache = {}
    first, info = page(dict(touching="0X01", count=2), linked, cache)
    assert first == ["z", "b"] and info["records_total"] == 4
    cursor = dict(offset=2, digest=info["digest"])
    assert page(dict(cursor, touching="0x1"), linked, cache)[0] == ["c", "a"]
    assert page(dict(touching="0x3"), linked, cache)[0] == ["z"]
    assert page(dict(touching="0x2"), linked, cache)[0] == ["a"]
    assert page(dict(touching="0x0"), linked, cache)[0] == []
    assert page(dict(touching=["0x1","0X01"]), linked, cache)[1]["digest"] == info["digest"]
    union, meta = page(dict(touching=["0x3", "0x2"], count=1), linked, cache)
    assert union == ["z"] and meta["records_total"] == 2
    resume = dict(offset=1, digest=meta["digest"])
    assert page(dict(resume, touching=["0X02", "0x3", "0x2"]), linked, cache)[0] == ["a"]
    with pytest.raises(ValueError, match="changed"):
        page(dict(resume, touching=["0x2", "0x3", "0x4"]), linked, cache)
    assert page(dict(touching=["0x2"] * 100), linked, cache)[0] == ["a"]
    for bad in ([], ["0x2", None], [["0x2"]], ["0x1"] * 101):
        with pytest.raises(ValueError):
            page(dict(touching=bad), linked, cache)
    for invalid in [cursor, dict(cursor, touching="0x2"), dict(cursor, touching="0x1", offset=5),
                    *[dict(touching=x) for x in (None, True, 1, "1", "0x", "0x10000000000000000")]]:
        with pytest.raises(ValueError):
            page(invalid, linked, cache)
    from types import SimpleNamespace as NS
    ranges = {1: [(1, 3), (10, 14)], 5: [(5, 6), (10, 14)]}
    env.update(ida_funcs=NS(get_func_start=lambda ea: ea if ea in ranges else -1),
               idautils=NS(Chunks=ranges.get), idc=NS(BADADDR=-1))
    _worker_function("api_reviews.py", "_verification_chunks", env)
    isolated = {str(n): {"finding": {}, "related": [n]} for n in (1, 2, 3, 5, 9, 10, 13, 14)}
    args = dict(touching=["0x1", "0x5"], include_chunks=True)
    views = {}
    both, token = page(args, isolated, views)
    assert set(both) == {"1", "2", "5", "10", "13"}
    assert page(dict(touching=args["touching"]), isolated, views)[0] == ["1", "5"]
    address_index = views["verification_addresses"]
    assert page(args, isolated, views)[0] == both
    assert views["verification_addresses"] is address_index
    assert page(dict(touching=["0xe", "0x1", "0x2"]), isolated, views)[0] == ["1", "14", "2"]
    ranges[1].append((13, 15))
    with pytest.raises(ValueError, match="changed"):
        page(dict(args, digest=token["digest"]), isolated, views)
    assert "14" in page(args, isolated, views)[0]
    for invalid in [dict(include_chunks=True), dict(args, touching="0x2"), dict(args, include_chunks=1)]:
        with pytest.raises(ValueError):
            page(invalid, isolated, views)
    sizes = {1: 2, 3: 3, 10: 4}
    env["idc"].BADADDR = 0xffff
    env["ida_bytes"] = NS(
        get_item_head=lambda ea: next((a for a, n in sizes.items() if a <= ea < a+n), 0xffff),
        get_item_size=sizes.get, is_data=lambda flags: flags != 10, get_flags=lambda ea: ea)
    _worker_function("api_reviews.py", "_verification_items", env)
    items = dict(include_items=True, touching=["0x1", "0x2", "0x5"])
    matches, meta = page(items, isolated, views)
    assert set(matches) == {"1", "2", "3", "5"} and len(matches) == 4
    assert page(dict(touching="0x2", include_items=True), isolated, views)[0] == ["1", "2"]
    assert page(dict(touching="0x2"), isolated, views)[0] == ["2"]
    for bad in [dict(include_items=True), dict(args, include_items=True),
                dict(items, include_items=1), dict(items, touching="0x9"), dict(items, touching="0xa")]:
        with pytest.raises(ValueError):
            page(bad, isolated, views)
    mixed = dict(include_items=True, touching=[["0x1", 2, 1], "0x5"])
    assert page(mixed, isolated, views) == (matches, meta)
    assert page(dict(mixed, touching=[["0x1", 3, 2]]), isolated, views)[0] == matches
    assert page(dict(mixed, touching=[["0x1", 1, 1]]), isolated, views)[0] == ["1", "2"]
    for bad in [dict(touching=[["0x1", 2, 1]]), dict(args, touching=[["0x1", 2, 1]]),
                dict(mixed, touching=[["0x1", 500, 1], "0x2"]),
                dict(mixed, touching=[["0x1", 2, 8]])]:
        with pytest.raises(ValueError):
            page(bad, isolated, views)
    for bad in [[], ["0x1", 2], ["0x1", True, 1], ["0x1", 0, 1], ["0x1", 501, 1],
                ["0x1", 2, 0], ["0x1", 2, -1], ["0x1", 1, True], [1, 2, 3],
                ["0xffffffffffffffff", 2, 1], ["0x1", 1, 1 << 64]]:
        with pytest.raises(ValueError):
            page(dict(mixed, touching=[bad]), isolated, views)
    incoming = {1: [9, 9], 2: [14], 5: [14]}
    owners = {14: [10, 13], 9: []}
    env["iter_function_entries"] = owners.get
    env["idautils"].DataRefsTo = lambda target: incoming.get(target, [])
    env["ida_bytes"].has_xref = incoming.__contains__
    env["ida_bytes"].next_that = lambda ea, end, pred: next(
        (i for i in range(ea+1, end) if pred(i)), 0xffff)
    _worker_function("api_reviews.py", "_verification_referrers", env)
    reverse = dict(mixed, include_referrers=True)
    found, token = page(reverse, isolated, views)
    assert set(found) == set(matches) | {"14", "9", "10", "13"}
    incoming[1] = [9]
    assert page(reverse, isolated, views) == (found, token)
    incoming.pop(2)
    with pytest.raises(ValueError, match="changed"):
        page(dict(reverse, digest=token["digest"]), isolated, views)
    found2, token2 = page(reverse, isolated, views)
    assert found2 == found
    owners[14] = [10]
    with pytest.raises(ValueError, match="changed"):
        page(dict(reverse, digest=token2["digest"]), isolated, views)
    assert "13" not in page(reverse, isolated, views)[0]
    for bad in [dict(touching="0x1", include_referrers=True), dict(mixed, include_referrers=1)]:
        with pytest.raises(ValueError):
            page(bad, isolated, views)
    refs = {1: [9, 9], 3: [14]}
    env["idautils"].DataRefsFrom = refs.get
    follow = dict(mixed, include_targets=True)
    full, state = page(follow, isolated, views)
    assert set(full) == {"1", "2", "3", "5", "9", "14"} and len(full) == 6
    refs[1] = [9]
    assert page(follow, isolated, views) == (full, state)
    refs[1], refs[3] = refs[3], refs[1]
    with pytest.raises(ValueError, match="changed"):
        page(dict(follow, digest=state["digest"]), isolated, views)
    refs[1] = []
    assert set(page(follow, isolated, views)[0]) == set(matches) | {"9"}
    assert page(mixed, isolated, views)[0] == matches
    for bad in [dict(touching="0x1", include_targets=True), dict(mixed, include_targets=1)]:
        with pytest.raises(ValueError):
            page(bad, isolated, views)
    sizes.clear()
    sizes[1] = 5
    with pytest.raises(ValueError, match="changed"):
        page(dict(items, digest=meta["digest"]), isolated, views)
    linked["a"]["related"] = []
    with pytest.raises(ValueError, match="changed"):
        page(dict(cursor, touching="0x1"), linked, {})
    records["b"]["note"] = "different"
    with pytest.raises(ValueError, match="changed"):
        page(tail, records, {})
    for invalid in [[], {"count": True}, {"count": 501}, {"offset": 1}, {"offset": -1},
                    {"digest": None}, {"limit": 1}]:
        with pytest.raises(ValueError):
            page(invalid, records, {})
    assert page({}, {}, {})[0] == []


def test_review_layout_reuse_requires_idb_identity():
    from types import SimpleNamespace as NS
    layout = _worker_function("api_analysis.py", "_referenced_layout",
                              {"ida_idaapi": NS(BADADDR=-1)})
    reads = []

    class Type:
        def __str__(self):
            return "Status"

        def iter_enum(self):
            reads.append(self.value)
            return [NS(name="ok", value=self.value)]

        is_ptr_or_array = is_udt = lambda self: False
        is_enum = is_typeref = lambda self: True
        get_size = lambda self: 4
        get_tid = lambda self: self.tid
        get_ordinal = lambda self: self.ordinal

    typ = Type()
    shared = {}

    def read(tid, value, ordinal=1):
        typ.tid, typ.value, typ.ordinal = tid, value, ordinal
        return layout(typ, {None: shared})[1][1]

    assert read(5, 1) == read(5, 1) == [("ok", 1)]
    assert read(6, 2) == [("ok", 2)]
    assert read(-1, 3) != read(-1, 4)
    assert read(5, 5, 0) != read(5, 6, 0)
    shared.clear()
    assert read(5, 7) == [("ok", 7)]
    assert reads == [1, 2, 3, 4, 5, 6, 7]


def test_runtime_end_padding_needs_exclusive_unambiguous_metadata():
    from types import SimpleNamespace as NS
    ea, src = 0x1200, 0x1800
    record = {src: 0x100, src + 4: 0x200, src + 8: 0x900}
    ref = NS(type=1, user=False, frm=src)
    refs = [ref]
    padding = bytes([0xcc]) * 4
    raw = padding
    inner = set()
    pe = NS(inf_get_procname=lambda: "metapc", inf_is_64bit=lambda: True,
            inf_get_filetype=lambda: 1, f_PE=1)
    func = NS(end_ea=ea)
    seg = ".pdata"
    b = NS(is_align=lambda f: f == "align", is_data=lambda f: f == "data",
           has_user_name=lambda f: False, get_item_size=lambda p: 12 if p == src else len(raw),
           get_bytes=lambda p, n: raw, get_item_head=lambda p: p, get_dword=record.get,
           get_flags=lambda p: p, is_code=lambda p: p == 0x1100, is_loaded=lambda p: p == 0x1900,
           has_xref=inner.__contains__)
    check = _worker_function("api_decomp_scan.py", "_runtime_end_padding", dict(
        ida_ida=pe, ida_bytes=b, ida_nalt=NS(get_imagebase=lambda: 0x1000, has_ti=lambda p: False),
        ida_xref=NS(dr_O=1), idautils=NS(XrefsTo=lambda p, flags: refs),
        ida_segment=NS(getseg=lambda p: seg, get_segm_name=lambda s: s),
        ida_funcs=NS(get_func=lambda p: func)))
    assert check(ea, "data")
    raw = padding[:1]
    assert not check(ea, "data")
    assert check(ea, "data", minimum=1)
    raw = padding
    raw += bytes.fromhex("66 66 0f 1f 84 00 00 00 00 00")
    assert check(ea, "align") and not check(ea, "data")
    raw = padding + bytes([0xc3])
    assert not check(ea, "align")
    raw = padding
    refs.append(NS(type=2))
    assert not check(ea, "align")
    refs.pop()
    inner.add(ea + 1)
    assert not check(ea, "align")
    inner.clear()
    for obj, attr, value in [(ref, "user", True), (ref, "type", 2), (func, "end_ea", ea + 1),
                             (pe, "f_PE", 2), (b, "has_user_name", lambda f: True)]:
        old = getattr(obj, attr)
        setattr(obj, attr, value)
        assert not check(ea, "align")
        setattr(obj, attr, old)
    record[src + 4] += 1
    assert not check(ea, "align")
    record[src + 4] -= 1
    seg = ".rdata"
    assert not check(ea, "align")


def test_alignment_xchg_ax_ax_is_a_bounded_x86_nop():
    from types import SimpleNamespace as NS
    arch = "metapc"
    raw = bytes.fromhex("cc 66 90 90")
    check = _worker_function("api_coverage.py", "alignment_evidence", dict(
        ida_ida=NS(inf_get_procname=lambda: arch),
        ida_bytes=NS(get_item_size=lambda p: len(raw), get_bytes=lambda p, n: raw[p:p+n]),
        ida_ua=NS(insn_t=NS, decode_insn=lambda ins, p: 0)))
    assert check(0) is None
    arch = "arm"
    assert check(0)
    arch = "metapc"
    raw = b"\xcc" * 65535 + b"\x66\x90"
    assert check(0) is None
    raw += b"\xc3"
    assert "0x10001" in check(0)
    for raw in (b"\x66", b"\x66\x91", b"\x66\xc3"):
        assert check(0)


def test_runtime_alignment_preview_and_metadata_guards(monkeypatch):
    from types import SimpleNamespace as NS
    import sys
    import pytest
    monkeypatch.setitem(sys.modules, "fixture.api_decomp_scan", NS(_runtime_end_padding=lambda *a, **k: True))
    head = 0x1011
    protected = set()
    align = Mock(return_value=False)
    never = lambda *a: False
    env = dict(__package__="fixture", IDAError=ValueError, parse_address=lambda s: int(s, 16),
               ida_bytes=NS(get_flags=int, get_item_head=int, get_item_size=lambda e: 15,
                            is_byte=bool, is_loaded=bool, get_original_byte=lambda e: 204,
                            has_name=never, has_cmt=protected.__contains__, has_extra_cmts=never,
                            is_off=lambda f, n: f == head+9, is_manual=never, create_align=align),
               ida_funcs=NS(get_fchunk=never, get_func=lambda e: NS(start_ea=e)),
               ida_segment=NS(getseg=lambda e: NS(end_ea=0x2000, perm=1), SEGPERM_EXEC=1),
               ida_nalt=NS(get_refinfo=never, refinfo_t=object, has_ti=never),
               idautils=NS(DataRefsTo=lambda e: [0x3000], DataRefsFrom=lambda e: []),
               _undoable=lambda result, apply: apply())
    check = _worker_function("api_formats.py", "_align_runtime_padding", env)
    args = ([hex(head)], 0x3000, 0x300c)
    assert check(*args, True)["rows"][0]["size"] == 15
    with pytest.raises(ValueError):
        check([hex(head)] * 2, 0x3000, 0x300c, False)
    with pytest.raises(ValueError):
        check([hex(head)], 0x3001, 0x3010, False)
    protected.add(head+8)
    with pytest.raises(ValueError):
        check(*args, False)
    protected.clear()
    align.assert_not_called()
    with pytest.raises(ValueError, match="Could not align"):
        check(*args, False)
    align.assert_called_once_with(head, 15, 4)

    suffix = head + 21
    nop = bytes.fromhex("66 66 0f 1f 84 00 00 00 00 00")
    sdk = env["ida_bytes"]
    sdk.is_align = lambda f: f == suffix
    sdk.get_item_size = lambda e: 21 if e == head else 10
    sdk.get_original_byte = lambda e: nop[e-suffix] if e >= suffix else 204
    env["ida_nalt"].get_alignment = lambda e: 4
    env["_bytes"] = lambda ea, length: nop
    row, = check(*args, True)["rows"]
    assert row == dict(addr=hex(head), size=15, nop=hex(suffix), retained_bytes=6,
                       next_function=hex(suffix + 10), pdata="0x3000")
    protected.add(suffix-1)
    with pytest.raises(ValueError, match="Protected"):
        check(*args, False)
    protected.clear()
    sdk.get_original_byte = lambda e: 204
    with pytest.raises(ValueError):
        check(*args, False)
    align.assert_called_once_with(head, 15, 4)


def test_switch_table_status_checks_storage_owner_and_case_targets():
    from types import SimpleNamespace as NS
    import re
    info = NS(jumps=0x200, flags=1, elbase=0x1000, get_shift=lambda: 0,
              get_jtable_element_size=lambda: 4, get_jtable_size=lambda: 3, defjump=0x1080)
    meta = NS(get_switch_info=lambda site: info, get_imagebase=lambda: 0x1000,
              SWI_ELBASE=1, SWI_INDIRECT=2, SWI_SIGNED=4, SWI_SUBTRACT=8,
              SWI_CUSTOM=16, SWI_SELFREL=32, SWI_JMPINSN=64, SWI_DEF_IN_TBL=128)
    refs = {0x1010, 0x1020}
    mapped = {0x1010, 0x1020}
    raw = bytes.fromhex("10000000 20000000 10000000")
    sdk = NS(get_item_size=lambda e: 12, get_flags=int, is_code=bool, is_loaded=bool,
             get_bytes=lambda ea, size: raw)
    sources = [0x115]
    check = _worker_function("api_decomp_scan.py", "_switch_table_status", dict(
        re=re, BAD=0xffff, ida_nalt=meta, ida_bytes=sdk,
        ida_ida=NS(f_PE=1, inf_get_filetype=lambda: 1),
        ida_funcs=NS(get_func=lambda e: NS(start_ea=e & ~0xff)),
        idautils=NS(DataRefsTo=lambda e: sources, CodeRefsFrom=lambda *a: refs),
        ida_xref=NS(calc_switch_cases=lambda *a: NS(targets=mapped))))
    args = (0x200, "jpt_110")
    assert check(0x200, "off_110") is None
    assert check(0x201, "jpt_110") == "unverified"
    assert check(*args) == "direct"
    info.flags |= meta.SWI_INDIRECT
    assert check(*args) == "indirect"
    mapped.remove(0x1020)
    assert check(*args) == "indirect_extra_targets"
    info.defjump = 0x1020
    assert check(*args) == "indirect"
    mapped.add(0x1030)
    assert check(*args) == "case_mismatch"
    refs.add(0x1030)
    assert check(*args) == "xref_mismatch"
    sources.append(0x220)
    assert check(*args) == "unverified"
    sources.pop()
    sdk.is_loaded = lambda p: p != 0x20b
    assert check(*args) == "unverified"
    sdk.is_loaded = bool
    info.flags |= meta.SWI_CUSTOM
    assert check(*args) == "unverified"


def test_pe_metadata_preserves_unowned_code():
    from types import SimpleNamespace as NS
    edit = _worker_function("api_formats.py", "_pe_edit", dict(
        ida_bytes=NS(get_flags=int, get_item_head=int, is_code=lambda f: True),
        ida_funcs=NS(get_func=lambda e: None)))
    for materialize in (False, True):
        assert edit(0x1000, "eat", 4, True, "name", materialize) == dict(skipped="code at data head")


def test_verification_plan_counts_page_only_without_checking_evidence():
    plan = _worker_function("api_reviews.py", "_verification_plan", {})
    records = {k: {"finding": {"function": fn, "rule": rule}} for k, fn, rule in [
        ("a", "0x1", "warning"), ("b", None, "global_name"),
        ("c", "0x1", "warning"), ("d", "0x2", "warning")]}
    page = dict(offset=0, next_offset=3, records_total=4, digest="snapshot")
    full = plan(["a", "b", "c"], records, page, False)
    assert full == dict(page, selected=3, plan_only=True, standalone=1, functions=1,
                        by_function={"0x1": 2}, by_rule={"warning": 2, "global_name": 1})
    assert "by_function" not in plan(["a"], records, page, True)
    assert "selected" not in page
