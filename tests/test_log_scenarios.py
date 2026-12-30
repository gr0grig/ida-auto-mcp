"""Synthetic reproductions of repeated Hex-Rays nodes and atomic readback."""

from types import SimpleNamespace as Obj
from typing import Annotated
from unittest.mock import Mock
import sys

import pytest

from test_review_10 import _worker_function


def test_four_callers_eight_nodes_seven_physical_sites(monkeypatch):
    nodes = {}
    for ea in range(4):
        nodes[ea] = [Obj(op=1, ea=site, cexpr=Obj(x="callback")) for site in (2*ea, 2*ea+1)]
    nodes[3][-1].ea = 6
    m = Obj(call_analysis=lambda cf, expr: {}, call_source=lambda fn: (fn, "field"), corrected_pointer=None)
    monkeypatch.setitem(sys.modules, "fixture.recovery_extended", m)
    setter = Mock(return_value=[])
    progress = Mock()
    instance = dict(__package__="fixture", Annotated=Annotated, IDAError=ValueError,
                    operation_progress=progress,
                    tool=lambda f: f, idasync=lambda f: f, _entries=lambda *a: (list(nodes), False),
                    _tree=lambda ea: Obj(treeitems=nodes[ea]), _bare=lambda fn: fn,
                    hx=Obj(cot_call=1), BAD=-1, ti=Obj(tinfo_t=object),
                    ida_nalt=Obj(get_op_tinfo=lambda *a: False), _text=lambda expr, cf: expr.x,
                    api_types=Obj(set_type=Obj(__wrapped__=setter)))
    infer = _worker_function("api_workflow.py", "apply_call_types", instance)
    page = infer(list(nodes), timeout_sec=600)
    assert [c.args[0] for c in progress.call_args_list[:-1]] == list(nodes)
    progress.assert_called_with(phase="preview_calls", matched_sites=7, edits_total=7)
    assert len(page["evidence"]) == 7
    assert [row["addr"] for row in setter.call_args.args[0]] == list(map(hex, range(7)))
    assert setter.call_args.kwargs["atomic_calls"]
    nodes[3][-1].cexpr.x = "other"
    with pytest.raises(ValueError, match="Conflicting inferred calls at 0x6"):
        infer(list(nodes), preview=False)
    assert setter.call_count == 1


@pytest.mark.parametrize("difference", ["", "type", "expression", "result_view", "missing_required"])
def test_verify_every_ctree_copy_before_accepting_operand(difference):
    ptr = Mock()
    ptr.get_pointed_object.return_value = Obj(
        is_vararg_cc=lambda: difference == "missing_required",
        get_rettype=lambda: Obj(is_ptr=lambda: False),
        get_nargs=lambda: 0, get_func_details=lambda params: True,
    )
    stored = Mock()
    stored.equals_to.return_value = True
    def node(second):
        sig = Mock()
        sig.equals_to.return_value = not (second and difference == "type")
        class Arguments(list):
            functype = sig
            size = list.__len__
        expr = Obj(a=Arguments(), type="char *" if second and difference == "result_view" else "int",
                   dstr=lambda: "b" if second and difference == "expression" else "a")
        return Obj(op=1, ea=10, cexpr=expr)
    tree = Obj(treeitems=[node(False), node(True)], get_pseudocode=lambda: None)
    nalt = Mock()
    nalt.get_op_tinfo.side_effect = [True, False]
    env = dict(_callsite_edit=lambda e: (10, 0, ptr, None, None),
               ida_hexrays=Obj(cot_call=1, mark_cfunc_dirty=lambda ea: None),
               ida_typeinf=Obj(tinfo_t=lambda: stored), ida_nalt=nalt,
               decompile_checked=lambda *a, **k: tree, IDAError=ValueError)
    env["ida_typeinf"].func_type_data_t = lambda: [Obj(flags=0)]
    env["ida_typeinf"].FAI_HIDDEN = 1
    env["compat"] = Obj(variadic_minimum=_worker_function("compat.py", "variadic_minimum", env))
    env["_callsite_count_mismatch"] = _worker_function("api_types.py", "_callsite_count_mismatch", env)
    env["_calls_by_site"] = _worker_function("api_types.py", "_calls_by_site", env)
    group = _worker_function("api_types.py", "_set_callsite_group", env)
    row, = group([dict(kind="callsite", addr="0xa", ty="callback")])
    assert row["ok"] == (not difference), row
    if difference:
        nalt.del_op_tinfo.assert_called_once_with(10, 0)
        assert row["applied"] is False and row["status"] == "failed"
        assert "Fresh pseudocode" in row["error"]
        if difference == "missing_required":
            assert "Unexpected argument count 0" in row["error"]
    else:
        nalt.del_op_tinfo.assert_not_called()


def test_catalogue_review_limits(tmp_registry):
    from ida_auto_mcp.server import IdaAutoMcpServer
    srv = IdaAutoMcpServer(tmp_registry.registry_path)
    tools = srv.server.registry.methods["tools/list"]()["tools"]
    local = next(t for t in tools if t["name"] == "local_evidence")
    detail = local["inputSchema"]["properties"]["detail"]
    assert detail["type"] == "string" and detail["enum"] == ["full", "assignments", "bindings"]
    schema = next(t for t in tools if t["name"] == "review_batch")
    for field, limit in (("items", 100), ("reconfirm", 500), ("forget", 500)):
        prop = schema["inputSchema"]["properties"][field]
        assert prop["minItems"] == 1 and prop["maxItems"] == limit


def test_review_batch_same_site_matches_reference():
    match = _worker_function("api_reviews.py", "_review_matches", {})
    rows = [dict(subject=f"v{i % 25}", evidence=f"type {i // 25}") for i in range(500)]
    indexes = {}
    site = (1, 2, "local_name")
    for item in rows + [{}, {"subject": "v1"}, {"evidence": "type 3"},
                        {"subject": "missing"}, {"subject": ["bad"]}]:
        expected = [r for r in rows if (not item.get("subject") or r["subject"] == item["subject"])
                    and (not item.get("evidence") or r["evidence"] == item["evidence"])]
        assert list(match(rows, item, site, indexes)) == expected
    assert len(indexes) == 3
    for other in ((2, 2, "local_name"), (1, 3, "local_name"), (1, 2, "argument_name"), None):
        duplicates = rows + [rows[0]]
        assert match(duplicates, rows[0], other, indexes) == [rows[0], rows[0]]
    assert not match(rows[:2], rows[3], site, {})
    assert not match(rows, dict(subject="stale"), site, indexes)


def test_cpuid_requires_exact_asm_output():
    machine = Obj(inf_get_procname=lambda: "metapc", inf_is_64bit=lambda: True)
    ua = Obj(insn_t=lambda: Obj(get_canon_mnem=lambda: "cpuid"), decode_insn=lambda *_: 2)
    env = dict(ida_ida=machine, ida_bytes=Obj(get_item_head=lambda ea: ea & ~1),
               ida_ua=ua, hx=Obj(get_mreg_name=lambda r, w: r), BAD=-1)
    check = _worker_function("api_decomp_scan.py", "Inspection", env).has_machine_register_source
    obj = Obj(asm_eas={10})

    def output(reg, width=8, ea=11):
        return check(obj, Obj(width=width, get_reg1=lambda: reg, defea=ea))

    assert all(output(reg) for reg in ("rax", "rbx", "rcx", "rdx"))
    assert not output("r8") and not output("rax", 4) and not output("rax", ea=13)
    assert not output("rax", ea=-1)
    machine.inf_is_64bit = lambda: False
    assert not output("rax") and output("eax", 4)
    ua.decode_insn = lambda *_: 0
    assert not output("eax", 4)


@pytest.mark.parametrize("size", [3, 8, 500])
def test_review_exact_empty_subject_with_shared_index(size):
    match = _worker_function("api_reviews.py", "_review_matches", {})
    rows = [dict(subject=f"lvar {i}", evidence="same") for i in range(size - 1)]
    rows.append(dict(evidence="same"))
    indexes = {}
    site = (1, 2, "argument_name")
    item = dict(subject="", evidence="same")
    assert list(match(rows, item, site, indexes)) == rows
    assert list(match(rows, item, site, indexes, exact_subject=True)) == rows[-1:]
    assert list(match(rows, dict(item, subject="lvar 0"), site, indexes, exact_subject=True)) == rows[:1]
    assert list(match(rows, item, site, indexes)) == rows


@pytest.mark.parametrize("size", [3, 8, 500])
@pytest.mark.parametrize("rule,suffix", [("warning", ". Reaching comparisons and input writes"),
                                         ("call_signature", ". Target "), ("local_name", ". Target ")])
def test_saved_scope_index_matches_previous_selection(size, rule, suffix):
    env = {}
    for name in ("_scope", "_extension_suffix", "_extended", "_review_matches", "_saved_matches"):
        env[name] = _worker_function("api_reviews.py", name, env)
    base = dict(function="0x1", ea="0x2", rule=rule, evidence="passes 1")
    rows = [dict(base, subject=f"v{i}", evidence="passes 1" + suffix + str(i)) for i in range(size)]
    rows += [dict(base, global_ea="0x4"), dict(base, subject="v1"), dict(rows[0])]
    rows += [dict(base, evidence=f"passes {i}") for i in range(10, 25)]
    site, indexes = (1, 2, rule), {}
    for item in [base, dict(base, subject=""), dict(base, subject="v0"), dict(base, subject="v1"),
                 dict(base, subject="v2"), dict(base, subject="missing"), dict(base, evidence="passes 10"),
                 dict(base, global_ea="0x4"), dict(base, global_ea="0x5"), rows[0]]:
        for candidates, key in [(rows, site), (rows[:3], None)]:
            old = env["_review_matches"](candidates, item, key, {})
            expected = [r for r in old if env["_scope"](r) == env["_scope"](item)]
            if not expected:
                expected = [r for r in candidates if env["_extended"](item, r)]
            assert list(env["_saved_matches"](candidates, item, key, indexes)) == expected
    assert (("legacy", site) in indexes) == (rule != "local_name")
    nested = dict(base, evidence="passes 1" + suffix + "first")
    updated = dict(base, evidence=nested["evidence"] + suffix + "more")
    assert env["_saved_matches"]([updated, updated] + rows, nested, site, {}) == (
        [] if rule == "local_name" else [updated, updated])


@pytest.mark.skipif(sys.platform != "win32", reason="Windows owner notifications")
@pytest.mark.parametrize("orphaned", [False, True])
def test_worker_owner_loss_preserves_close_failure(orphaned):
    import os
    import subprocess
    import uuid
    from ida_auto_mcp.idalib_win_close import ENV_NAME, OWNER_PID

    script = """
import os, sys, threading
from ida_auto_mcp.idalib_win_close import watch_for_close, request_close, ENV_NAME
done = threading.Event()
class Server:
    _running = True
    def stop(self):
        print('shutdown-stage=native-close', file=sys.stderr, flush=True)
        done.set()
watch_for_close(Server())
if sys.argv[1] == 'False':
    assert request_close(os.environ[ENV_NAME], os.getpid())
assert done.wait(5)
sys.exit(77)
"""
    env = dict(os.environ)
    env[ENV_NAME] = uuid.uuid4().hex
    env[OWNER_PID] = "4294967294" if orphaned else str(os.getpid())
    result = subprocess.run([sys.executable, "-B", "-c", script, str(orphaned)],
                            env=env, capture_output=True, timeout=15)
    assert result.returncode == 77, result.stderr
    assert (b"shutdown-stage=native-close" in result.stderr) == (not orphaned)


@pytest.mark.parametrize("size", [3, 10, 500])
def test_review_failure_preview_preserves_matches_and_total_order(size):
    env = {}
    match = _worker_function("api_reviews.py", "_review_matches", env)
    preview = _worker_function("api_reviews.py", "_review_preview", env)
    rows = [dict(subject=f"v{i}", evidence=f"type {i}") for i in range(size)]
    before = [r.copy() for r in rows]
    site, indexes = (1, 2, "local_name"), {}
    for row in reversed(rows):
        item = dict(row, evidence="old")
        assert not match(rows, item, site, indexes)
        shown = preview(rows, [], item, site, indexes)
        assert shown[0] is row and len({id(x) for x in shown}) == 3
        assert not match(rows, item, site, indexes)
    assert rows == before
    assert len(indexes) == (2 if size >= 8 else 0)
    assert preview(rows, [], {"subject": "gone"}, site, indexes) == rows[:3]
    assert preview(rows, [], {}, site, indexes) == rows[:3]
    duplicates = rows + [rows[-1].copy()]
    hits = match(duplicates, rows[-1], site, {})
    assert len(hits) == 2
    assert preview(duplicates, hits, rows[-1], site, {}) == [*hits, rows[0]]
