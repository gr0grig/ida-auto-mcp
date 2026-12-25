"""Deterministic checks for opt-in audit evidence and scan continuation."""
import ast
from collections import Counter, defaultdict
from pathlib import Path
import sys
from types import SimpleNamespace as Obj

import pytest


class TimedOut(Exception):
    pass


class Cancelled(Exception):
    pass


@pytest.fixture
def scanner(monkeypatch):
    # Reuse the production scanner without booting IDA or introducing a real clock.
    path = Path(__file__).parents[1] / "src/ida_multi_mcp/ida_mcp/api_decomp_scan.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    nodes = [ast.ImportFrom(module="__future__", names=[ast.alias(name="annotations")], level=0)]
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name == "Inspection":
            nodes.append(node)
        if isinstance(node, ast.FunctionDef) and node.name in ("decomp_scan", "_data_audit_rows"):
            node.decorator_list = []
            nodes.append(node)
    reviews = Obj(ReviewFilter=lambda include: Obj(records={}, omitted=0, cache={}, visible=lambda row: True))
    monkeypatch.setitem(sys.modules, "fixture.api_reviews", reviews)
    monkeypatch.setitem(sys.modules, "fixture.api_coverage", Obj(interior_evidence=lambda ea: ()))
    bindings = dict(__package__="fixture", BAD=2**64 - 1, Counter=Counter, defaultdict=defaultdict, Finding=dict,
                    CancelledError=Cancelled, IDASyncError=TimedOut, parse_address=lambda addr: int(addr, 16),
                    _select=lambda kinds, remnants: ({"placeholder_name"}, set()), DATA_AUDIT=set(),
                    operation_progress=lambda *args, **kwargs: None, time=Obj(monotonic=lambda: 0),
                    ida_ida=Obj(inf_get_procname=lambda: "metapc"),
                    ida_funcs=Obj(get_func=lambda addr: Obj(start_ea=addr)))
    exec(compile(ast.fix_missing_locations(ast.Module(body=nodes, type_ignores=[])), str(path), "exec"), bindings)
    return bindings


@pytest.mark.parametrize("kind", ["deadline", "native", "cancel"])
def test_resume_at_first_unfinished_function(scanner, kind):
    attempted = []

    def inspect(self, use_cache):
        attempted.append(self.ea)
        if self.ea == 0x20:
            if kind == "native":
                raise TimedOut("timeout")
            if kind == "cancel":
                raise Cancelled("cancelled")
        self.add("placeholder_name", self.ea, "example")

    scanner["Inspection"].inspect = inspect
    if kind == "deadline":
        scanner["time"].monotonic = lambda: len(attempted)
    args = dict(addrs=["0x10", "0x20", "0x30"], timeout_sec=1)
    if kind == "cancel":
        with pytest.raises(Cancelled):
            scanner["decomp_scan"](**args)
        return
    page = scanner["decomp_scan"](**args)
    assert page["timed_out"] and page["next_offset"] == page["functions_scanned"] == 1
    assert page["counts"] == {"placeholder_name": 1}
    if kind == "native":
        assert page["errors"] == [{"addr": "0x20", "error": "timeout"}]
    scanner["time"].monotonic = lambda: 0
    if kind == "native":
        repeated = scanner["decomp_scan"](**args, offset=1)
        assert repeated["next_offset"] == 1
        tail = scanner["decomp_scan"](**args, offset=1, skip_failed=repeated["errors"])
        assert tail["errors"] == page["errors"] and tail["functions_skipped"] == 1
        assert tail["functions_scanned"] == 1 and tail["next_offset"] is None
        assert [x["ea"] for x in tail["findings"]] == ["0x30"]
    kind = "retry"
    retry = scanner["decomp_scan"](**args, offset=page["next_offset"])
    assert [r["ea"] for r in retry["findings"]] == ["0x20", "0x30"]
    assert not retry["timed_out"] and retry["next_offset"] is None


def test_boundary_and_aggregate_evidence(scanner):
    scanner.update(ida_xref=Obj(fl_CN=1, fl_CF=2),
                   idautils=Obj(FuncItems=lambda entry: [entry + 2], XrefsFrom=lambda ea, flags: [
                       Obj(type=1, to=0x1020), Obj(type=2, to=0x1000), Obj(type=3, to=0x1030)]),
                   enclosing_named_aggregate=lambda ea: (ea - 8, "Entries[4]"))
    scanner["ida_funcs"].get_func = lambda ea: Obj(start_ea=0x1000)
    scan = scanner["Inspection"](Obj(start_ea=0x800), {"function_inside_data", "function_boundary"}, set())
    scan.inspect()
    assert [(r["rule"], r["ea"]) for r in scan.rows.values()] == [
        ("function_inside_data", "0x800"), ("function_boundary", "0x802")]


def test_opt_in_lifetimes_and_signature_evidence(scanner):
    rules = {"stack_offset_conflict", "local_lifetime_conflict", "unused_argument",
             "unused_return", "image_base_offset", "prototype_mismatch"}
    scan = scanner["Inspection"](Obj(start_ea=0x1000), rules, set())
    scanner.update(hx=Obj(cot_var=1, cot_num=2, cot_call=3, cot_obj=4, cot_add=5, cot_idx=6, cit_expr=7, cot_ref=8),
                   _declared_type=lambda ea: Obj(is_func=lambda: True, equals_to=lambda other: False),
                   _bare=lambda e: e, _text=lambda e, cf: "sample()", _number=lambda e: 0x4321,
                   ida_nalt=Obj(get_imagebase=lambda: 0x400000),
                   ida_bytes=Obj(is_mapped=lambda ea: ea == 0x404321))
    call = Obj(ea=0x1004, op=3, type=Obj(is_void=lambda: False))
    scan.cf = Obj(type="int f()", treeitems=[Obj(op=7, cinsn=Obj(cexpr=call))], get_stkoff_delta=lambda: 8)
    scan.locals = [Obj(is_arg_var=True, name="unused"),
                   Obj(is_arg_var=False, name="first", width=4, is_stk_var=lambda: True, get_stkoff=lambda: 8),
                   Obj(is_arg_var=False, name="second", width=4, is_stk_var=lambda: True, get_stkoff=lambda: 10)]
    scan.parents = {1: Obj(op=5,x=Obj(op=4,obj_ea=0x400000))}
    exprs = [Obj(ea=ea, op=1, v=Obj(idx=idx)) for ea, idx in [(10, 1), (12, 2), (14, 1)]]
    exprs.append(Obj(op=2, ea=0x1001, index=1))
    scan.audit(exprs)
    assert {r["rule"] for r in scan.rows.values()} == rules
    scan.rows.clear()
    scan.parents[1].x.obj_ea = 0x401000  # mapped displacement alone is insufficient
    exprs[1].ea = 20
    scan.audit(exprs)
    assert {r["rule"] for r in scan.rows.values()} == rules - {"image_base_offset", "local_lifetime_conflict"}


def test_literal_name_requires_a_reference(scanner):
    scanner.update(ida_bytes=Obj(get_flags=lambda ea: 1, is_data=bool, is_align=lambda f: False,
                                 is_strlit=bool, has_dummy_name=bool),
                   ida_name=Obj(get_ea_name=lambda ea: "asc_3000"),
                   AUTO_DATA=Obj(fullmatch=lambda name: True),
                   idautils=Obj(DataRefsTo=lambda ea: []), enclosing_named_aggregate=lambda ea: None)
    lookup = scanner["_data_audit_rows"]
    assert not list(lookup(0x3000, {"global_auto_name"}))
    scanner["idautils"].DataRefsTo = lambda ea: [0x1001]
    row, = lookup(0x3000, {"global_auto_name"})
    assert row["subject"] == "asc_3000" and "0x1001" in row["evidence"]
