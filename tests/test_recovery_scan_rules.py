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
    path = Path(__file__).parents[1] / "src/ida_auto_mcp/ida_mcp/api_decomp_scan.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    nodes = [ast.ImportFrom(module="__future__", names=[ast.alias(name="annotations")], level=0)]
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name == "Inspection":
            nodes.append(node)
        if isinstance(node, ast.FunctionDef) and node.name in ("decomp_scan", "_read_scan_page", "_save_scan_page", "_data_audit_rows", "_check_finding_offset", "_continuation"):
            node.decorator_list = []
            nodes.append(node)
    reviews = Obj(ReviewFilter=lambda include: Obj(records={}, omitted=0, cache={}, review_errors={}, visible=lambda row: True))
    monkeypatch.setitem(sys.modules, "fixture.api_reviews", reviews)
    monkeypatch.setitem(sys.modules, "fixture.api_coverage", Obj(interior_evidence=lambda ea: ()))
    bindings = dict(_warm_state={}, _page_revision=lambda: None, _prime_selection=lambda *args: (0, True), _rules_version=lambda: "test", __package__="fixture", BAD=2**64 - 1, Counter=Counter, defaultdict=defaultdict, Finding=dict,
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
        scanner["time"].monotonic = lambda: len(attempted) / 2  # two fresh inspections per new entry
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


def test_warning_trace_preserves_both_passes_and_duplicate_sites(scanner):
    scanner["_select"] = lambda kinds, remnants: ({"warning"}, set())
    warnings = []
    cf = Obj(get_warnings=lambda: warnings)
    passes = iter(([13, 46, 46], []))

    def inspect(self, use_cache):
        warnings[:] = [Obj(ea=0x44, id=i) for i in next(passes)]
        self.cf = cf

    scanner["Inspection"].inspect = inspect
    scanner["_ctree_digest"] = lambda cf: str(len(cf.get_warnings()))
    page = scanner["decomp_scan"](addrs=["0x40"], kinds="warning", verify_stability=True,
                                  trace_warnings=True)
    assert page["partial"] and page["unstable_functions"] == ["0x40"]
    assert page["warning_trace"] == [
        {"addr": "0x40", "passes": [[["0x44", 13], ["0x44", 46], ["0x44", 46]], []]}]
    assert not page["findings"]


def test_repeat_exposes_unstable_ctree(scanner):
    passes = iter(("before", "after"))
    def inspect(self, use_cache):
        assert not use_cache
        self.cf = next(passes)
        self.add("placeholder_name", self.ea, self.cf)
    scanner["Inspection"].inspect = inspect
    scanner["_ctree_digest"] = lambda cf: cf
    page = scanner["decomp_scan"](addrs=["0x40"], verify_stability=True)
    assert page["partial"] and page["unstable_functions"] == ["0x40"]
    assert page["ctree_digests"] == {"0x40": "after"}
    assert [r["evidence"] for r in page["findings"]] == ["after"]


def test_inferred_type_diagnostic_is_not_an_explicit_edit():
    path = Path(__file__).parents[1] / "src/ida_auto_mcp/ida_mcp/api_reviews.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    body = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "_variation"]
    env = {}
    exec(compile(ast.Module(body=body, type_ignores=[]), str(path), "exec"), env)
    original = dict(explicit="fixed", inferred="array1")
    changed = dict(explicit="fixed", inferred="array2")
    assert "Inferred local types" in env["_variation"](original, changed)
    assert not env["_variation"](original, dict(changed, explicit="renamed"))
    assert not env["_variation"](None, changed)


@pytest.mark.parametrize("step, expected", [(128, [-16]), (256, None), (None, None)])
def test_vector_loop_requires_proven_step(step, expected):
    path = Path(__file__).parents[1] / "src/ida_auto_mcp/ida_mcp/recovery_evidence.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    body = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "_vector_store_loop"]
    def op(ea, n):
        if ea == 8:
            return ("rcx", "r9")[n]
        if ea == 9:
            return "[rcx-10h]"
        return "[rcx]" if ea == 1 else f"[rcx+{(ea-1)*16:X}h]"
    mock = Obj(print_insn_mnem=lambda ea: {8:"add",10:"jnz"}.get(ea,"movups"),
               print_operand=op, get_operand_value=lambda ea,n: 1 if ea == 10 else 9,
               get_operand_type=lambda ea,n: 1)
    env = dict(idc=mock, idautils=Obj(Heads=range), _constant_before=lambda *a, **k: step,
               ida_ua=Obj(o_reg=1, o_imm=2, insn_t=Obj, decode_insn=lambda *_: True),
               _accesses=lambda ins: (set(), {}), re=__import__("re"))
    exec(compile(ast.Module(body=body, type_ignores=[]), str(path), "exec"), env)
    assert env["_vector_store_loop"](8, "rcx") == expected


@pytest.mark.parametrize("second, expected", [("_errno()", False), ("factory(2)", True)])
def test_same_expression_does_not_hide_different_factory_arguments(monkeypatch, second, expected):
    path = Path(__file__).parents[1] / "src/ida_auto_mcp/ida_mcp/pointer_evidence.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    body = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in {"repeated_pointers", "_uncast", "_indexed_role", "_tail_link"}]
    env = dict(__package__="fixture", ida_idaapi=Obj(BADADDR=-1),
               h=Obj(cot_asg=1,cot_var=2,cot_cast=3,cot_call=4,cot_ref=5,cot_add=6,get_mreg_name=lambda *args: "rcx"),
               _branch_uses=lambda *args: ([Obj(cexpr=Obj(ea=16))],0,[(None,8)]))
    monkeypatch.setitem(sys.modules, "fixture", Obj(ctree_repairs=Obj()))
    monkeypatch.setitem(sys.modules, "fixture.utils", Obj(local_id=lambda *args: "v1"))
    monkeypatch.setitem(sys.modules, "fixture.recovery_evidence", Obj(block_copy_offsets=lambda *args: None))
    monkeypatch.setitem(sys.modules, "ida_lines", Obj(tag_remove=lambda s:s))
    exec(compile(ast.Module(body=body, type_ignores=[]), str(path), "exec"), env)
    x = Obj(op=2,type=Obj(is_ptr=lambda:True),v=Obj(idx=0))
    def expr(ea, source):
        return Obj(op=1, cexpr=Obj(ea=ea,x=x,y=Obj(op=4,print1=lambda cf:source,type="int *")))
    var = Obj(is_reg1=lambda:True,is_arg_var=False,get_reg1=lambda:1,width=8)
    cf = Obj(entry_ea=8,get_lvars=lambda:[var],
             treeitems=[expr(8, "factory(1)" if expected else "_errno()"),expr(16, second)])
    renders = []
    for item in cf.treeitems:
        rhs = item.cexpr.y
        render = rhs.print1
        rhs.print1 = lambda cf, fn=render: renders.append(fn(cf)) or renders[-1]
    run = env["repeated_pointers"]
    assert bool(list(run(cf))) == expected
    assert len(renders) == 2
    renders.clear()
    first, last = (item.cexpr for item in cf.treeitems)
    assert not list(run(cf, [first]))
    assert not list(run(cf, [first, first]))
    var.is_arg_var = True
    assert not list(run(cf))
    var.is_arg_var = False
    uses = env["_branch_uses"]
    env["_branch_uses"] = lambda *args: None
    assert not list(run(cf))
    assert not renders
    env["_branch_uses"] = lambda cf, idx, ea: uses() if ea > 16 else None
    third = expr(24, "_errno()").cexpr
    third.y = first.y
    fourth = expr(32, "_errno()").cexpr
    fourth.y = first.y
    found = list(run(cf, [first, last, third, fourth]))
    assert [r["site"] for r in found] == (["0x18", "0x20"] if expected else [])
    assert len(renders) == 4


def test_pointer_roles_preserve_cast_type_and_require_saved_result():
    path = Path(__file__).parents[1] / "src/ida_auto_mcp/ida_mcp/pointer_evidence.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    body = [node for node in tree.body if isinstance(node, ast.FunctionDef)
            and node.name in {"_uncast", "_indexed_role", "_tail_link"}]
    h = Obj(cot_var=1, cot_cast=2, cot_idx=3, cot_call=4, cot_memptr=5, cot_memref=6,
            cot_ref=7, cot_add=8, cot_num=9, cot_asg=10)
    env = dict(h=h, ida_idaapi=Obj(BADADDR=2**64 - 1))
    exec(compile(ast.Module(body=body, type_ignores=[]), str(path), "exec"), env)
    def var(i):
        return Obj(op=h.cot_var, v=Obj(idx=i))
    tail = Obj(op=h.cot_memptr, x=var(1), m=8)
    def indexed(name):
        class Pointer(Obj):
            def __str__(self):
                return self.name
        ptr = Pointer(name=name, is_ptr=lambda: True, get_pointed_object=lambda: Obj(get_size=lambda: 8))
        return env["_indexed_role"](Obj(op=h.cot_add, x=Obj(op=h.cot_cast, x=tail, type=ptr),
                                        y=var(2), type="void *"))
    assert indexed("A *") != indexed("B *")
    first = Obj(ea=1, y=Obj(op=h.cot_call))
    last = Obj(ea=2, y=tail)
    link = Obj(op=h.cot_asg, x=Obj(op=h.cot_idx, x=var(3), y=Obj(op=h.cot_num, numval=lambda: 1)), y=var(4))
    update = Obj(op=h.cot_asg, x=tail, y=var(4))
    block = [Obj(cexpr=e) for e in [last, link, update]]
    assert not env["_tail_link"](Obj(treeitems=[]), [first, last], (block, 0, [8]), 3)


def test_fresh_change_triggers_recheck_only_for_changed_entry(scanner):
    passes = iter(("before", "before", "after", "different"))
    def inspect(self, use_cache):
        assert not use_cache
        self.cf = next(passes)
        self.add("placeholder_name", self.ea, self.cf)
    scanner["Inspection"].inspect = inspect
    scanner["_ctree_digest"] = lambda cf: cf
    assert not scanner["decomp_scan"](addrs=["0x40"])["changed_ctrees"]
    page = scanner["decomp_scan"](addrs=["0x40"])
    assert page["changed_ctrees"] == page["unstable_functions"] == ["0x40"]
    assert page["partial"] and page["ctree_digests"] == {"0x40": "different"}


@pytest.mark.parametrize("stage", ["second", "filter", "budget"])
def test_resume_discards_unfinished_function_even_on_recheck(scanner, monkeypatch, stage):
    calls = []
    def inspect(self, use_cache):
        calls.append(self.ea)
        if len(calls) == 2 and stage == "second":
            raise TimedOut("second")
        self.cf = str(len(calls))
        self.add("placeholder_name", self.ea, "one")
        self.add("placeholder_name", self.ea + 1, "two")
    def visible(row):
        if row["evidence"] == "two":
            raise TimedOut("review")
        return True
    if stage == "filter":
        reviews = Obj(records={}, omitted=0, cache={}, review_errors={}, visible=visible)
        monkeypatch.setitem(sys.modules, "fixture.api_reviews", Obj(ReviewFilter=lambda include: reviews))
    scanner["Inspection"].inspect = inspect
    scanner["_ctree_digest"] = lambda cf: cf
    scanner["_warm_state"] = {"digests": {"0x40": "old"}}
    if stage == "budget":
        scanner["time"].monotonic = lambda: len(calls)
    page = scanner["decomp_scan"](addrs=["0x40"], timeout_sec=1)
    assert page["timed_out"] and page["next_offset"] == page["functions_scanned"] == 0
    assert not any(page[key] for key in ("counts", "findings", "ctree_digests", "changed_ctrees", "unstable_functions"))
    assert scanner["_warm_state"]["digests"] == {"0x40": "old"}
    assert len(calls) == (1 if stage == "budget" else 2)


def test_statistics_keep_unstable_functions_across_resume(monkeypatch):
    path = Path(__file__).parents[1] / "src/ida_auto_mcp/ida_mcp/api_decomp_scan.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    tree.body = [n for n in tree.body if getattr(n, "name", "") in {"_whole_stats", "recovery_stats"}]
    for node in tree.body:
        node.decorator_list = []
    def scan(**args):
        last = bool(args.get("offset"))
        changed = [] if last else ["0x40"]
        return dict(counts={"local_name": 1}, functions_scanned=1, functions_total=2,
                    next_offset=None if last else 1, errors=[], findings=[], next_finding_offset=None,
                    legacy_unverified=1,history_compared=int(last),history_warning=None if last else 'read failure',
                    changed_ctrees=changed, unstable_functions=changed)
    monkeypatch.setitem(sys.modules, "fixture.scan_history", Obj(database_key=lambda selection, v: repr((selection, v))))
    from contextlib import nullcontext
    monkeypatch.setitem(sys.modules, "fixture.ida_mcp.api_reviews", Obj(ReviewFilter=Obj(read_snapshot=nullcontext)))
    env = dict(__package__="fixture.ida_mcp", _rules_version=lambda: "test", GROUPS={}, Counter=Counter, KIND_HELP="", Annotated=__import__("typing").Annotated,
               ida_funcs=Obj(get_func_qty=lambda: 2), decomp_scan=Obj(__wrapped__=scan), time=Obj(monotonic=lambda: 0))
    exec(compile(tree, str(path), "exec"), env)
    stats = env["recovery_stats"]
    assert not stats(kinds="names")["page_complete"]
    first = stats(kinds="names", whole=True, max_pages=1)
    assert not first["complete"] and first["resume"]
    last = stats(kinds="names", whole=True, resume=first["resume"])
    assert last["resume"] is None and not last["complete"]
    assert last["unstable_functions"] == last["changed_ctrees"] == ["0x40"]
    assert last["coverage"][0]["functions_scanned"] == 2
    assert last["history_compared"] == 1 and last["history_warning"] == "read failure"
    assert last["legacy_unverified"] == 2
    env["IDAError"] = ValueError
    with pytest.raises(ValueError,match="continuation"):
        stats(kinds="names", whole=True, resume=dict(first["resume"], cursor={"offset": 0}))
    with pytest.raises(ValueError,match="Selection"):
        stats(kinds="names", whole=True, resume=first["resume"], strict_legacy=False)


def test_identical_ctree_with_different_findings_rechecks_and_rejects_stale_cursor(scanner):
    evidence = iter(("before", "before", "after", "after", "after"))
    def inspect(self, use_cache):
        self.cf = "constant"
        self.add("placeholder_name", self.ea, next(evidence))
    scanner["Inspection"].inspect = inspect
    scanner["_ctree_digest"] = lambda cf: cf
    scanner["IDAError"] = ValueError
    scan = scanner["decomp_scan"]
    before = scan(addrs=["0x40"])
    after = scan(addrs=["0x40"])
    assert before["ctree_digests"] == after["ctree_digests"]
    assert before["page_digest"] != after["page_digest"]
    assert after["changed_findings"] == ["0x40"] and not after["unstable_functions"]
    with pytest.raises(ValueError,match="changed"):
        scan(addrs=["0x40"], expected_page_digest=before["page_digest"], finding_offset=1)


def test_rejected_page_does_not_consume_a_change_without_ctree(scanner):
    def inspect(self,use_cache):
        self.add("placeholder_name",self.ea, label)
    scanner["Inspection"].inspect = inspect
    scanner["IDAError"] = ValueError
    scan=scanner["decomp_scan"]
    label="before"
    page=scan(addrs=["0x40"])
    label="after"
    with pytest.raises(ValueError,match="changed"):
        scan(addrs=["0x40"], expected_page_digest=page["page_digest"])
    assert scan(addrs=["0x40"])["changed_findings"] == ["0x40"]

def test_duplicate_entry_never_publishes_mixed_history(scanner):
    evidence = iter(("before", "before", "after", "unstable", "before", "before"))
    def inspect(self, use_cache):
        self.cf = next(evidence)
        self.add("placeholder_name", self.ea, self.cf)
    scanner["Inspection"].inspect = inspect
    scanner["_ctree_digest"] = lambda cf: cf
    scan = scanner["decomp_scan"]
    first = scan(addrs=["0x40","0x40"],verify_stability=True)
    assert first["unstable_functions"] == ["0x40"]
    assert not scanner["_warm_state"].get("digests")
    check = scan(addrs=["0x40"],verify_stability=True)
    assert not check["changed_ctrees"] and not check["changed_findings"]


@pytest.mark.parametrize("failure", [True, False])
def test_first_fresh_scan_checks_unstable_findings_and_failures(scanner, failure):
    attempts = iter([1, 2])
    def inspect(self, use_cache):
        assert not use_cache
        n = next(attempts)
        self.cf = "constant"
        self.add("placeholder_name", self.ea, "name" if failure else str(n))
        if failure and n == 1:
            return "transient decompilation failure"
    scanner["Inspection"].inspect = inspect
    scanner["_ctree_digest"] = lambda cf: cf
    page = scanner["decomp_scan"](addrs=["0x40"])
    assert page["partial"] and page["unstable_functions"] == ["0x40"]
    assert bool(page["errors"]) == failure
    if failure:
        assert page["errors"][0]["error"] == "transient decompilation failure"
    assert not scanner["_warm_state"].get("digests")


def test_final_function_with_305_findings_and_no_next_function(scanner):
    def inspect(self, use_cache):
        for i in range(305):
            self.add("placeholder_name", self.ea, str(i), subject=f"v{i}")
    scanner["Inspection"].inspect = inspect
    scan = scanner["decomp_scan"]
    offset = 0
    findings = []
    while True:
        page = scan(addrs=["0x40"], finding_offset=offset, limit=50)
        assert page["findings_total"] == 305 and page["next_offset"] is None
        findings.extend(page["findings"])
        offset = page["next_finding_offset"]
        if offset is None:
            assert not page["partial"] and not page.get("coverage_warning")
            break
        assert offset == len(findings)
        assert f"finding_offset={offset}" in page["coverage_warning"]
    assert len({row["subject"] for row in findings}) == 305
    hint = scanner["_continuation"]
    for key in ("global_start", "code_start", "offset"):
        assert "finding_offset=50" in hint(50, 305, 10, key)["coverage_warning"]
        assert f"{key}=10" in hint(305, 305, 10, key)["coverage_warning"]

@pytest.mark.parametrize("unstable", [False, True])
def test_finding_continuation_is_an_immutable_slice(scanner, unstable):
    calls = []
    def inspect(self, use_cache):
        assert not use_cache
        calls.append(self.ea)
        self.cf = len(calls) if unstable else "same"
        for i in range(7):
            self.add("placeholder_name", self.ea + i, str(i))
        return "failure" if unstable else None

    scanner["Inspection"].inspect = inspect
    scanner.update(IDAError=ValueError, _ctree_digest=str, _page_revision=lambda: 1)
    scan = scanner["decomp_scan"]
    opts = dict(addrs=["0x40"], verify_stability=True)
    first = scan(**opts, limit=2)
    assert len(calls) == 2 and first["findings_total"] == 7
    first["counts"].clear()
    first["errors"].clear()
    first["ctree_digests"].clear()
    first["unstable_functions"].clear()
    token = first["page_digest"]
    with pytest.raises(ValueError, match="changed"):
        scan(**opts, finding_offset=2, expected_page_digest="wrong")
    with pytest.raises(ValueError, match="outside"):
        scan(**opts, finding_offset=7, expected_page_digest=token)
    middle = scan(**opts, limit=3, finding_offset=2, expected_page_digest=token)
    last = scan(**opts, limit=3, finding_offset=middle["next_finding_offset"])
    assert middle["coverage_warning"] and "coverage_warning" not in last
    assert [r["evidence"] for p in (first, middle, last) for r in p["findings"]] == list(map(str, range(7)))
    assert middle["page_reused"] and last["page_reused"] and len(calls) == 2
    assert last["page_digest"] == token and last["next_finding_offset"] is None
    assert last["counts"] == {"placeholder_name": 7} and last["ctree_digests"]
    assert last["partial"] == bool(last["unstable_functions"]) == bool(last["errors"]) == unstable
    scan(**opts, limit=2)
    assert len(calls) == 4


def test_review_digest_only_for_slices_and_exact_snapshot(scanner, monkeypatch):
    import json
    hashes = []
    dump = json.dumps
    current = Obj(records={"id": "first"}, _indexes={}, omitted=0, cache={}, review_errors={}, visible=lambda row: True)
    def tracked(value, *args, **kwargs):
        if value is current.records:
            hashes.append(value["id"])
        return dump(value, *args, **kwargs)
    monkeypatch.setattr(json, "dumps", tracked)
    monkeypatch.setattr(sys.modules["fixture.api_reviews"], "ReviewFilter", lambda include: current)
    def inspect(self, use_cache):
        for i in range(3):
            self.add("placeholder_name", self.ea+i, str(i))
    scanner["Inspection"].inspect = inspect
    scanner.update(IDAError=ValueError, _page_revision=lambda: 1)
    scan = scanner["decomp_scan"]
    opts = dict(addrs=["0x40"])
    assert scan(**opts)["findings_total"] == 3 and not hashes
    scan(**opts, limit=1)
    assert scan(**opts, finding_offset=1, limit=1)["page_reused"]
    assert hashes == ["first"]
    current.records, current._indexes = {"id": "next"}, {}
    assert not scan(**opts, finding_offset=1, limit=1).get("page_reused")
    assert hashes == ["first", "next"]
    for first, replacement in (({"page_identity": object()}, {"page_identity": object()}),
                               ({"review_blob": b"{}"}, {"review_blob": b"{ }"})):
        current._indexes = first
        scan(**opts, limit=1)
        assert scan(**opts, finding_offset=1, limit=1)["page_reused"]
        current._indexes = replacement
        assert not scan(**opts, finding_offset=1, limit=1).get("page_reused")
        assert hashes == ["first", "next"]


@pytest.mark.parametrize("different", [
    {"strict_legacy": False}, {"include_reviewed": True}, {"count": 2},
    {"verify_stability": True}, {"deduplicate_globals": True}, {"stabilize": False},
    {"use_cache": True}, {"skip_failed": [{"addr": "0x80", "error": "failed"}]},
    {"addrs": ["0x41"]}, {"revision": 2},
])
def test_finding_continuation_is_scoped(scanner, different):
    calls = []
    def inspect(self, use_cache):
        calls.append(self.ea)
        for i in range(3):
            self.add("placeholder_name", self.ea + i, str(i))
    scanner["Inspection"].inspect = inspect
    scanner.update(IDAError=ValueError, _page_revision=lambda: 1)
    scan = scanner["decomp_scan"]
    opts = dict(addrs=["0x40"], limit=1, verify_stability=False)
    scan(**opts)
    if "revision" in different:
        scanner["_page_revision"] = lambda: 2
    else:
        opts.update(different)
    assert not scan(**opts, finding_offset=1).get("page_reused")
    assert len(calls) >= 2


def test_branch_locations_scope_and_duplicate_sites():
    path = Path(__file__).parents[1] / "src/ida_auto_mcp/ida_mcp/ctree_repairs.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    body = [node for node in tree.body if isinstance(node, ast.FunctionDef)
            and node.name in {"_branch_locations", "_branch_uses", "_branch_locations_from_statements"}]
    visits = []

    def statement(idx, width=8):
        x = Obj(op=3, v=Obj(idx=idx), type=Obj(get_size=lambda: 8))
        return Obj(op=1, cexpr=Obj(op=2, x=x, ea=123, y=Obj(type=Obj(get_size=lambda: width))))

    def gather(cf):
        visits.append(cf)
        return [], [[statement(1), statement(2)], [statement(1), statement(2, 4)]]

    env = dict(h=Obj(cit_expr=1, cot_asg=2, cot_var=3), _tree_items=gather)
    exec(compile(ast.Module(body=body, type_ignores=[]), str(path), "exec"), env)
    locations = env["_branch_locations"](42)
    assert len(locations[1, 123]) == 2
    assert len(locations[2, 123]) == 1
    assert env["_branch_uses"](42, 1, 123, locations) is None
    assert env["_branch_uses"](42, 2, 456, locations) is None
    assert visits == [42]
    assert env["_branch_uses"](43, 1, 123) is None
    assert visits == [42, 43]
    env["h"].cit_block = 4
    statements = [Obj(op=1), Obj(op=4, cinsn=Obj(cblock=[statement(1), statement(2)])),
                  Obj(op=4, cinsn=Obj(cblock=[statement(1), statement(2, 4)]))]
    reused = env["_branch_locations_from_statements"](42, statements)
    assert {key: len(rows) for key, rows in reused.items()} == {(1, 123): 2, (2, 123): 1}
    assert env["_branch_uses"](42, 1, 123, reused) is None
    assert visits == [42, 43]


@pytest.mark.parametrize("synthetic", [False, True])
def test_return_cast_index_only_for_unanchored_calls(scanner, synthetic):
    scanner.update(hx=Obj(cot_cast=1, cot_call=2), _bare=lambda e: e)
    visits, anchors, builds = [], [], []
    def cast_item(idx, op):
        ea = scanner["BAD"] if synthetic else idx
        return Obj(op=1, cexpr=Obj(x=Obj(op=op, index=idx, ea=ea)))
    items = [Obj(op=3), cast_item(4, 3), cast_item(5, 2), cast_item(6, 2)]
    scan = scanner["Inspection"].__new__(scanner["Inspection"])
    scan.cf = Obj(treeitems=items)
    scan.parents = {}
    def index(checkpoint):
        builds.append(1)
        scan.parents = {i: Obj(ea=i+10) for i in (5, 6)}
    scan._index_tree = index
    scan.cast = lambda e: anchors.append(scan.anchor(e.x))
    scan._inspect_return_casts(lambda: visits.append(1))
    assert len(visits) == len(items)
    assert len(builds) == int(synthetic)
    assert anchors == ([15, 16] if synthetic else [5, 6])
