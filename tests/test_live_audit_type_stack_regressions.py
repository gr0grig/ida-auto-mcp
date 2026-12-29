"""Preserve typed values and the frame offsets exposed to MCP callers."""
import ast
from pathlib import Path
from types import SimpleNamespace
import struct

import pytest


def load_operation(filename, name, **bindings):
    path = Path(__file__).parents[1] / 'src/ida_auto_mcp/ida_mcp' / filename
    node = next(n for n in ast.parse(path.read_text(encoding='utf-8')).body
                if isinstance(n, ast.FunctionDef) and n.name == name)
    node.decorator_list = []
    tree = ast.fix_missing_locations(ast.Module(body=[
        ast.ImportFrom(module='__future__', names=[ast.alias(name='annotations')], level=0),
        node], type_ignores=[]))
    exec(compile(tree, str(path), 'exec'), bindings)
    return bindings[name]


def member_type(size, **flags):
    return SimpleNamespace(get_size=lambda: size, _print=lambda: 'test_type',
        **{name: (lambda flag=flags.get(name, False): flag)
           for name in ('is_ptr', 'is_floating', 'is_integral', 'is_enum', 'is_signed', 'is_bitfield')})


@pytest.mark.parametrize("incoming, filters, landing_pads, expected", [
    ({3: []}, {3}, set(), True),
    ({3: [2], 2: [1, 2], 1: []}, {1}, set(), True),
    ({3: [1, 0], 1: [], 0: []}, {1}, set(), False),
    ({3: [1, 2], 1: [], 2: []}, {1}, {2}, False),
    ({3: [2], 2: []}, set(), set(), False),
    ({3: [2], 2: [3]}, set(), set(), False),
])
def test_seh_return_requires_filter_only_predecessors(incoming, filters, landing_pads, expected):
    flags = SimpleNamespace(TBEA_SEHFILT=1, TBEA_SEHLPAD=2,
                            is_ea_tryblks=lambda ea, flag: ea in (filters if flag == 1 else landing_pads))
    check = load_operation("api_decomp_scan.py", "_exception_funclet_exit", ida_tryblks=flags)
    graph = {ea: SimpleNamespace(start_ea=ea, end_ea=ea + 1) for ea in incoming}
    for ea, predecessors in incoming.items():
        graph[ea].preds = lambda predecessors=predecessors: (graph[p] for p in predecessors)
    assert check(graph[3], 0, set(), set()) is expected
    flags.is_ea_tryblks = lambda ea, flag: flag == flags.TBEA_SEHLPAD and ea in landing_pads
    assert check(graph[3], 0, set(), filters) is expected


def test_seh_shared_cleanup_requires_a_matching_call_and_a_recorded_filter():
    flags = SimpleNamespace(TBEA_SEHFILT=1, TBEA_SEHLPAD=2,
                            is_ea_tryblks=lambda ea, flag: ea == 12 and flag == 1)
    check = load_operation("api_decomp_scan.py", "_exception_funclet_exit", ida_tryblks=flags)
    caller = SimpleNamespace(start_ea=0, end_ea=10, preds=lambda: [])
    filter_entry = SimpleNamespace(start_ea=12, end_ea=16, preds=lambda: [])
    cleanup = SimpleNamespace(start_ea=16, end_ea=24, preds=lambda: [caller, filter_entry])
    assert check(cleanup, 0, {(10, 16)}, set())
    assert not check(cleanup, 0, {(10, 17)}, set())
    assert not check(cleanup, 0, {(11, 16)}, set())
    cleanup.preds = lambda: [caller]
    assert not check(cleanup, 0, {(10, 16)}, set())
    filter_entry.preds = lambda: [caller]
    assert check(filter_entry, 0, {(10, 12)}, set())


def test_local_call_returns_matches_only_the_direct_call_ending_at_the_continuation():
    insns = {10: (5, True, 1, 50), 20: (4, True, 1, 50),
             30: (5, False, 1, 50), 40: (5, True, 2, 50)}
    def decode(insn, ea):
        size, direct_call, operand_kind, target = insns[ea]
        insn.size = size
        insn.call = direct_call
        insn.ops = [SimpleNamespace(type=operand_kind, addr=target)]
        return size

    check = load_operation("api_decomp_scan.py", "_local_call_returns", BAD=-1,
        idautils=SimpleNamespace(CodeRefsFrom=lambda ea, flow: [15, 25, 35, 45]),
        ida_bytes=SimpleNamespace(prev_head=lambda ea, _: ea - 5),
        ida_ua=SimpleNamespace(insn_t=SimpleNamespace, decode_insn=decode, o_near=1),
        ida_idp=SimpleNamespace(is_call_insn=lambda insn: insn.call))
    assert check(52) == {(15, 50)}


@pytest.mark.parametrize('width,big_endian,expected', [
    (2, False, '0x5678'), (3, True, '0x785634'), (4, False, '0x12345678'),
    (6, False, '0xEF9012345678'), (6, True, '0x7856341290EF'),
    (8, False, '0x00CDEF9012345678'),
])
def test_struct_signed_float_array_and_pointer_values(width, big_endian, expected):
    definitions = [
        ('signed', 0, member_type(4, is_integral=True, is_signed=True)),
        ('unsigned', 4, member_type(4, is_integral=True)),
        ('float32', 8, member_type(4, is_floating=True)),
        ('float64', 12, member_type(8, is_floating=True)),
        ('array', 20, member_type(4)),
        ('pointer', 24, member_type(width, is_ptr=True)),
    ]
    members = [SimpleNamespace(name=name, begin=lambda offset=offset: offset * 8, type=tif)
               for name, offset, tif in definitions]
    values = {0: 0xfffffffe, 4: 0xfffffffe, 8: 0x3fc00000,
              12: 0xc004000000000000}

    class Tinfo:
        def get_named_type(self, *args): return True
        def get_udt_details(self, out): out.extend(members); return True

    reader = load_operation('api_types.py', 'read_struct', struct=struct,
        normalize_dict_list=lambda value: [value], parse_address=lambda value: int(value, 0),
        ida_typeinf=SimpleNamespace(tinfo_t=Tinfo, udt_type_data_t=list, BADSIZE=2**64 - 1),
        ida_ida=SimpleNamespace(inf_is_be=lambda: big_endian),
        read_int_bss_safe=lambda ea, size: values[ea - 0x1000],
        read_bytes_bss_safe=lambda ea, size: (b'ABCD' if ea == 0x1014 else
            bytes.fromhex('78 56 34 12 90 EF CD 00'))[:size])
    result = reader({'addr': '0x1000', 'struct': 'AuditRecord'})[0]
    fields = {m['name']: m['value'] for m in result['members']}
    assert fields == {'signed': '0xFFFFFFFE (-2)', 'unsigned': '0xFFFFFFFE (4294967294)',
                      'float32': '1.5', 'float64': '-2.5', 'array': '[41 42 43 44]',
                      'pointer': expected}


@pytest.mark.parametrize("big_endian,data", [(False, b"\x7d\x6b"), (True, b"\xf7\xff")])
def test_read_bitfield_spans_only_requested_bytes(big_endian, data):
    reads = []
    def memory(ea, size):
        reads.append((ea, size))
        return data
    read = load_operation("api_types.py", "_read_bitfield", read_bytes_bss_safe=memory,
                          ida_ida=SimpleNamespace(inf_is_be=lambda: big_endian))
    assert read(0x1001, 3, 6, False) == "0x2F (-17)"
    assert read(0x1001, 3, 6, True) == "0x2F (47)"
    assert read(0x1004, 32, 0, True) is None
    assert reads == [(0x1001, 2), (0x1001, 2)]


def test_declaring_stack_variable_uses_reported_frame_offset():
    function = object()
    declared = []
    supplied_type = member_type(4)
    frame = SimpleNamespace(get_func_frame=lambda tif, fn: True,
        soff_to_fpoff=lambda fn, offset: offset - 0x30,
        define_stkvar=lambda fn, name, displacement, tif:
            declared.append((fn, name, displacement, tif)) or True)
    declare = load_operation('api_stack.py', 'declare_stack',
        normalize_dict_list=lambda value: [value], parse_address=lambda value: int(value, 0),
        idaapi=SimpleNamespace(get_func=lambda ea: function, BADADDR=2**64 - 1),
        ida_typeinf=SimpleNamespace(tinfo_t=lambda: SimpleNamespace(get_udt_details=lambda members: True),
                                    udt_type_data_t=list), ida_frame=frame,
        get_type_by_name=lambda name: supplied_type)
    result = declare({'addr': '0x401000', 'offset': '0x28', 'name': 'saved_result', 'ty': 'int'})
    assert result == [{'addr': '0x401000', 'name': 'saved_result', 'ok': True}]
    assert declared == [(function, 'saved_result', -8, supplied_type)]


def test_resource_preserves_subbyte_positions():
    members = [SimpleNamespace(name="a", offset=0, size=3, type="bits"),
               SimpleNamespace(name="b", offset=3, size=2, type="bits")]
    tif = SimpleNamespace(get_named_type=lambda *args: True, is_udt=lambda: True,
                          get_size=lambda: 1, get_udt_details=lambda u: u.extend(members) or True)
    read = load_operation("api_resources.py", "struct_name_resource", StructureDefinition=dict,
                          StructureMember=dict, ida_typeinf=SimpleNamespace(
                              tinfo_t=lambda: tif, udt_type_data_t=list))
    rows = read("Bits")["members"]
    assert [(r["offset"], r["size"], r["bit_offset"], r["bit_size"]) for r in rows] == [
        ("0x0", "0x0", 0, 3), ("0x0", "0x0", 3, 2)]


def test_union_requires_current_expression_id_before_mutating():
    cf = SimpleNamespace(entry_ea=16)
    row = {"expression_id": "current", "members": [{"index": 0}], "selected": 0, "line": "a.x"}
    select = load_operation("api_types.py", "union_selection", parse_address=int,
                            decompile_checked=lambda ea, *, fresh: cf if fresh else None,
                            _union_accesses=lambda cf, ea, related=None: [(row, "key", [0], [1])])
    assert select("16")["expressions"] == [row]
    assert "error" in select("16", "stale", 0)
    assert "error" in select("16", "current", 2)
    assert select("16", "current", 0) == {"changed": False, "line": "a.x"}


@pytest.mark.parametrize("failure", ["neighbor", "missing", "decompile"])
def test_union_batch_restores_explicit_and_implicit_choices(failure):
    class Vector(list):
        push_back = list.append

    saved = []
    state = {100: [2, 0]}
    def read(site, dest):
        dest.extend(state.get(site, []))
        return site in state

    cf = SimpleNamespace(entry_ea=90, user_unions=state, get_user_union_selection=read,
        set_user_union_selection=lambda site, val: state.update({site: list(val)}),
        save_user_unions=lambda: saved.append(dict(state)))
    hx = SimpleNamespace(mark_cfunc_dirty=lambda ea: None,
        user_unions_find=lambda table, site: site if site in table else None,
        user_unions_end=lambda table: None, user_unions_erase=lambda table, site: table.pop(site))

    def groups(tree, sites, hints):
        changed = bool(saved)
        if changed and failure == "decompile":
            raise ValueError("decompiler failed")
        result = {}
        for site in sites:
            info = dict(expression_id=str(site), selected=int(changed), members=[{}, {}])
            result[site] = [(info, "field", [2, 0], [1])]
        if changed and failure == "neighbor":
            result[101].append((dict(selected=1), "neighbor", [1], [3]))
        if changed and failure == "missing":
            result[101] = []
        return result

    apply = load_operation("api_types.py", "_apply_union_batch", parse_address=int,
        ida_funcs=SimpleNamespace(get_func=lambda ea: SimpleNamespace(start_ea=90)),
        ida_pro=SimpleNamespace(intvec_t=Vector), ida_hexrays=hx, IDAError=ValueError,
        _union_store_proofs=lambda cf, sites: {}, _union_groups=groups, decompile_checked=lambda entry, fresh: cf)
    with pytest.raises(ValueError, match="isolated|disappeared|decompiler failed"):
        apply(cf, [dict(addr=str(i), expression_id=str(i), member_index=1) for i in [100, 101]])
    assert saved == [{100: [2, 1], 101: [2, 1]}, {100: [2, 0]}]
    assert state == {100: [2, 0]}


@pytest.mark.parametrize("failure", ["partial", "wrong_key", "lost", "success"])
def test_union_batch_repeated_accesses(failure):
    class Vector(list):
        push_back = list.append

    state = {}
    cf = SimpleNamespace(entry_ea=90, user_unions=state, get_user_union_selection=lambda *a: False,
        set_user_union_selection=lambda site, val: state.update({site: list(val)}),
        save_user_unions=lambda: None)
    hx = SimpleNamespace(mark_cfunc_dirty=lambda ea: None,
        user_unions_find=lambda table, site: site, user_unions_end=lambda table: None,
        user_unions_erase=lambda table, site: table.pop(site))

    def groups(tree, sites, hints):
        rows = []
        for i in range(3):
            info = dict(expression_id=str(i), selected=int(bool(state)), members=[{}, {}])
            key = "other" if failure == "wrong_key" and i == 2 else "field"
            rows.append((info, key, [0], [i]))
        if state and failure == "lost":
            rows.pop()
        return {100: rows}

    apply = load_operation("api_types.py", "_apply_union_batch", parse_address=int,
        ida_funcs=SimpleNamespace(get_func=lambda ea: SimpleNamespace(start_ea=90)),
        ida_pro=SimpleNamespace(intvec_t=Vector), ida_hexrays=hx, IDAError=ValueError,
        _union_store_proofs=lambda cf, sites: {}, _union_groups=groups, decompile_checked=lambda entry, fresh: cf)
    ids = ["0", "1"] if failure == "partial" else ["0", "1", "2"]
    edits = [dict(addr="100", expression_ids=ids, member_index=1)]
    if failure == "success":
        assert apply(cf, edits) == {"changed": 1, "verified": 1}
        assert state == {100: [1]}
    else:
        with pytest.raises(ValueError, match="every occurrence|did not verify"):
            apply(cf, edits)
        assert not state


@pytest.mark.parametrize("change", ["valid", "missing", "extra", "width", "low", "high", "gap", "overlap",
                                    "adjacency", "block", "local", "wrong_member", "wrong_expression"])
def test_split_union_store_requires_exact_equivalence(change):
    verify = load_operation("api_types.py", "_verified_union_split")
    before = [(2, "stack", 0, 8, 0x1122334455667788, 3, 5)]
    after = [[11, "stack", 0, 4, 0x55667788, 6, 8], [17, "stack", 4, 4, 0x11223344, 6, 9]]
    matches = [(dict(selected=1), None, None, [i]) for i in (11, 17)]
    if change == "missing":
        after.pop()
    elif change == "extra":
        after.append(after[1])
    elif change == "wrong_member":
        matches[1][0]["selected"] = 0
    elif change == "wrong_expression":
        matches[1][3][0] = 18
    elif change == "low":
        after[0][4] += 1
    elif change != "valid":
        field, value = {"width": (3, 2), "high": (4, 0), "gap": (2, 5), "overlap": (2, 3),
                        "adjacency": (6, 10), "block": (5, 7), "local": (1, "other")}[change]
        after[1][field] = value
    assert verify(before, after, matches, 1) == (change == "valid")
