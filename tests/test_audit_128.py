"""Regression cases for declarations, Python contexts and scan continuations."""

import shutil
from copy import deepcopy

from test_review_10_cases import (
    copy_case as copy_case,
    live_session,
    pytestmark as pytestmark,
)


def test_7_30_53_callback_variants(copy_case):
    path = copy_case("rua_calls_uncertain")
    iface = "Gambit::Collections::DB::ISearchInterface"
    prefix = iface + "_vtbl"
    fields = [
        ("Comment", "*Search", "this /*object*/", "c"),
        ("Line", "*Search", "this // object\n", "c"),
        ("Cpp", "*Search", "this", "c++"),
        ("Foo<int>", "*Search", "this", "c"),
        ("Pair", "*First)(int n), (__fastcall *Search", "this", "c"),
        ("Indirect", "**Search", "this", "c"),
        ("Explicit", "*Search", "this", "c"),
        ("Alias", "*Search", "this", "c"),
        ("Mixed", "*Search", "this", "c"),
    ]
    verify = f"""for suffix in {[i[0] for i in fields]!r}:
    name='{prefix}'+suffix
    t=ida_typeinf.get_idati().get_named_type(name)
    assert t.get_size()==(16 if suffix in ("Pair","Mixed") else 8), name
    for m in t.iter_udt():
        if m.name=="version":
            assert suffix=="Mixed" and m.offset==0 and m.type.is_integral()
            continue
        ptr=m.type
        depth=0
        while ptr.is_ptr():
            depth+=1
            ptr=ptr.get_pointed_object()
        assert depth==(2 if suffix=="Indirect" else 1), suffix
        args=ida_typeinf.func_type_data_t()
        assert ptr.get_func_details(args)
        expected=['n'] if m.name=='First' else ['this','key','entries']
        assert [a.name for a in args]==expected,(suffix,m.name,[a.name for a in args])"""
    with live_session(path, load_exports=False) as c:
        c.declare(f"struct {iface} {{ struct {prefix} *vtbl; }};")
        for suffix, field, parameter, language in fields:
            name = prefix + suffix
            tag = chr(96) + name + chr(96) if suffix == "Explicit" else name
            scalar = "version, " if suffix == "Mixed" else ""
            body = f"__int64 {scalar}(__fastcall {field})(struct {iface} *{parameter}, __int64 key, void *entries);"
            decl = (f"typedef struct {{ {body} }} {tag};" if suffix == "Alias"
                    else f"struct {tag} {{ {body} }};")
            (row,) = c.call(
                "declare_type", decls=decl, language=language, max_output_chars=0
            )
            assert row["ok"] and not row.get("callback_names_warning"), row
            assert row["callback_names"] == [
                dict(record=name, verified=2 if suffix == "Pair" else 1)
            ]
            assert row["quoted_this_lines"] == [1]
        c.python(verify)
        assert c.call("idb_save")["ok"]
    with live_session(path, load_exports=False) as c:
        c.python(verify)


def test_19_summary_rejects_mixed_pages(copy_case):
    path = copy_case("scan_nondet_pass3_vs_pass4")
    other = path.with_name("different.i64")
    shutil.copyfile(path, other)
    with live_session(path, load_exports=False) as c:
        args = dict(
            instance_id=c.instance,
            addrs=["0x180059560", "0x18005f530", "0x180061bb0", "0x1800678b0"],
            kinds="local_name,argument_name",
            whole=True,
            count=2,
            max_pages=1,
            max_output_chars=0,
        )
        call = c.server.server.registry.methods["tools/call"]
        first = call(name="recovery_stats", arguments=args)["structuredContent"]
        assert first["resume"]["cursor"] == {"offset": 2}
        for offset in [0, 1, 3]:
            resume = dict(first["resume"], cursor=dict(offset=offset))
            out = call(
                name="recovery_stats", arguments=dict(args, resume=resume, max_pages=0)
            )
            assert out["isError"] and "continuation" in str(out).lower(), out
        damaged = deepcopy(first["resume"])
        damaged["coverage"][0]["counts"].clear()
        for resume in (damaged, {}):
            assert call(name="recovery_stats", arguments=dict(args, resume=resume))[
                "isError"
            ]
        last = call(
            name="recovery_stats", arguments=dict(args, resume=first["resume"])
        )["structuredContent"]
        full = call(name="recovery_stats", arguments=dict(args, max_pages=0))[
            "structuredContent"
        ]
        assert last["complete"] and last["coverage"][0]["functions_scanned"] == 4
        assert last["coverage"][0]["counts"] == full["coverage"][0]["counts"]
    with live_session(other, load_exports=False) as c:
        call = c.server.server.registry.methods["tools/call"]
        out = call(
            name="recovery_stats",
            arguments=dict(args, instance_id=c.instance, resume=first["resume"]),
        )
        assert out["isError"] and "database changed" in str(out).lower(), out


def test_29_38_visitor_loop_has_no_hidden_binding(copy_case):
    with live_session(copy_case("declare_fwd_qualified"), load_exports=False) as c:
        context = c.call("py_context", action="create")["context_id"]
        body = """__mcp_tick__=7
class V(ida_hexrays.ctree_visitor_t):
    def total(self,__mcp_tick__):
        n = 0
        for i in range(__mcp_tick__):
            n += i
        while n < 21:
            n += 1
        return n
v=V(ida_hexrays.CV_FAST)
print(v.total(__mcp_tick__))"""
        for code, expected in [
            (body, "21"),
            ("print(__mcp_tick__, v.total(8))", "7 28"),
        ]:
            row = c.call("py_eval", context_id=context, code=code)
            assert not row["stderr"] and row["stdout"].strip() == expected, row


def test_33_missing_callback_pointee_with_this(copy_case):
    with live_session(copy_case("declare_this_param"), load_exports=False) as c:
        (bad,) = c.call(
            "declare_type",
            decls="struct Audit::Vtbl { void (__fastcall *Init)(Audit::Missing *this, int number); };",
        )
        assert not bad["ok"] and bad["rolled_back"], bad
        assert "Audit::Missing" in bad["error"] and "reserved" not in bad["error"], bad
        c.python("assert not ida_typeinf.tinfo_t().get_named_type(None,'Audit::Vtbl')")
        (good,) = c.call(
            "declare_type",
            decls="struct Audit::Vtbl { void (__fastcall *Reset)(void); };",
        )
        assert good["ok"] and not good.get("callback_names_warning"), good


def test_28_create_and_clear_in_one_call(copy_case):
    with live_session(copy_case("rtti_items_split"), load_exports=False) as c:
        row = c.call_result(
            "py_eval",
            code="""ea=0x180851D88
t=ida_typeinf.tinfo_t()
assert ida_nalt.get_tinfo(t,ea) and t.get_size()==24
assert ida_bytes.del_items(ea,ida_bytes.DELIT_SIMPLE,24)
assert ida_bytes.create_struct(ea,24,t.get_tid())
assert ida_nalt.set_tinfo(ea,t)
ida_nalt.del_tinfo(ea)
assert not ida_nalt.get_tinfo(t,ea)
assert ida_bytes.get_item_size(ea)==24""",
        )
        assert not row["stderr"] and row["status"] == "integrity_failed", row
        (loss,) = row["data_integrity"]["examples"]
        assert loss["declaration_lost"] and loss["addr"] == "0x180851d88"
