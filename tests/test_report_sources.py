"""Additional incident reproductions on private copies, never the active database."""

from test_review_10_cases import (
    copy_case as copy_case,
    live_session,
    pytestmark as pytestmark,
    _backup_copy,
)


def edit(a, s, **options):
    return dict(addr=a, kind="function", signature=s, **options)


def apply(c, edits, timeout=300):
    rows = c.call("set_type", edits=edits, timeout_sec=timeout, max_output_chars=0)
    return rows


def test_1_argument_placeholders(tmp_path, monkeypatch):
    with live_session(
        _backup_copy("contentanalyzer", tmp_path, monkeypatch), load_exports=False
    ) as c:
        for a, s in [
            (
                "0x180001040",
                "__int64 __fastcall f(OptionalRef *a1, __int64 a2, _QWORD *a3)",
            ),
            (
                "0x180001060",
                "char __fastcall(Gambit::Utils::DatabaseManager *, MapDB_StrKey *)",
            ),
        ]:
            before = [
                v["name"]
                for v in c.call("list_locals", addr=a)["locals"]
                if v["argument"]
            ]
            assert before == (
                ["optional", "unusedArg", "srcRef"]
                if a.endswith("40")
                else ["this", "cache"]
            )
            (r,) = apply(c, [edit(a, s, preserve_locals=True, verify_locals=True)])
            assert (
                r["ok"]
                and [
                    v["name"]
                    for v in c.call("list_locals", addr=a)["locals"]
                    if v["argument"]
                ]
                == before
            )


def test_8_ctor_and_dtor(copy_case):
    with live_session(copy_case("libctc_db_repro_decl"), load_exports=False) as c:
        for a, s in [
            (
                "0x1801bdbb0",
                "IAggregator *__fastcall IAggregator::IAggregator(IAggregator *this)",
            ),
            (
                "0x1801c86e0",
                "__int64 __fastcall CtcDb::ExternalAggregatorAPI::~ExternalAggregatorAPI(CtcDb::ExternalAggregatorAPI *this)",
            ),
        ]:
            (r,) = apply(
                c,
                [edit(a, s, preserve_locals=True, verify_locals=True, caller_limit=10)],
                800,
            )
            assert r["ok"]


def test_13_restore_old_prototype(copy_case):
    with live_session(
        copy_case("preserve_locals_type_change"), load_exports=False
    ) as c:
        a = "0x180002300"
        assert apply(c, [edit(a, "__int64 __fastcall f(__int64 db)")])[0]["ok"]
        (row,) = apply(
            c,
            [
                edit(
                    a,
                    "__int64 __fastcall MapDB::Save_unref(Gambit::Collections::DB::MapDB *db)",
                    preserve_locals=True,
                    verify_locals=True,
                )
            ],
        )
        assert row["ok"] and "MapDB *db" in row["stored_signature"]


def test_20_db_handler_batch(copy_case):
    with live_session(
        copy_case("libctc_db_repro_settype_batch"), load_exports=False
    ) as c:
        args = dict(preserve_locals=True, verify_locals=True, caller_limit=0)
        pair = [
            edit(
                "0x1801e9b40",
                "__int64 __fastcall DbHandlers::UsersGroupCreateDBHandler::FillGenericObject(DbHandlers::BaseHandler *this, CTC::Report::ComplexEvents::GenericComplexEvent *genericObject, unsigned __int64 uid, __int64 genericEventHolder2)",
                **args,
            ),
            edit(
                "0x1801d1d80",
                "__int64 __fastcall DbHandlers::X509ObjectDBHandler::FillObjectNames(DbHandlers::BaseHandler *this, unsigned __int64 uid, __int64 event, Gambit::Collections::DB::MapDB *objectNames)",
                **args,
            ),
        ]
        r = apply(c, pair, 600)
        assert all(
            not x["ok"]
            and x["rolled_back_by"] == 1
            and x["rolled_back"]
            and "stored_signature" not in x
            for x in r
        )


def test_25_node_file(copy_case):
    with live_session(copy_case("settype_ctor_name"), load_exports=False) as c:
        assert apply(
            c,
            [
                edit(
                    "0x18002fb40",
                    "__int64 __fastcall CTC::RCAV1::Node::NodeFile::NodeFile(CTC::RCAV1::Node::NodeFile *this, CTC::Comm::Interfaces::IDBApi *idbApi, __int64 a3, __int64 a4, __int64 a5, __int64 a6, __int64 a7, __int64 a8, __int64 a9)",
                    verify_locals=True,
                    caller_limit=0,
                )
            ],
        )[0]["ok"]


def test_37_graph_rollback(copy_case):
    with live_session(copy_case("settype_batch_rollback"), load_exports=False) as c:
        r = apply(
            c,
            [
                edit(
                    "0x18005fb40",
                    "char __fastcall f(CTC::RCAV1::Graph::GeneratorContext *context, __int64 transition, ...)",
                    preserve_locals=True,
                    allow_rename=True,
                ),
                edit(
                    "0x1801519d0",
                    "__int64 __fastcall f(CTC::RCAV1::Graph::GeneratorTreeIterator *changedIterator)",
                    preserve_locals=True,
                ),
            ],
        )
        assert all(
            not x["ok"]
            and x["rolled_back_by"] == 1
            and x["rolled_back"]
            and "stored_signature" not in x
            for x in r
        )


def test_2_hidden_mixed(tmp_path, monkeypatch):
    with live_session(
        _backup_copy("contentanalyzer", tmp_path, monkeypatch), load_exports=False
    ) as c:
        addr = "0x180001180"
        b = [
            dict(func_addr=addr, old=key, new=val)
            for key, val in [
                ("180001180:18000118d:r64", "savedRsi"),
                ("180001180:180001181:sc0", "cacheSpill"),
                ("mutex", "dbMutex"),
                ("v99", "nope"),
            ]
        ]
        before = c.call("list_locals", addr=addr)["locals"]
        assert {v["local_id"] for v in before if not v["name"]} >= {
            item["old"] for item in b[:2]
        }
        r = c.call("rename", batch=dict(local=b), max_output_chars=0)["local"]
        assert [x["ok"] for x in r] == [False, False, True, False]
        assert all("not visible" in x["error"] for x in r[:2])
        names = {i["name"] for i in r[-1]["candidates"]}
        assert "dbMutex" in names and not names.intersection(
            {"cacheSpill", "savedRsi", "mutex"}
        )
        assert "dbMutex" in {
            v["name"] for v in c.call("list_locals", addr=addr)["locals"]
        }


def test_48_second_header(copy_case):
    path = copy_case("merge_ntheaders")
    with live_session(path, load_exports=False) as c:
        r = c.call(
            "merge_stack_locals",
            addr="0x180608200",
            offset=384,
            name="ntHeaders",
            ty="Gambit::PE::NT_Headers",
            clear_saved=True,
            preview=False,
        )
        assert r["applied"] and r["local"]["width"] == 265
        assert c.call("idb_save")["ok"]
    with live_session(path, load_exports=False) as c:
        c.python("""f=ida_funcs.get_func(0x180608200)
frame=ida_typeinf.tinfo_t()
assert ida_frame.get_func_frame(frame,f)
members=[m for m in frame.iter_udt() if m.offset < (384+265)*8 and m.offset+m.size > 384*8]
assert len(members)==1
m=members[0]
assert (m.name,m.offset,m.size)==('ntHeaders',384*8,265*8), (m.name,m.offset,m.size)
assert m.type.equals_to(ida_typeinf.get_idati().get_named_type('Gambit::PE::NT_Headers'))""")


def test_33_missing_dependency(copy_case):
    with live_session(copy_case("declare_this_param"), load_exports=False) as c:
        (a,) = c.call(
            "declare_type",
            decls=[
                "struct ReproThisParam_vtbl { void (__fastcall *Fn)(Gambit::Utils::CommandLine::IArgumentAnalyzer *this); };"
            ],
        )
        # This disposable snapshot includes the workaround. Remove it only
        # on the test copy to restore the missing dependency from the report.
        c.python("""import ida_typeinf as ti
for name in ('LocalCTC::Events::EventSlot', 'LocalCTC::Events::Objects::Base'):
    t = ti.tinfo_t()
    if t.get_named_type(None, name):
        assert ti.del_numbered_type(ti.get_idati(), t.get_ordinal())
    assert not ti.tinfo_t().get_named_type(None, name)""")
        (b,) = c.call(
            "declare_type",
            decls=[
                "struct LocalCTC::Events::EventSlot { LocalCTC::Events::Objects::Base *event; unsigned __int64 field_8; unsigned __int64 field_10; };"
            ],
        )
        assert a["ok"] and "LocalCTC::Events::Objects::Base" in b["error"], (a, b)


def test_7_aggregator_vtable(copy_case):
    with live_session(copy_case("libctc_db_repro_decl"), load_exports=False) as c:
        rows = c.call(
            "declare_type",
            decls=[
                "struct IAggregator { struct IAggregator_vtbl *vtbl; CtcDb::ExternalAPI *externalAPI; Gambit::Collections::DB::MapDB keyToUIDs; Gambit::Collections::DB::MapDB uidToKey; Gambit::Collections::Set aggregatedUIDs; };",
                "struct IAggregator_vtbl { char (__fastcall *Create)(IAggregator *this, CtcDb::ExternalAPI *externalAPI); unsigned __int64 (__fastcall *ComputeEventKey)(IAggregator *this, __int64 event); char (__fastcall *ResetMaps)(IAggregator *this); };",
            ],
            timeout_sec=60,
        )
        assert all(r["ok"] for r in rows)


def test_29_visitor_counter(copy_case):
    with live_session(copy_case("py_eval_class_loop_tick"), load_exports=False) as c:
        script = """import ida_hexrays as H
c=H.decompile(0x18003f3e0)
class V(H.ctree_visitor_t):
    def __init__(s): H.ctree_visitor_t.__init__(s,H.CV_FAST); s.n=0
    def visit_expr(s,e):
        for k in (1,2): s.n+=k
        return 0
v=V(); v.apply_to(c.body,None); v.n"""
        result = c.call("py_eval", code=script, timeout_sec=60)
        assert not result["stderr"] and int(result["result"]) > 0, result


def test_38_empty_visitor_loop(copy_case):
    with live_session(copy_case("libctc_db_repro_decl"), load_exports=False) as c:
        script = """import ida_hexrays as H
c=H.decompile(0x180035b00)
class V(H.ctree_visitor_t):
    def __init__(s): H.ctree_visitor_t.__init__(s,H.CV_FAST)
    def visit_expr(s,e):
        for i in range(1): pass
        return 0
V().apply_to(c.body,None)"""
        result = c.call("py_eval", code=script, timeout_sec=60)
        assert not result["stderr"] and int(result["result"]) == 0, result
