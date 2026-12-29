"""Persistent namespaces remain explicit, IDB-scoped and compatible with py_eval."""
import sys
import pytest
from test_py_eval_semantics import _loaded_api_python


@pytest.fixture
def api():
    with _loaded_api_python() as module:
        state={'path':'HD_Launcher.i64','digest':b'a'*32}
        sys.modules['idc'].get_idb_path=lambda:state['path']
        sys.modules['ida_nalt'].retrieve_input_file_sha256=lambda:state['digest']
        module._test_database=state
        yield module


def create(api,name='recovery'):
    result=api.py_context('create',name=name)
    assert 'error' not in result
    return result['context_id']


def test_default_mode_is_stateless_and_contexts_are_isolated(api):
    token=create(api)
    other=create(api)
    api.py_eval('answer=42',context_id=token)
    assert api.py_eval('answer',context_id=token)['result']=='42'
    assert 'NameError' in api.py_eval('answer')['stderr']
    assert 'NameError' in api.py_eval('answer',context_id=other)['stderr']
    api.py_eval('only_fresh=1')
    assert 'NameError' in api.py_eval('only_fresh',context_id=token)['stderr']


def test_functions_see_later_global_updates_and_objects_keep_identity(api):
    token=create(api,'Разбор HD 🎮')
    assert api.py_eval('base=40\nitems=[]\ndef add(value):\n    return base+value',context_id=token)['stderr']==''
    result=api.py_eval('base=41\nitems.append(add(1))\nitems',context_id=token)
    assert result['result']=='[42]'
    metadata=api.py_context('inspect',context_id=token)
    assert metadata['name']=='Разбор HD 🎮'
    assert {v['name'] for v in metadata['variables']}=={'base','items','add'}
    assert metadata['executions']==2 and metadata['last_status']=='ok'


def test_reset_and_delete_do_not_affect_other_contexts(api):
    a=create(api);b=create(api)
    api.py_eval('x=1',context_id=a);api.py_eval('x=2',context_id=b)
    reset=api.py_context('reset',context_id=a)
    assert reset['variables']==[] and reset['executions']==0
    assert 'NameError' in api.py_eval('x',context_id=a)['stderr']
    assert api.py_eval('x',context_id=b)['result']=='2'
    assert api.py_context('delete',context_id=a)['deleted'] is True
    assert 'Unknown Python context' in api.py_eval('x',context_id=a)['stderr']
    assert api.py_context('list')['count']==1


def test_error_keeps_partial_bindings_and_does_not_replay_stale_result(api):
    token=create(api)
    api.py_eval('result=7',context_id=token)
    assert api.py_eval('x=0',context_id=token)['result']=='0'
    assert api.py_eval('x=1',context_id=token)['result']==''
    failed=api.py_eval('kept=99\nraise ValueError("bad")',context_id=token)
    assert 'ValueError' in failed['stderr']
    assert api.py_context('inspect',context_id=token)['last_status']=='error'
    assert api.py_eval('kept',context_id=token)['result']=='99'


@pytest.mark.parametrize('change',['path','digest','close'])
def test_database_changes_invalidate_context_ids(api,change):
    token=create(api)
    api.py_eval('answer=42',context_id=token)
    if change=='path':api._test_database['path']='Other.i64'
    elif change=='digest':api._test_database['digest']=b'b'*32
    else:api.clear_python_contexts()
    assert 'Unknown Python context' in api.py_eval('answer',context_id=token)['stderr']
    assert api.py_context('list')['count']==0


def test_context_limit_is_explicit_and_deletion_releases_capacity(api):
    ids=[create(api) for _ in range(32)]
    assert 'limit' in api.py_context('create')['error']
    api.py_context('delete',context_id=ids[0])
    assert create(api) not in ids


def test_inspection_does_not_execute_repr(api):
    token=create(api)
    api.py_eval('x=1',context_id=token)
    class DangerousRepr:
        def __repr__(self):raise AssertionError('repr must not run')
    api._PY_CONTEXTS[token]['namespace']['danger']=DangerousRepr()
    assert {'name':'danger','type':'DangerousRepr'} in api.py_context('inspect',context_id=token)['variables']


def test_execution_restrictions_and_prebound_helpers_are_preserved(api):
    token=create(api)
    assert 'not allowed' in api.py_eval('import os',context_id=token)['stderr']
    api.py_eval('parse_address="shadowed"',context_id=token)
    assert api.py_eval('parse_address("0x20")',context_id=token)['result']=='32'
    assert 'NameError' in api.py_eval('open("data.txt")',context_id=token)['stderr']


def test_cancellation_is_propagated_and_marks_the_context(api,monkeypatch):
    token=create(api)
    def cancelled(*args,**kwargs):raise api.CancelledError('cancelled')
    monkeypatch.setattr(api,'_execute_py_eval_code',cancelled)
    with pytest.raises(api.CancelledError):api.py_eval('x=1',context_id=token)
    assert api.py_context('inspect',context_id=token)['last_status']=='cancelled'


def test_saved_result_is_bounded_and_keeps_native_value(api):
    ctx = create(api)
    result = api.py_eval("['я' * 2000, [1, 2], 7] * 1000", ctx, save_as="rows")
    assert result["result"] == ""
    assert result["summary"] == {"name": "rows", "type": "list", "count": 3000,
                                 "preview": ["я" * 79 + "…", {"type": "list"}, 7]}
    assert api.py_eval("len(rows[0])", ctx)["result"] == "2000"
    assert api.py_eval("rows[2]", ctx, save_as="rows")["summary"]["preview"] == 7
    assert api.py_eval("1", save_as="rows")["stderr"]
    assert api.py_eval("rows = 0", ctx, save_as="idaapi")["stderr"]
    assert api.py_eval("rows", ctx)["result"] == "7"


def test_loop_check_does_not_replace_user_names(api):
    token = create(api)
    code = """__mcp_tick__=41
def add_one(__mcp_tick__):
    for i in range(1):
        __mcp_tick__ += 1
    return __mcp_tick__
add_one(__mcp_tick__)"""
    assert api.py_eval(code,context_id=token)["result"] == "42"
    assert api.py_eval("__mcp_tick__",context_id=token)["result"] == "41"


@pytest.mark.parametrize("expr,expected", [
    ("0", 0), ("False", False), ("None", None), ("[]", []), ("{}", {}),
    ('{"text":"База 🎮","values":(1,2)}', {"text": "База 🎮", "values": [1, 2]}),
])
def test_json_result_retains_scalar_types_and_utf8(api, expr, expected):
    value = api.py_eval(expr, json_result=True)
    assert value["stderr"] == ""
    assert type(value["result"]) is type(expected) and value["result"] == expected


@pytest.mark.parametrize("code", [
    "float('nan')", "{1:'a', '1':'b'}", "a=[]; a.append(a); a", "b'raw'", "lambda: 1",
])
def test_invalid_native_json_is_a_script_error(api, code):
    assert "ValueError" in api.py_eval(code, json_result=True)["stderr"]


def test_output_digest_never_caches_execution_or_hides_errors(api):
    ctx = create(api)
    def run(code, digest="new", **kw):
        return api.py_eval(code, context_id=ctx, json_result=True, if_digest=digest, **kw)
    first = run("count=0; a=[1]; a")
    digest = first["digest"]
    assert not first["unchanged"] and first["result"] == [1]
    same = run("count+=1; a", digest)
    assert same == dict(unchanged=True, context_id=ctx, digest=digest)
    assert api.py_eval("count", context_id=ctx)["result"] == "1"
    assert not run("print('new'); a", digest)["unchanged"]
    other = run("a.append(2); a", digest)
    assert not other["unchanged"] and first["result"] == [1] and other["result"] == [1, 2]
    assert "AssertionError" in run("assert False", digest)["stderr"]
    assert "if_digest" in run("count+=1", "invalid")["stderr"]
    for kw in (dict(save_as="saved"), dict(checkpoint="pending")):
        assert "regular evaluation" in run("count+=1", **kw)["stderr"]
    assert api.py_eval("count", context_id=ctx)["result"] == "1"


def test_repeated_stdout_comparison_is_opt_in(api):
    code = "print('x'*40000)"
    original = api.py_eval(code)
    assert "digest" not in original and len(original["stdout"]) == 40001
    full = api.py_eval(code, if_digest="new")
    assert full["stdout"] == original["stdout"]
    assert api.py_eval(code, if_digest=full["digest"]) == dict(unchanged=True, digest=full["digest"])


def test_blocked_import_hints_keep_restrictions(api):
    for name, hint in (("hashlib", "identity_only"), ("collections", "setdefault")):
        error = api.py_eval(f"import {name}")["stderr"]
        assert "not allowed" in error and hint in error


def test_count_and_type_helpers_keep_restricted_builtins(api):
    ctx = create(api)
    result = api.py_eval('mcp_counts(mcp_type_name(v) for v in [1,2,"hello"])', json_result=True, context_id=ctx)
    assert not result["stderr"] and result["result"] == {"int": 2, "str": 1}
    assert "mcp_type_name" in api.py_eval("type(1)")["stderr"]
    assert "not allowed" in api.py_eval("import collections")["stderr"]
    assert "not allowed" in api.py_eval("import hashlib")["stderr"]
    assert "get_explicit_cc" not in api.py_eval("None.cc")["stderr"]
    assert "without parentheses" not in api.py_eval("flag=True\nflag()")["stderr"]
    assert "mcp_counts" not in str(api.py_context("inspect", context_id=ctx)["variables"])


@pytest.mark.parametrize("accessor,missing", [
    ("cc", "get_explicit_cc"), ("get_explicit_cc", "cc"), ("get_cc", "cc"),
])
def test_calling_convention_hint_uses_available_sdk_member(api, accessor, missing):
    owner = type("func_type_data_t", (), {accessor: 48 if accessor == "cc" else lambda self: 48})()
    with pytest.raises(AttributeError) as error:
        getattr(owner, missing)
    hint = api._script_hint(error.value, "")
    spelling = "details.cc" if accessor == "cc" else f"details.{accessor}()"
    assert spelling in hint and "mcp_cc(details)" in hint
    assert (owner.cc if accessor == "cc" else getattr(owner, accessor)()) == 48


def test_funcargvec_hint_only_for_sdk_index_overflow(api):
    message = "in method 'funcargvec_t___getitem__', argument 2 of type 'size_t'"
    assert "p.size() > 0" in api._script_hint(OverflowError(message), "")
    assert api._script_hint(OverflowError("integer too large"), "") is None
    assert api._script_hint(OverflowError(message.replace("funcargvec", "other")), "") is None
    assert api._script_hint(ValueError(message), "") is None


def test_byte_digest_context_and_bad_reads(api):
    import hashlib
    ctx = create(api)
    for data in (b"", b"abc", bytes(range(256)) * 20):
        result = api.py_eval(f"mcp_sha256({data!r})", json_result=True, context_id=ctx)
        assert not result["stderr"] and result["result"] == hashlib.sha256(data).hexdigest()
        assert api._sha256_bytes(bytearray(data)) == result["result"]
    for raw in ("None", "42", "'abc'", "[1,2,3]"):
        assert "expects bytes" in api.py_eval(f"mcp_sha256({raw})")["stderr"]
    assert "mcp_sha256" not in str(api.py_context("inspect", context_id=ctx)["variables"])
    err = api.py_eval("import hashlib")["stderr"]
    assert "not allowed" in err and "mcp_sha256" in err and "server_health" in err
