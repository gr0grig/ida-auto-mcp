"""Tests for the static tools/list fallback.

ida_tool_schemas.json is what a client sees when no IDA instance is connected --
exactly when an agent is deciding what to do. It is loaded with a bare open(),
which on a non-UTF-8 default locale (cp949 on Korean Windows, cp1252, ...) fails
on the first non-ASCII byte. _load_static_ida_tools swallows that and returns [],
so the entire IDA tool catalogue silently disappears offline: 76 advertised
tools drop to 15, and nothing says why.

That is not hypothetical -- it fired the moment a tool docstring gained an
em dash.
"""

import json
from pathlib import Path

import pytest

from ida_auto_mcp import server as server_mod

SCHEMA_PATH = Path(server_mod.__file__).parent / "ida_tool_schemas.json"


@pytest.fixture(autouse=True)
def _clear_cache():
    server_mod._STATIC_IDA_TOOLS = None
    yield
    server_mod._STATIC_IDA_TOOLS = None


def test_refresh_reloads_bundled_schemas_in_the_running_server(tmp_path, tmp_registry, monkeypatch):
    path = tmp_path / "ida_tool_schemas.json"
    monkeypatch.setattr(server_mod, "_STATIC_IDA_TOOLS_PATH", path)
    monkeypatch.setattr(server_mod, "rediscover_instances", lambda registry: [])
    def schema(name):
        return {"name": name, "description": name,
                "inputSchema": {"type": "object", "properties": {}}}
    path.write_text(json.dumps([schema("first")]), encoding="utf-8")
    server = server_mod.IdaAutoMcpServer(str(tmp_registry.registry_path))
    def request(method, params):
        response = server.server.registry.dispatch(
            {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        )
        return response["result"]
    def advertised():
        return {s["name"]: s for s in request("tools/list", {})["tools"]}
    def refresh():
        assert not request("tools/call", {"name": "refresh_tools"})["isError"]
    assert "first" in advertised()
    current = schema("replacement")
    current["description"] = "Updated Unicode schema — 疎"
    path.write_text(json.dumps([current], ensure_ascii=False), encoding="utf-8")
    refresh()
    result = advertised()
    assert "first" not in result and result["replacement"]["description"] == current["description"]
    for malformed in ("[", "{}", "[]", '[{"description":"partial"}]'):
        path.write_text(malformed, encoding="utf-8")
        refresh()
        assert "replacement" in advertised()
    path.write_text(json.dumps([schema("recovered")]), encoding="utf-8")
    refresh()
    assert "recovered" in advertised() and "replacement" not in advertised()


def test_static_schemas_load():
    tools = server_mod._load_static_ida_tools()
    assert tools, "static tool catalogue failed to load"
    assert len(tools) > 40


def test_gui_save_and_exit_schemas_are_available_offline(tmp_path, monkeypatch):
    monkeypatch.setattr(server_mod, "rediscover_instances", lambda registry: [])
    server = server_mod.IdaAutoMcpServer(str(tmp_path / "empty.json"))
    tools = {t["name"]: t for t in server.server.registry.methods["tools/list"]()["tools"]}
    assert set(tools["idb_save"]["inputSchema"]["required"]) == {"instance_id"}
    schema = tools["ida_close"]
    assert set(schema["inputSchema"]["required"]) == {"instance_id", "expected_path"}
    assert "without dialogs" in schema["description"]


def test_cpp_evidence_is_available_offline():
    tools = {t["name"]: t for t in server_mod._load_static_ida_tools()}
    schema = tools["cpp_evidence"]
    properties = schema["inputSchema"]["properties"]
    assert set(properties) == {
        "addr", "scope", "object_addr", "member_value", "member_null", "start", "count", "offset", "limit", "include_candidates"
    }
    assert properties["include_candidates"]["type"] == "boolean"
    assert properties["member_value"]["type"] == properties["member_null"]["type"] == "string"
    assert "member_pointers" in properties["scope"]["description"]
    assert "unwind" in properties["scope"]["description"] and "AArch32" in schema["description"]
    assert "x64 PE" in properties["scope"]["description"] and "throw" in properties["scope"]["description"]
    assert all(term in schema["description"] for term in ("FuncInfo", "FH4", "ThrowInfo", "__cxa_throw", "per-method this", "GCC 2.7", "DJGPP COFF"))
    assert "next_start" in schema["description"] and "next_offset" in schema["description"]


def test_static_schemas_survive_a_non_utf8_default_locale(monkeypatch):
    """The real failure mode: locale-dependent decoding of a UTF-8 file."""
    real_open = open

    def cp949_open(file, mode="r", *args, **kwargs):
        # Simulate a machine whose preferred encoding is cp949 by forcing it
        # whenever the caller did not pin one explicitly.
        if "b" not in mode and "encoding" not in kwargs:
            kwargs["encoding"] = "cp949"
        return real_open(file, mode, *args, **kwargs)

    monkeypatch.setattr("builtins.open", cp949_open)
    tools = server_mod._load_static_ida_tools()
    assert tools, "static catalogue lost under a cp949 default locale"


def test_static_schema_file_is_valid_and_non_ascii_safe():
    raw = SCHEMA_PATH.read_bytes()
    tools = json.loads(raw.decode("utf-8"))
    assert isinstance(tools, list) and tools
    for t in tools:
        assert {"name", "description", "inputSchema"} <= set(t)
        # instance_id is injected by the router; baking it in would double up
        assert "instance_id" not in t["inputSchema"].get("properties", {})


def test_static_catalogue_advertises_the_analysis_gate():
    """An agent choosing what to do offline still has to learn about these."""
    names = {t["name"] for t in server_mod._load_static_ida_tools()}
    assert "analysis_status" in names
    assert "list_funcs" in names


def test_older_peer_does_not_replace_current_bundled_documentation(monkeypatch,tmp_registry):
    current={'name':'py_eval','description':'Current English documentation with contexts',
             'inputSchema':{'type':'object','properties':{'code':{'type':'string'},'context_id':{'type':'string'}},'required':['code']},
             'outputSchema':{'type':'object'}}
    monkeypatch.setattr(server_mod,'_load_static_ida_tools',lambda:[current])
    tmp_registry.register(pid=123,port=12345,idb_path='old.i64')
    server=server_mod.IdaAutoMcpServer(str(tmp_registry.registry_path))
    old={'name':'py_eval','description':'Old documentation','inputSchema':{'type':'object','properties':{'code':{'type':'string'}}}}
    extra={'name':'peer_extension','description':'Additional tool','inputSchema':{'type':'object','properties':{}}}
    monkeypatch.setattr(server,'_discover_ida_tools',lambda instance:[old,extra])
    server._refresh_tools()
    assert 'context_id' in server._tool_cache['py_eval']['inputSchema']['properties']
    assert server._tool_cache['py_eval']['description'].startswith(current['description'])
    assert 'peer_extension' in server._tool_cache
    assert 'instance_id' not in current['inputSchema']['properties']


def test_recovery_tools_are_available_offline():
    tools = {t["name"]: t["inputSchema"] for t in server_mod._load_static_ida_tools()}
    assert tools["analyze_batch"]["properties"]["warnings_only"]["type"] == "boolean"
    assert tools["apply_call_types"]["properties"]["compact"]["type"] == "boolean"
    for option in ("index_only", "allow_missing"):
        assert tools["type_catalog"]["properties"][option]["type"] == "boolean"
    assert tools["list_locals"]["required"] == ["addr"]
    assert tools["list_locals"]["properties"]["names_only"]["type"] == "boolean"
    for name in ("set_instruction_intrinsic", "set_pseudocode_constant"):
        assert tools[name]["required"] == ["addr"]
        assert "preview" in tools[name]["properties"]["action"]["description"]
    assert tools["review_finding"]["required"] == ["action"]
    assert "review_columns" in tools["review_finding"]["properties"]["compact"]["description"]
    stack = tools["rename"]["properties"]["batch"]["properties"]["stack"]["anyOf"]
    for entry in stack:
        obj = entry.get("items", entry)
        if "properties" in obj:
            assert {"expected_offset", "expected_size"} <= obj["properties"].keys()
            assert set(obj["required"]) == {"func_addr", "old", "new"}
    offsets = tools["operand_offset"]
    assert offsets["required"] == []  # single operand or enum batch, validated by the worker
    props = offsets["properties"]
    assert props["addr"]["type"] == "string" and props["operand"]["type"] == "integer"
    assert props["enum_name"]["type"] == "string"
    assert {"type": "array", "items": {"type": "object"}} in props["enum_items"]["anyOf"]
    assert "addr, operand, member" in props["enum_items"]["description"]
    assert tools["set_type"]["properties"]["atomic_calls"]["type"] == "boolean"
    assert "use_offset" in tools["split_stack_local"]["properties"]
    assert "abi" in tools["export_funcs"]["properties"]["format"]["description"]
    assert tools["analysis_snapshot"]["required"] == ["action", "context_id"]
    assert '"local_id"' in json.dumps(tools["set_type"]["properties"]["edits"])


def test_decomp_scan_advertises_filters_and_evidence_offline():
    schema = next(t for t in server_mod._load_static_ida_tools() if t["name"] == "decomp_scan")
    inputs = schema["inputSchema"]["properties"]
    assert {"kinds", "addrs", "count", "offset", "finding_offset", "limit", "include_remnants",
            "include_reviewed", "global_start", "code_start", "timeout_sec", "use_cache", "skip_failed",
            "deduplicate_globals", "verify_stability", "stabilize", "expected_page_digest", "strict_legacy",
            "compact", "include_local_ids", "include_batch_groups", "trace_warnings"} == set(inputs)
    assert inputs["trace_warnings"]["type"] == "boolean"
    assert "trace_warnings" not in schema["inputSchema"]["required"]
    assert schema["outputSchema"]["properties"]["warning_trace"]["type"] == "array"
    assert inputs["include_batch_groups"]["type"] == "boolean"
    assert "include_batch_groups" not in schema["inputSchema"]["required"]
    assert "include_reviewed" in inputs["include_batch_groups"]["description"]
    assert schema["outputSchema"]["properties"]["batch_groups"]["type"] == "array"
    assert inputs["include_local_ids"]["type"] == "boolean"
    assert "include_local_ids" not in schema["inputSchema"]["required"]
    assert inputs["strict_legacy"]["type"]=="boolean"
    assert {"legacy_unverified","history_compared","history_warning","counts_omitted","cache_id"} <= schema["outputSchema"]["properties"].keys()
    assert inputs["expected_page_digest"]["type"]=="string"
    assert {"page_digest","changed_findings"} <= schema["outputSchema"]["properties"].keys()
    assert inputs["deduplicate_globals"]["type"] == "boolean" and "deduplicate_globals" not in schema["inputSchema"]["required"]
    assert "functions_skipped" in schema["outputSchema"]["properties"]
    assert inputs["include_reviewed"]["type"] == "boolean"
    for rule in ("function_prototype", "callback_prototype", "register_argument", "additional_result", "unowned_code", "hidden_function", "prototype_mismatch"):
        assert rule in inputs["kinds"]["description"]
    assert "callback_prototype" in schema["description"]
    result = schema["outputSchema"]["properties"]
    assert {"next_global_start", "data_items_scanned", "next_code_start", "code_spans_scanned", "reviewed_omitted"} <= set(result)
    assert inputs["compact"]["type"] == "boolean"
    assert {"finding_columns", "finding_values"} <= result.keys()
    ordinary, compact = result["findings"]["anyOf"]
    assert compact == {"type": "array", "items": {"type": "array"}}
    assert {"review_id", "review_note", "review_state", "related_addrs", "end_ea", "selector_counts"} <= set(ordinary["items"]["properties"])
    assert {"next_offset", "next_finding_offset", "findings_total", "errors"} <= set(result)
    assert {"rule", "status", "function", "ea", "evidence"} == set(ordinary["items"]["required"])


def test_python_files_are_scoped_and_opt_in(tmp_path, monkeypatch):
    folder = tmp_path / "in"
    folder.mkdir()
    (folder / "test.py").write_text("print(mcp_data)", encoding="utf-8-sig")
    (folder / "тест.json").write_text('{"label":"имя"}', encoding="utf-8")
    args = {"script_file": "test.py", "data_file": "тест.json"}
    monkeypatch.delenv("IDA_AUTO_MCP_SCRIPT_DIR", raising=False)
    with pytest.raises(ValueError):
        server_mod._script_arguments(args)
    monkeypatch.setenv("IDA_AUTO_MCP_SCRIPT_DIR", str(folder))
    assert server_mod._script_arguments(args) == dict(code="print(mcp_data)", data={"label": "имя"})
    (folder / "test.c").write_text("int test(void) {return 1;}",encoding="utf-8")
    assert server_mod._batch_file("apply_header",{"input_file":"test.c"})["header"].startswith("int test")
    for tool, filename in [("declare_type","test.c"),("apply_header","../test.c"),("apply_header","test.py")]:
        with pytest.raises(ValueError):
            server_mod._batch_file(tool,{"input_file":filename})
    for key, value in (("script_file", "../test.py"), ("script_file", str(folder / "test.py")),
                       ("data", {}), ("code", "0"), ("data_file", "test.py")):
        with pytest.raises(ValueError):
            server_mod._script_arguments({**args, key: value})
    (folder / "test.py").write_bytes(b"a" * (1024 * 1024 + 1))
    with pytest.raises(ValueError, match="1 MiB"):
        server_mod._script_arguments(args)


def test_schema_dump_preserves_disabled_tools(tmp_path, monkeypatch, capsys):
    import sys
    from scripts import dump_tool_schemas as dump

    path = tmp_path / "tools.json"
    full = [dict(name="active"), dict(name="hidden")]
    original = json.dumps(full, indent=2) + "\n"
    path.write_text(original, encoding="utf-8")
    monkeypatch.setattr(dump, "OUT_PATH", path)
    monkeypatch.setattr(dump, "fetch_schemas", lambda instance: full[:1])
    for args in ([], ["--check"]):
        monkeypatch.setattr(sys, "argv", ["dump_tool_schemas.py", *args])
        assert dump.main() == 1
        assert "hidden" in capsys.readouterr().err
        assert path.read_text(encoding="utf-8") == original
    monkeypatch.setattr(dump, "local_schemas", lambda: full)
    monkeypatch.setattr(dump, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(sys, "argv", ["dump_tool_schemas.py", "--local", "--check"])
    assert dump.main() == 0
    with pytest.raises(ValueError):
        dump.clean_schemas([full[0], full[0]])


def test_compact_mixed_types_protect_source():
    import runpy
    from pathlib import Path
    compact = runpy.run_path(str(Path(__file__).parents[1] / "src/ida_auto_mcp/ida_mcp/compact_view.py"))["compact_pseudocode"]
    original = """void read()
{
  Obj v3; // (Obj *)variable
  int v4;
  int keep = source();
  f("(int)x", (Obj *)buffer, (int)number);
  /* (int)comment */
  return (value) + keep;
}"""
    out=compact(original,lambda name:name=="Obj")
    assert "v3;" not in out and "v4;" not in out
    assert "int keep = source();" in out and 'f("(int)x", buffer, number);' in out
    assert "// (Obj *)variable" in out and "/* (int)comment */" in out
    assert "(value) + keep" in out


def test_compact_omits_only_bare_local_storage():
    import runpy
    from pathlib import Path
    compact = runpy.run_path(str(Path(__file__).parents[1] / "src/ida_auto_mcp/ida_mcp/compact_view.py"))["compact_pseudocode"]
    original = """void read()
{
  unsigned __int64 v3; // r15
  unsigned int v4; // r9d
  char v5; // [rsp+F8h] [rbp-70h]
  char v6; // [esp+4] [ebp-8]
  // rax
  int v7; // rax input position
  int v8; // [rsp+20h] BYREF
  int v9; // r16
  int keep = source(); // eax
  use("// rdi"); // r12
}"""
    assert compact(original) == """void read()
{
  // rax
  // rax input position
  // [rsp+20h] BYREF
  // r16
  int keep = source(); // eax
  use("// rdi"); // r12
}"""
