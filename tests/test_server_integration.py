"""Integration tests for server.py — IdaAutoMcpServer end-to-end."""

import json
import os
from unittest.mock import patch, MagicMock

import pytest

from ida_auto_mcp.server import IdaAutoMcpServer


@pytest.fixture
def server(tmp_path):
    """IdaAutoMcpServer with isolated registry and mocked network."""
    with patch("ida_auto_mcp.server.rediscover_instances", return_value=[]):
        with patch("ida_auto_mcp.server.cleanup_stale_instances", return_value=[]):
            srv = IdaAutoMcpServer(registry_path=str(tmp_path / "inst.json"))
            # Force a refresh so the tool cache is populated
            srv._refresh_tools()
            yield srv


def _call(server, method, params=None):
    req = {"jsonrpc": "2.0", "method": method, "id": 1}
    if params is not None:
        req["params"] = params
    return server.server.registry.dispatch(req)


class TestServerInit:
    def test_management_tools_in_cache(self, server):
        assert "list_instances" in server._tool_cache
        assert "refresh_tools" in server._tool_cache
        assert "get_cached_output" in server._tool_cache
        assert "decompile_to_file" in server._tool_cache
        assert "refresh_caches" in server._tool_cache


class TestToolsList:
    def test_includes_management_tools(self, server):
        resp = _call(server, "tools/list")
        tool_names = [t["name"] for t in resp["result"]["tools"]]
        assert "list_instances" in tool_names
        assert "refresh_tools" in tool_names
        assert "refresh_caches" in tool_names


class TestRecoveryGuide:
    def test_full_guide_via_resource_and_text_pages(self, server):
        guide = _call(server, "initialize", {
            "protocolVersion": "2025-03-26", "capabilities": {},
            "clientInfo": {"name": "guide-test", "version": "1"},
        })["result"]["instructions"]
        uri = "ida-auto-mcp://recovery-guide"
        assert "get_instructions()" in guide[:300] and uri in guide[:300]
        assert guide.rstrip().endswith("**End of recovery guide.**")
        resources = _call(server, "resources/list")["result"]["resources"]
        assert uri in [r["uri"] for r in resources]
        resource = _call(server, "resources/read", {"uri": uri})["result"]["contents"][0]
        assert json.loads(resource["text"])["instructions"] == guide

        tools = {t["name"]: t for t in _call(server, "tools/list")["result"]["tools"]}
        assert "instance_id" not in tools["get_instructions"]["inputSchema"]["properties"]
        parts = []
        args = {}
        with patch.object(server.router, "route_request") as route:
            while True:
                out = _call(server, "tools/call", {"name": "get_instructions", "arguments": args})["result"]
                assert not out["isError"]
                page = json.loads(out["content"][0]["text"])
                assert page == out["structuredContent"]
                assert page["offset"] == args.get("offset", 0)
                assert page["total_chars"] == len(guide)
                assert 0 < len(page["text"]) <= 3500
                parts.append(page["text"])
                if page["next_offset"] is None:
                    break
                assert page["next_offset"] == page["offset"] + len(page["text"]) < len(guide)
                args = {"offset": page["next_offset"]}
            route.assert_not_called()
        assert len(parts) > 1 and "".join(parts) == guide

    def test_guide_reuse_and_change_between_pages(self, server, monkeypatch):
        import hashlib

        def fetch(**args):
            return _call(server, "tools/call", {"name": "get_instructions", "arguments": args})["result"]

        guide = "one Ж😀\nsecond"
        monkeypatch.setattr("ida_auto_mcp.server._SERVER_INSTRUCTIONS", guide)
        first = fetch(size=4)["structuredContent"]
        digest = hashlib.sha256(guide.encode()).hexdigest()
        assert first["guide_sha256"] == digest
        with patch.object(server.router, "route_request") as route:
            hit = fetch(guide_sha256=digest.upper())
            assert hit["structuredContent"] == json.loads(hit["content"][0]["text"]) == dict(
                offset=0, next_offset=None, total_chars=len(guide), text="", not_modified=True, guide_sha256=digest)
            assert fetch()["structuredContent"]["text"] == guide
            args = dict(offset=first["next_offset"], guide_sha256=digest)
            assert first["text"] + fetch(**args)["structuredContent"]["text"] == guide
            monkeypatch.setattr("ida_auto_mcp.server._SERVER_INSTRUCTIONS", guide.replace("one", "two"))
            assert fetch(**args)["isError"]
            changed = fetch(guide_sha256=digest)["structuredContent"]
            assert changed["text"].startswith("two") and changed["guide_sha256"] != digest
            for bad in ("", "z" * 64, 42, False, None):
                assert fetch(guide_sha256=bad)["isError"]
            route.assert_not_called()

    def test_unicode_and_end_offset(self, server, monkeypatch):
        monkeypatch.setattr("ida_auto_mcp.server._SERVER_INSTRUCTIONS", "aЖ😀\nb")
        for offset, text, next_offset in [(1, "Ж😀", 3), (3, "\nb", None), (5, "", None)]:
            result = _call(server, "tools/call", {
                "name": "get_instructions", "arguments": {"offset": offset, "size": 2},
            })["result"]["structuredContent"]
            assert result["text"] == text and result["next_offset"] == next_offset

    @pytest.mark.parametrize("args", [
        {"offset": -1}, {"offset": 10**9}, {"offset": True}, {"offset": "1"},
        {"size": 0}, {"size": 3501}, {"size": False}, {"size": 2.5},
    ])
    def test_invalid_page(self, server, args):
        result = _call(server, "tools/call", {"name": "get_instructions", "arguments": args})["result"]
        assert result["isError"] and next(iter(args)) in result["content"][0]["text"]

    def test_extension_cannot_shadow_guide(self, server):
        server.registry.register(pid=1, port=9999, idb_path="/audit.i64")
        with patch.object(server, "_discover_ida_tools", return_value=[{"name": "get_instructions"}]):
            server._refresh_tools()
        props = server._tool_cache["get_instructions"]["inputSchema"]["properties"]
        assert set(props) == {"offset", "size", "guide_sha256"}
        assert props["guide_sha256"]["pattern"] == "^[0-9a-fA-F]{64}$"


class TestToolsCall:
    def test_list_instances_structured(self, server):
        resp = _call(server, "tools/call",
                     {"name": "list_instances", "arguments": {}})
        result = resp["result"]
        assert result["isError"] is False
        structured = result["structuredContent"]
        assert "count" in structured
        assert "instances" in structured
        assert result["content"][0]["text"] == json.dumps(structured, separators=(",", ":"))

    def test_get_cached_output_miss(self, server):
        resp = _call(server, "tools/call",
                     {"name": "get_cached_output",
                      "arguments": {"cache_id": "nonexistent"}})
        result = resp["result"]
        assert result["isError"] is True

    def test_get_cached_output_hit(self, server):
        from ida_auto_mcp.cache import get_cache
        cache = get_cache()
        cid = cache.store("test content here", tool_name="test")
        resp = _call(server, "tools/call",
                     {"name": "get_cached_output",
                      "arguments": {"cache_id": cid}})
        result = resp["result"]
        assert result["isError"] is False
        assert "test content here" in result["content"][0]["text"]

    def test_ida_tool_no_instances(self, server):
        """IDA tool call with no connected instances shows helpful error."""
        with patch("ida_auto_mcp.server.rediscover_instances", return_value=[]):
            resp = _call(server, "tools/call",
                         {"name": "decompile",
                          "arguments": {"addr": "0x1000", "instance_id": "x"}})
        result = resp["result"]
        assert result["isError"] is True
        # Should either say "not found" or "No IDA Pro instance"
        text = result["content"][0]["text"]
        assert "not found" in text or "No IDA Pro instance" in text


class TestDecompileToFile:
    def test_long_symbol_exports_keep_full_names_and_distinct_files(self, server, tmp_path):
        prefix = "\u0416" * 160
        names = [prefix + "?A", prefix + "/A"]
        with patch.object(server.router, "route_request",
                          return_value={"content": [{"text": json.dumps({"code": "return 0;"})}]}):
            result = server._handle_decompile_to_file({
                "addrs": names, "instance_id": "test", "output_dir": str(tmp_path),
                "allow_outside_cwd": True,
            })
        assert result["success"] == 2 and len(set(result["files"])) == 2
        for name, filename in zip(names, result["files"]):
            assert len(filename.encode("utf-8")) <= 255
            assert name in (tmp_path / filename).read_text(encoding="utf-8")

    def test_path_traversal_blocked(self, server):
        resp = _call(server, "tools/call", {
            "name": "decompile_to_file",
            "arguments": {
                "output_dir": "../../../etc",
                "instance_id": "x",
                "addrs": ["0x1000"],
            }
        })
        result = resp["result"]
        # Should flag path traversal
        structured = result.get("structuredContent", {})
        if "error" in structured:
            assert ".." in structured["error"]

    def test_absolute_path_outside_cwd_rejected(self, server, tmp_path):
        result = server._handle_decompile_to_file({
            "output_dir": str(tmp_path),  # outside the project cwd
            "instance_id": "x",
            "addrs": ["0x1000"],
        })
        assert "error" in result
        assert "current working directory" in result["error"]

    def test_allow_outside_cwd_bypasses_check(self, server, tmp_path):
        # With the opt-out, the cwd check passes; it then fails later for a
        # different reason (no addresses), proving validation was bypassed.
        result = server._handle_decompile_to_file({
            "output_dir": str(tmp_path),
            "allow_outside_cwd": True,
            "instance_id": "x",
            "addrs": [],
        })
        assert "error" in result
        assert "current working directory" not in result["error"]

    def test_cwd_relative_dir_accepted(self, server):
        # "." resolves to cwd → passes the cwd guard, fails on no addresses.
        result = server._handle_decompile_to_file({
            "output_dir": ".",
            "instance_id": "x",
            "addrs": [],
        })
        assert "error" in result
        assert "current working directory" not in result["error"]


class TestProxiedTruncation:
    def test_response_truncation_and_caching(self, server):
        """When an IDA tool returns huge output, it should be truncated and cached."""
        reg = server.registry
        iid = reg.register(pid=1, port=9999, idb_path="/t.i64",
                           binary_name="t.exe", host="127.0.0.1")

        big_result = {"data": "Мультимедиа 🎵\n" * 1800}
        ida_response = {
            "content": [{"type": "text", "text": json.dumps(big_result)}],
            "structuredContent": big_result,
            "isError": False,
        }

        with patch.object(server.router, "route_request", return_value=ida_response):
            resp = _call(server, "tools/call", {
                "name": "some_ida_tool",
                "arguments": {"instance_id": iid, "max_output_chars": 3000},
            })

        result = resp["result"]
        assert result["isError"] is False
        text = result["content"][0]["text"]
        prefix, notice = text.split("\n\n--- TRUNCATED ---\n")
        cache_id = notice.split("cache_id: ")[1].splitlines()[0]
        assert "Мультимедиа 🎵" in prefix
        assert len(prefix) == 3000
        assert "offset=3000" in notice
        tail = _call(server, "tools/call", {
            "name": "get_cached_output",
            "arguments": {"cache_id": cache_id, "offset": 3000, "size": 0},
        })["result"]["structuredContent"]
        assert json.loads(prefix + tail["chunk"]) == big_result


# ---------------------------------------------------------------------------
# _schema_preserving_preview (module-level helper)
# ---------------------------------------------------------------------------
class TestSchemaPreservingPreview:
    def test_small_value_returned_unchanged(self):
        from ida_auto_mcp.server import _schema_preserving_preview
        value = [1, 2, 3]
        assert _schema_preserving_preview(value, 1000) is value

    def test_list_truncated_to_budget(self):
        from ida_auto_mcp.server import _schema_preserving_preview, _json_text
        value = [{"name": f"func_{i:04d}", "addr": hex(0x400000 + i)} for i in range(500)]
        result = _schema_preserving_preview(value, 1000)
        assert isinstance(result, list)
        assert 0 < len(result) < 500
        assert len(_json_text(result)) <= 1000
        # Items preserved verbatim, in order.
        assert result == value[: len(result)]

    def test_nested_preview_shares_one_serialized_budget(self):
        from ida_auto_mcp.server import _json_text, _schema_preserving_preview
        rows = [{"code": "x" * 900} for _ in range(50)]
        value = {"result": {"rows": rows}, "stdout": '\n"Ж' * 100, "ok": True}
        preview = _schema_preserving_preview(value, 1024)
        assert len(_json_text(preview)) <= 1024
        assert preview["result"]["rows"] == rows[:1]
        assert preview["ok"] is True
        assert preview["stdout"] and value["stdout"].startswith(preview["stdout"])
        assert len(value["result"]["rows"]) == 50

    def test_preview_retains_fields_when_minimum_exceeds_budget(self):
        from ida_auto_mcp.server import _schema_preserving_preview
        value = {"result": {"rows": ["large" * 100]}, "count": 1}
        assert _schema_preserving_preview(value, 1) == {"result": {"rows": []}, "count": 1}

    def test_string_truncated(self):
        from ida_auto_mcp.server import _schema_preserving_preview
        assert _schema_preserving_preview("x" * 100, 10) == "x" * 10

    def test_linear_not_quadratic(self):
        """A large list must truncate quickly (was O(n^2) re-serialization)."""
        import time
        from ida_auto_mcp.server import _schema_preserving_preview
        value = [{"k": i, "data": "y" * 50} for i in range(50_000)]
        start = time.monotonic()
        result = _schema_preserving_preview(value, 10_000)
        elapsed = time.monotonic() - start
        assert elapsed < 1.0
        assert len(result) < len(value)


def test_routed_output_limit_is_discoverable(server):
    tools = {t["name"]: t for t in _call(server, "tools/list")["result"]["tools"]}
    props = tools["decompile"]["inputSchema"]["properties"]
    assert props["max_output_chars"]["minimum"] == 0
    assert "max_output_chars" not in tools["get_cached_output"]["inputSchema"]["properties"]


@pytest.mark.parametrize("limit", [True, -1, "1000", 2.5, None])
def test_bad_limit_rejected_before_forwarding(server, limit):
    iid = server.registry.register(pid=1, port=9999, idb_path="/audit.i64")
    with patch.object(server.router, "route_request") as route:
        result = _call(server, "tools/call", {"name": "set_type",
            "arguments": {"instance_id": iid, "edits": [], "max_output_chars": limit}})["result"]
        assert result["isError"] and "max_output_chars" in result["content"][0]["text"]
        route.assert_not_called()


def test_07_compact_function_edits(server):
    rows = [dict(ok=i != 2, addr=hex(i), stored_signature=f"int f{i}(void)",
                 local_comparison=[dict(changes_total=i, changes=["x"*5000])]) for i in range(4)]
    iid = server.registry.register(pid=1, port=9999, idb_path="/t.i64", binary_name="t.exe", host="127.0.0.1")
    with patch.object(server.router, "route_request", return_value={"structuredContent": {"result": rows}}):
        response = _call(server, "tools/call", {"name":"set_type","arguments":{
            "instance_id":iid, "max_output_chars":3000}})["result"]
    summary = json.loads(response["content"][0]["text"])
    assert summary == response["structuredContent"]
    compact = summary["result"] if isinstance(summary,dict) else summary
    assert [r["ok"] for r in compact] == [True,True,False,True]
    assert compact[3]["local_comparison"]["changed"] == 3
    cache = _call(server, "tools/call", {"name":"get_cached_output", "arguments":{
        "cache_id":compact[0]["cache_id"], "offset":0,"size":0}})["result"]["structuredContent"]
    full = json.loads(cache["chunk"])
    assert (full["result"] if isinstance(full,dict) else full) == rows


def test_22_lock_timeout_is_actionable(server):
    from ida_auto_mcp.filelock import FileLock
    from ida_auto_mcp.registry import InstanceRegistry

    reg = server.registry
    iid = reg.register(pid=1, port=9999, idb_path="/t.i64", binary_name="t.exe", host="127.0.0.1")
    params = {"name": "decompile", "arguments": {"instance_id": iid, "addr": "0x1000"}}
    # A second registry owner invalidates the first process's read cache.
    InstanceRegistry(reg.registry_path).register(
        pid=2, port=9998, idb_path="/u.i64", binary_name="u.exe", host="127.0.0.1")
    with patch.object(server.router, "route_request", return_value={"structuredContent": {"code": "ok"}}) as route:
        # A sharing error forces the locked fallback instead of a normal atomic snapshot.
        with FileLock(reg.lock_path), patch.object(reg, "_load", side_effect=PermissionError), \
                patch("ida_auto_mcp.registry.FileLock", lambda p: FileLock(p, timeout=.05)):
            result = _call(server, "tools/call", params)["result"]
        route.assert_not_called()
        assert result["isError"] and result["structuredContent"]["transient"]
        assert reg.lock_path in result["structuredContent"]["error"]
        assert json.loads(result["content"][0]["text"])["reason"] == "lock_timeout"
        assert _call(server, "tools/call", params)["result"]["structuredContent"]["code"] == "ok"


def test_catalogue_parallel_deduplication_and_priority(server):
    import threading
    gate = threading.Barrier(3, timeout=5)
    visited = []

    def catalogue(info):
        port = info["port"]
        visited.append(port)
        gate.wait()
        return [] if port == 1 else [{"name": str(port)}]

    peers = {str(n): {"port": n} for n in (3, 2, 1)}
    peers["4"] = dict(peers["2"])
    with patch.object(server, "_discover_ida_tools", side_effect=catalogue):
        assert server._extension_catalogue(peers) == [{"name": "2"}]
    assert sorted(visited) == [1, 2, 3]


def test_catalogue_ignores_malformed_extension(server):
    with patch("http.client.HTTPConnection") as connect:
        conn = connect.return_value
        conn.getresponse.return_value.read.return_value = json.dumps({"result": {"tools": [
            None, {"name": []}, {"name": "bad", "inputSchema": {"required": "bad"}},
            {"name": "bad_properties", "inputSchema": {"properties": []}}, {"name": "valid"}
        ]}}).encode()
        assert server._discover_ida_tools({"port": 1234}) == [{"name": "valid"}]
        connect.assert_called_once_with("127.0.0.1", 1234, timeout=2.0)
        conn.close.assert_called_once()


@pytest.mark.parametrize("existing,limit,expected", [(True, 0, 0), (False, 0, 1), (False, 5000, 1)])
def test_serialize_response_only_once(server, existing, limit, expected):
    from ida_auto_mcp import server as module
    iid = server.registry.register(pid=1, port=9999, idb_path="/serialize.i64")
    value = {"data": "Привет 🌎" * 50}
    reply = {"structuredContent": value}
    if existing:
        reply["content"] = [{"type": "text", "text": json.dumps(value)}]
    with patch.object(server.router, "route_request", return_value=reply), \
         patch.object(module, "_json_text", wraps=module._json_text) as serialize:
        result = _call(server, "tools/call", {"name": "some_ida_tool", "arguments": {
            "instance_id": iid, "max_output_chars": limit}})["result"]
        assert result["structuredContent"] == json.loads(result["content"][0]["text"]) == value
        assert sum(c.args[0] == value for c in serialize.call_args_list) == expected


def test_truncated_diagnostic_keeps_failure_counts(server):
    from ida_auto_mcp.tools.debug_logs import _failed
    iid = server.registry.register(pid=1, port=9999, idb_path="/unstable.i64")
    body = dict(checked=3, errors=["x" * 5000], unstable_functions={"a": [], "b": []},
                imprint={"errors": [{"addr": "a"}]}, timed_out=True)
    with patch.object(server.router, "route_request", return_value={"structuredContent": body}):
        result = _call(server, "tools/call", {"name": "pseudocode_check", "arguments": {
            "instance_id": iid, "max_output_chars": 600}})["result"]
    brief = result["structuredContent"]
    assert brief["truncated"] and brief["timed_out"] and brief["errors_total"] == 1
    assert brief["unstable_functions_total"] == 2 and brief["imprint_errors_total"] == 1
    for field in ("errors_total", "unstable_functions_total", "imprint_errors_total"):
        assert _failed({"result": {"structuredContent": {"truncated": True, field: 1}}})
