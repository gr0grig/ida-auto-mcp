"""End-to-end regressions on throwaway databases only."""
import hashlib
from test_decomp_scan_gui import build as build, live_session, pytestmark as pytestmark

from ida_auto_mcp.filelock import FileLock


def test_context_cache_and_snapshot(build, tmp_path):
    with live_session(build("decomp_callsite")) as c:
        addr = c.exports["one_value"]
        ctx = c.call("py_context", action="create")["context_id"]
        script = """class V(ida_hexrays.ctree_visitor_t):
    def count(self):
        i = 0
        for n in range(3):
            i += n
        while i < 5:
            i += 1
        return i
x = V(0).count()
print(x, re.match("a", "ab") is not None, "count" in dir(V))
"""
        response = c.call("py_eval", code=script, context_id=ctx)
        assert response["stdout"].strip() == "5 True True", response["stderr"]
        with FileLock(c.server.registry.lock_path):
            c.server.registry._cached_data = None
            assert c.call("py_eval", code="print(x)", context_id=ctx)["stdout"].strip() == "5"
        assert c.call("py_eval", code="print(x)", context_id=ctx)["stdout"].strip() == "5"
        c.call("refresh_caches")
        assert not c.call("server_health")["metadata_caches"]["functions"]["cache_dirty"]
        c.python(f"assert idc.set_name({addr}, 'rechecked_function')")
        assert c.call("server_health")["metadata_caches"]["functions"]["cache_dirty"]
        assert "rechecked_function" in str(c.call("list_funcs", queries=[dict(count=100)]))
        path = tmp_path / "snapshot.i64"
        saved = c.call("idb_save", path=str(path))
        assert saved["size_bytes"] == path.stat().st_size
        assert saved["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
        assert saved["data_integrity"]["complete"], saved
