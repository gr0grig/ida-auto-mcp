"""Regression cases for busy registries and stale process observations."""

import os
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from ida_auto_mcp.filelock import FileLock
from ida_auto_mcp.health import cleanup_stale_instances
from ida_auto_mcp.registry import InstanceRegistry
from ida_auto_mcp.server import IdaAutoMcpServer


def test_list_during_registration(tmp_registry):
    r = tmp_registry
    iid = r.register(os.getpid(), 25211, "example.i64")
    old = r.register(os.getpid(), 25212, "earlier.i64")
    r.expire_instance(old, "closed")
    server = IdaAutoMcpServer(r.registry_path)
    server.prepare()
    request = dict(jsonrpc="2.0", method="tools/call", id=1, params=dict(name="list_instances", arguments={}))
    before = r._file_signature()
    with FileLock(r.lock_path):
        response = server.server.registry.dispatch(request)["result"]
        assert not response["isError"], response
        assert iid in str(response["structuredContent"])
    assert r._file_signature() == before


def test_cleanup_respects_new_registration(populated_registry):
    r = populated_registry
    original = r.list_instances()
    iid, old = next(iter(original.items()))

    def alive(pid):
        if pid != old["pid"]:
            return True
        assert r.unregister(iid)
        assert r.register(pid, old["port"], old["idb_path"], binary_name="replacement") == iid
        return False

    with patch("ida_auto_mcp.health.is_process_alive", side_effect=alive):
        assert cleanup_stale_instances(r) == []
    assert r.get_instance(iid)["binary_name"] == "replacement"


def test_cleanup_batches_writes(populated_registry):
    r = populated_registry
    old = r.list_instances()
    with patch.object(r, "_save", wraps=r._save) as save:
        with patch("ida_auto_mcp.health.is_process_alive", return_value=False):
            assert set(cleanup_stale_instances(r)) == set(old)
        assert save.call_count == 1
        assert not r.list_instances() and r.get_active() is None
        assert all(r.get_expired(iid)["reason"] == "process_dead" for iid in old)
        assert r.cleanup_expired() == 0
        assert save.call_count == 1


def test_parallel_readers_and_registrations(tmp_registry):
    def worker(n):
        r = InstanceRegistry(tmp_registry.registry_path)
        iid = r.register(os.getpid(), 25101 + n, f"db{n}.i64")
        for _ in range(5):
            assert not cleanup_stale_instances(r)
            assert iid in r.list_instances()
        return iid

    with ThreadPoolExecutor(max_workers=10) as pool:
        ids = list(pool.map(worker, range(24)))
    assert set(ids) == set(tmp_registry.list_instances())


def test_concurrent_process_starts(tmp_registry):
    import subprocess
    import sys

    child = """
import os,sys
from ida_auto_mcp.registry import InstanceRegistry
r=InstanceRegistry(sys.argv[1])
n=int(sys.argv[2])
print('ready',flush=True)
if sys.stdin.readline().strip()=='start':
    iid=r.register(os.getpid(), 25200+n, f'child{n}.i64')
    assert r.update_heartbeat(iid)
    print(iid)
"""
    workers = []
    try:
        for index in range(8):
            workers.append(
                subprocess.Popen(
                    [sys.executable, "-B", "-c", child, tmp_registry.registry_path, str(index)],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
            )
        for p in workers:
            assert p.stdout.readline().strip() == "ready"
        for p in workers:
            p.stdin.write("start\n")
            p.stdin.flush()
        registered = set()
        for p in workers:
            out, err = p.communicate(timeout=10)
            assert p.returncode == 0, err
            registered.add(out.strip())
        assert len(registered) == 8
        assert registered == set(tmp_registry.list_instances())
    finally:
        for p in workers:
            if p.poll() is None:
                p.terminate()
                p.wait(timeout=5)
