import threading
import time

import pytest

from ida_auto_mcp import read_cache as rc


@pytest.fixture
def case(tmp_path, monkeypatch):
    monkeypatch.setenv("IDA_AUTO_MCP_REUSE_DIR", str(tmp_path))
    generation = ["one"]
    monkeypatch.setattr(rc.read_generation, "current", lambda info, name: generation[0])
    c = rc.ReadCache()
    info = dict(idb_path=str(tmp_path / "local.idb"), pid=11, port=88)
    calls = []

    def fetch():
        calls.append(True)
        return {"structuredContent": {"data": [1, 2], "blob": "a" * 5000}}

    def run(cache=c, send=fetch, identity=info, event=None):
        return cache.read(identity, dict(name="list_funcs", arguments={}), event, send)

    return c, generation, run, calls, info


def test_fences_and_shadow(case):
    c, g, run, calls, info = case
    one = run()
    one["structuredContent"]["data"] = []
    assert run()["structuredContent"]["data"] == [1, 2] and len(calls) == 1
    assert run(identity=dict(info, idb_path="other")) and len(calls) == 2
    g[0] = "two"
    assert run() and len(calls) == 3
    c.control(None, dict(action="clear"))

    def edit():
        g[0] = "three"
        return dict(structuredContent={"unexpected": True})

    run(send=edit)
    assert c.metrics["discarded"] == 1 and run()["structuredContent"]["data"]
    c.control(None, dict(action="verify"))
    run()
    assert run(send=lambda: dict(structuredContent={"different": True}))["structuredContent"]["different"]
    assert c.metrics["mismatch"] == 1
    assert not c.control(None, dict(action="status"))["settings"]["enabled"]


def test_corrupt_expire_and_cancel(case, monkeypatch):
    c, g, run, calls, info = case
    c.control(None, dict(action="configure", ttl_sec=1))
    first = run()
    assert run(rc.ReadCache()) == first and len(calls) == 1
    with rc._db(True) as db:
        db.execute("UPDATE entries SET payload=X'00'")
    assert run(rc.ReadCache()) == first and len(calls) == 2
    stamp = time.time()
    monkeypatch.setattr(time, "time", lambda: stamp + 2)
    assert run() == first and len(calls) == 3
    event = threading.Event()
    event.set()
    with pytest.raises(rc.RequestCancelledError):
        run(event=event)
    assert len(calls) == 3


def test_bad_result_and_inheritance(case):
    c, g, run, calls, info = case

    class Registry:
        def get_instance(self, _):
            return info

    reg = Registry()
    c.control(reg, dict(action="configure", scope="database", enabled=False))
    run()
    run()
    assert len(calls) == 2
    assert c.control(reg, dict(action="inherit", scope="database"))["settings"]["enabled"]
    for flag in ("error", "truncated", "partial", "timed_out", "cancelled", "unstable_functions"):
        run(send=lambda: dict(structuredContent=[{flag: True}]))
    assert run() and len(calls) == 3
    c.control(reg, dict(action="stop"))
    assert not c.control(reg, dict(action="stats"))["disk_entries"]


def test_subscriber_cancellation(case):
    import concurrent.futures

    c, g, run, calls, info = case
    begin = threading.Event()
    release = threading.Event()
    cancelled = threading.Event()

    def exchange(group):
        begin.set()
        assert release.wait(5)
        assert not group.is_set()
        calls.append(True)
        return dict(structuredContent={"shared": 1})

    def leader():
        return c.read(info, dict(name="list_funcs", arguments={}), cancelled, None, exchange)

    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        a = pool.submit(leader)
        assert begin.wait(3)
        b = pool.submit(run)
        for _ in range(100):
            if c.metrics["shared"]:
                break
            time.sleep(0.01)
        assert c.metrics["shared"]
        cancelled.set()
        release.set()
        with pytest.raises(rc.RequestCancelledError):
            a.result()
        assert b.result()["structuredContent"] == {"shared": 1}
    assert len(calls) == 1


def test_foreign_lease_and_replacement(case):
    import concurrent.futures

    c, g, run, calls, info = case
    started = threading.Event()
    other = rc.ReadCache()

    def fetch():
        started.set()
        time.sleep(0.15)
        calls.append(True)
        return dict(structuredContent={"shared": 2})

    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        first = pool.submit(run, send=fetch)
        assert started.wait(3)
        second = pool.submit(run, cache=other)
        assert first.result() == second.result() and len(calls) == 1
    assert other.metrics["shared"] == 1
    with rc._db(True) as db:
        db.execute("INSERT INTO leases VALUES('dead','gone',0)")
    with other._lease("dead", None, time.monotonic() + 1, True) as owner:
        assert owner and owner != "gone"


def test_reconstruct_delta():
    old = {"A": [{"one": 1, "gone": 2}], "B": [3]}
    new = {"A": [{"one": 5, "added": 0}], "B": [4, 5]}
    patch = rc.difference(old, new)

    def parent(path):
        obj = old
        for key in path[:-1]:
            obj = obj[key]
        return obj

    for path in patch["removed"]:
        del parent(path)[path[-1]]
    for path, value in patch["replace"]:
        parent(path)[path[-1]] = value
    assert old == new


def test_disabled_policy_has_no_storage_or_generation_side_effects(tmp_path, monkeypatch):
    folder = tmp_path / "reuse"
    monkeypatch.setenv("IDA_AUTO_MCP_REUSE_DIR", str(folder))
    calls = []
    markers = []
    monkeypatch.setattr(rc.read_generation, "current", lambda *_: markers.append(1) or "live")
    server = rc.ReadCache()
    other = rc.ReadCache()

    def read():
        return server.read(
            dict(idb_path=str(tmp_path / "a.i64"), pid=11, port=99),
            dict(name="list_funcs", arguments={}),
            None,
            lambda: calls.append(1) or {"structuredContent": {"n": len(calls)}},
        )["structuredContent"]["n"]

    assert not folder.exists()
    other.control(None, dict(action="configure", enabled=False))
    files = set(folder.iterdir())
    assert (read(), read()) == (1, 2)
    assert not markers and set(folder.iterdir()) == files
    assert not server.control(None, dict(action="stats"))["disk_entries"]
    assert read() == 3 and not markers
    other.control(None, dict(action="configure", enabled=True))
    assert (read(), read()) == (4, 4)
    previous = len(markers)
    assert previous > 0
    other.control(None, dict(action="stop"))
    assert (read(), read()) == (5, 6)
    assert len(markers) == previous


def test_default_policy_survives_restart_and_respects_stop(case, tmp_path):
    c, _, run, calls, _ = case
    marker = tmp_path / "policy.epoch"
    assert not marker.exists()
    assert run() == run(rc.ReadCache()) and len(calls) == 1
    epoch = marker.read_bytes()
    marker.write_bytes(b"")
    assert run() == run() and len(calls) == 3
    marker.write_bytes(epoch)
    c.control(None, dict(action="stop"))
    marker.unlink()
    assert not rc.ReadCache().control(None, dict(action="status"))["settings"]["enabled"]
    assert run() == run() and len(calls) == 5
    c.control(None, dict(action="inherit"))
    assert run() == run() and len(calls) == 6


def test_shared_disk_bytes_keep_separate_authority(case, monkeypatch):
    cache, gen, run, calls, info = case
    cache.control(None, dict(action="configure", compress=False, memory_mb=0))
    other = dict(info, idb_path="second.idb", pid=22, port=89)
    first = run()
    assert run(identity=other) == first and len(calls) == 2
    assert cache.metrics["shared_payload_writes"] == 1
    with rc._db() as db:
        lengths = sorted(x[0] for x in db.execute("SELECT length(payload) FROM entries"))
    assert lengths == [0, cache.metrics["disk_bytes_saved"]] and lengths[1] > 5000
    remote = rc.ReadCache()
    now = time.time()
    monkeypatch.setattr(time, "time", lambda: now + 3600)
    assert run(remote, identity=other) == first and len(calls) == 2
    assert remote.metrics["shared_payload_reads"] == 1

    class Registry:
        def get_instance(self, _):
            return info

    cache.control(Registry(), dict(action="clear", scope="database"))
    assert run(remote, identity=other) == first and len(calls) == 2
    assert run() == first and len(calls) == 3
    gen[0] = "changed"
    different = {"structuredContent": {"blob": "b" * 5000}}
    assert run(identity=other, send=lambda: different) == different
    assert run(remote, identity=other) == different
    assert run(remote) == first and len(calls) == 4
    monkeypatch.setattr(time, "time", lambda: now + 92000)
    assert run(remote) == first and len(calls) == 5


def test_corrupt_shared_payload_forces_live_read(case):
    cache, _, run, calls, info = case
    cache.control(None, dict(action="configure", compress=False, memory_mb=0))
    second = dict(info, idb_path="other.idb", pid=42)
    original = run()
    assert run(identity=second) == original and len(calls) == 2
    with rc._db(True) as db:
        db.execute("UPDATE entries SET payload=X'00' WHERE length(payload)>0")
    assert run(identity=second) == original and len(calls) == 3
    # Check before acquiring the lease and again after obtaining it.
    assert cache.metrics["corrupt"] == 2
    assert run() == original and len(calls) == 4
    assert run(identity=second) == run() == original and len(calls) == 4



def test_slow_writer_keeps_newer_worker_entry(case, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor

    cache, _, run, calls, info = case
    cache.control(None, dict(action="configure", compress=False, memory_mb=0))
    other = dict(info, idb_path="second.idb", pid=22, port=89)
    started, resume = threading.Event(), threading.Event()
    codec = rc._codec

    def delayed(raw, compress):
        if not started.is_set():
            started.set()
            assert resume.wait(10)
        return codec(raw, compress)

    monkeypatch.setattr(rc, "_codec", delayed)
    with ThreadPoolExecutor(1) as pool:
        slow = pool.submit(run)
        try:
            assert started.wait(10)
            time.sleep(0.02)
            first = run(rc.ReadCache(), identity=other)
        finally:
            resume.set()
        assert slow.result() == first

    fresh = rc.ReadCache()
    assert run(fresh, identity=other) == run(fresh) == first
    assert len(calls) == 2
    assert fresh.metrics["disk_hits"] == 2
    assert fresh.metrics["shared_payload_reads"] == 1


def test_cache_status_distinguishes_policy_from_eligibility(case):
    from types import SimpleNamespace
    cache, _, _, _, info = case
    registry = SimpleNamespace(get_instance=lambda key: info)
    args = dict(action="status", instance_id="test")
    status = cache.control(registry, args)
    assert status["settings"]["enabled"] and status["availability"]["reason"] == "unsupported_worker"
    assert not status["availability"]["eligible_now"]
    assert "availability" not in cache.control(None, dict(action="status"))
    cache.control(registry, dict(args, action="configure", enabled=False))
    assert cache.control(registry, args)["availability"]["reason"] == "disabled"
    cache.control(registry, dict(args, action="configure", enabled=True, memory_mb=0, disk_mb=0))
    assert cache.control(registry, args)["availability"]["reason"] == "no_storage"


def test_read_marker_diagnostics(monkeypatch):
    from types import SimpleNamespace
    from contextlib import nullcontext
    import hashlib
    import json
    g = rc.read_generation
    info = dict(type="idalib", host="localhost", pid=42, port=55, input_fingerprint={})
    monkeypatch.setattr(g, "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(g, "_tag", lambda *_: "test")
    monkeypatch.setattr(g, "time", SimpleNamespace(monotonic=lambda: 100))
    raw = bytearray(g.SIZE)
    monkeypatch.setattr(g, "mmap", SimpleNamespace(ACCESS_READ=1, mmap=lambda *a, **k: nullcontext(raw)))

    def publish(reason, tools=None, version=g.__version__, stamp=99):
        data = json.dumps(["worker", 4, version, tools, stamp]).encode()
        raw[:] = (b"\x01" + hashlib.sha256(data).digest() + data).ljust(g.SIZE, b"\0")
        status = g.availability(info, rc.DEFAULT)
        assert status["reason"] == reason
        assert status["eligible_now"] == bool(g.current(info, "list_funcs")) == (reason == "ready")
        return status

    assert publish("ready", ["list_funcs", "py_eval"])["eligible_tools"] == ["list_funcs"]
    assert not g.current(info, "py_eval") and not g.current(info, "get_bytes")
    publish("marker_expired", ["list_funcs"], stamp=95)
    publish("version_mismatch", ["list_funcs"], version="old")
    publish("no_supported_tools", [])
    publish("invalid_marker", "list_funcs")
    raw[1] ^= 1
    assert g.availability(info, rc.DEFAULT)["reason"] == "invalid_marker"
    raw[0] = 0
    assert g.availability(info, rc.DEFAULT)["reason"] == "marker_unavailable"
