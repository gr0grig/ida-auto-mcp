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

    c.control(None, dict(action="configure", enabled=True))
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

    assert (read(), read()) == (1, 2)
    assert not markers and not folder.exists()
    other.control(None, dict(action="configure", enabled=False))
    assert read() == 3 and not markers
    other.control(None, dict(action="configure", enabled=True))
    assert (read(), read()) == (4, 4)
    previous = len(markers)
    assert previous > 0
    other.control(None, dict(action="stop"))
    assert (read(), read()) == (5, 6)
    assert len(markers) == previous
