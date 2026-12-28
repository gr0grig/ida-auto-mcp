import json
import sqlite3

import pytest

from ida_auto_mcp import knowledge as k


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("IDA_AUTO_MCP_REUSE_DIR", str(tmp_path))
    monkeypatch.setenv("IDA_AUTO_MCP_LIBRARY_DIR", str(tmp_path))
    pytest.importorskip("blake3")


def record(name="Known"):
    return dict(
        name=name,
        reviewer="test",
        source="a" * 64,
        entry="0x1",
        platform=["x86"],
        prints={level: k.fingerprint(level, ["x86"], ["ab", "c"]) for level in ("exact", "normalized")},
    )


def test_double_collision():
    first = record()["prints"]["exact"]
    assert k.compare(first, first) == "verified"
    assert k.compare(first, k.fingerprint("exact", ["x86"], ["a", "bc"])) == "miss"
    assert k.compare(first, dict(first, key=first["key"][:2] + ["b" * 64])) == "collision"
    assert k.compare(first, dict(first, material=["abc"])) == "collision"
    assert k.compare(first, dict(key=first["key"])) == "review"


def test_revisions_and_trust():
    rows = [record(), record("Other")]
    k.save("a", rows)
    first = k.export("a", "one")
    assert first["checksum"] == k.export("a", "two")["checksum"]
    assert "material" not in k.inspect_file("one")["records"][0]["prints"]["exact"]
    k.control("import", "b", "one")
    for action in ("enable", "disable"):
        with pytest.raises(ValueError):
            k.control(action, "b")
    with pytest.raises(ValueError):
        k.load("b")
    assert k.control("trust", "b", confirm=first["checksum"])["state"] == "enabled"
    assert len(k.load("b")[1]) == 2
    k.save("a", [record("Last")], supersede=True)
    assert len(k.load("a")[1]) == 1
    k.control("revoke", "b")
    with pytest.raises(ValueError):
        k.control("enable", "b")
    assert k.control("delete", "b", confirm="b")["deleted"]
    data = json.loads(k.packfile("one").read_text())
    data["records"][0]["name"] = "Broken"
    k.packfile("one").write_text(json.dumps(data))
    with pytest.raises(ValueError):
        k.inspect_file("one")
    with pytest.raises(ValueError):
        k.inspect_file("../one")


def test_legacy_read_only(tmp_path):
    with sqlite3.connect(tmp_path / "earlier.sqlite3") as db:
        db.execute("CREATE TABLE symbols_v1(arch,raw,name)")
        db.execute("INSERT INTO symbols_v1 VALUES('x86','digest','Example')")
    db.close()
    assert k.legacy("earlier", "x86", "digest") == ["Example"]
    assert not k.legacy("earlier", "arm", "digest")


def test_learning_versions_and_fences():
    from concurrent.futures import ThreadPoolExecutor

    assert k.learning("a") == ("imprint_auto", 0, None)
    policy = k.learning("a", "learn", "notes", True)
    assert k.learning("b") == ("imprint_auto", 0, None)
    row = dict(record(), automatic=True, unsafe=True, comments=["", ""], notes={})
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: k.learn_records("a", policy, [row]), range(2)))
    assert sum(r["stored"] for r in results) == 1
    assert k.load("notes")[0] == 1
    richer = dict(row, notes={"0+0x0": ["a note", ""]})
    assert k.learn_records("a", policy, [richer])["stored"] == 1
    assert k.learn_records("a", policy, [row])["unchanged"] == 1
    assert list(k.load("notes")[1].values()) == [richer]
    changed = dict(richer, name="Another")
    assert k.learn_records("a", policy, [changed])["conflicts"] == [row["entry"]]
    assert len(k.load("notes")[1]) == 2
    assert k.learning("a", "pause") is None
    assert k.learning("a", "learn", "notes", True) != policy
    with pytest.raises(ValueError, match="settings changed"):
        k.learn_records("a", policy, [row])
    k.control("disable", "notes")
    assert k.learning("a") is None
    with pytest.raises(ValueError):
        k.learning("b", "learn", "notes")
    k.control("enable", "notes")
    assert k.learning("a") is None


def test_learning_material_and_unnamed():
    row = dict(record(), automatic=True, unsafe=True, unnamed=True, name="<unnamed>")
    policy = k.learning("a", "learn", "observations")
    with pytest.raises(ValueError, match="observational"):
        k.learn_records("a", policy, [row])
    for fp in row["prints"].values():
        del fp["material"]
    assert k.learn_records("a", policy, [row])["skipped"] == 1
    row["metadata"] = dict(globals=[dict(id="0x1", values=dict(name="index"))])
    assert k.learn_records("a", policy, [row])["stored"] == 1
    k.control("revoke", "observations")
    assert k.learning("a") is None
    with pytest.raises(ValueError):
        k.learn_records("a", policy, [row])


def test_default_capture_and_explicit_pause(tmp_path):
    first = k.learning_scope(tmp_path / "one.i64", "a" * 64)
    second = k.learning_scope(tmp_path / "two.i64", "a" * 64)
    assert k.learning(first) == ("imprint_auto", 0, None)
    assert not (tmp_path / "knowledge.sqlite3").exists()
    k.learning(second, "pause")
    assert k.learning(second, "ensure") is None
    policy = k.learning(first, "ensure")
    assert policy[:2] == ("imprint_auto", 0) and policy[2]
    assert k.learning(first, "ensure") == policy
    row = dict(record(), automatic=True, unsafe=True)
    for fp in row["prints"].values():
        del fp["material"]
    assert k.learn_records(first, policy, [row])["stored"] == 1
    assert k.learn_records(first, policy, [row])["unchanged"] == 1
    # A worker running 1.63-1.65 knows only the original DELETE operation.
    with k.store(write=True) as db:
        db.execute("DELETE FROM learning WHERE scope=?", (first,))
    assert k.learning(first, "ensure") is None
    with pytest.raises(ValueError, match="settings changed"):
        k.learn_records(first, policy, [row])
    explicit = k.learning(first, "learn", "custom", True)
    assert k.learning(first, "ensure") == explicit
    k.control("disable", "imprint_auto")
    assert k.learning("new", "ensure") is None
    assert k.learning(first, "ensure") == explicit


def test_default_concurrent_first_check_and_pause():
    from concurrent.futures import ThreadPoolExecutor

    with ThreadPoolExecutor(max_workers=5) as pool:
        policies = list(pool.map(lambda _: k.learning("new", "ensure"), range(12)))
        assert len(set(policies)) == 1
        list(pool.map(lambda i: k.learning("other", "pause" if i == 3 else "ensure"), range(12)))
    assert k.learning("other", "ensure") is None
    assert k.learning("new") == policies[0]


def test_first_open_retries_only_busy_wal_setup(monkeypatch):
    from ida_auto_mcp import reuse_store

    original = sqlite3.connect
    attempts = []

    class FirstOpen(sqlite3.Connection):
        def execute(self, sql, *args, **kwargs):
            if sql == "PRAGMA journal_mode=WAL":
                attempts.append(sql)
                if len(attempts) == 1:
                    error = sqlite3.OperationalError("database is locked")
                    error.sqlite_errorcode = sqlite3.SQLITE_BUSY
                    raise error
            return super().execute(sql, *args, **kwargs)

    monkeypatch.setattr(reuse_store.sqlite3, "connect",
                        lambda *a, **kw: original(*a, **kw, factory=FirstOpen))
    assert k.learning("new", "ensure")[:2] == ("imprint_auto", 0)
    assert len(attempts) == 2


def test_changed_callback_layout_groups_keep_competing_records():
    policy = k.learning("scope", "learn", "notes", True)

    def batch(shape):
        return [dict(record(), entry=hex(i), automatic=True, unsafe=True,
                     metadata={"observed_types": {"WindowOps": {"shape": shape}}})
                for i in range(1, 16)]

    assert k.learn_records("scope", policy, batch("before"))["stored"] == 15
    for new in (15, 0):
        result = k.learn_records("scope", policy, batch("after"))
        assert result["stored"] == new and result["unchanged"] == 15 - new
        assert result["conflicts"] == [hex(i) for i in range(1, 16)]
        assert result["conflict_groups"] == [
            dict(indexes=list(range(15)), facts=[["type", "WindowOps"]], omitted=0)
        ]
        assert len(k.load("notes")[1]) == 30
