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
