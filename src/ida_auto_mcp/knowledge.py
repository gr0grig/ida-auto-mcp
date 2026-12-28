"""Versioned, data-only local function signatures. No IDA imports."""

from contextlib import closing
from functools import partial
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import tempfile

from .reuse_store import digest, encode, root, transaction

SCHEMA = """
CREATE TABLE IF NOT EXISTS packs (
  name TEXT PRIMARY KEY, state TEXT NOT NULL, revision INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS records (
  pack TEXT, id TEXT, src TEXT, entry TEXT, body BLOB, retired INTEGER DEFAULT 0,
  PRIMARY KEY(pack,id));
CREATE INDEX IF NOT EXISTS origins ON records(pack,src,entry);
CREATE TABLE IF NOT EXISTS keys (
  pack TEXT, level TEXT, size INTEGER, anchor TEXT, hash TEXT, id TEXT,
  PRIMARY KEY(pack,level,size,anchor,hash,id));
CREATE TABLE IF NOT EXISTS inventory (
  pack TEXT, source TEXT, entry TEXT, revision TEXT, PRIMARY KEY(pack,source,entry));
CREATE TABLE IF NOT EXISTS history (
  token TEXT PRIMARY KEY, pack TEXT, target TEXT, created REAL, result BLOB);
"""
store = partial(transaction, "knowledge", SCHEMA)
LIMIT = 32 << 20


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,80}", value):
        raise ValueError("Expected a simple collection or file identifier")
    return value


def available():
    try:
        import blake3

        return callable(blake3.blake3)
    except ImportError:
        return False


def fingerprint(level, platform, data, retain=True):
    try:
        from blake3 import blake3
    except ImportError:
        raise ValueError("Install the reuse extra (blake3) in the IDA worker Python") from None
    content = encode([1, level, platform, data])
    key = [len(content), blake3(content).hexdigest(), hashlib.sha256(content).hexdigest()]
    return dict(key=key, **({"material": data} if retain else {}))


def compare(a, b):
    if a["key"][:2] != b["key"][:2]:
        return "miss"
    if a["key"][2] != b["key"][2]:
        return "collision"
    if "material" not in a or "material" not in b:
        return "review"
    return "verified" if a["material"] == b["material"] else "collision"


def validate(row):
    if (
        not isinstance(row, dict)
        or not isinstance(row.get("name"), str)
        or not row["name"]
        or not row.get("reviewer")
    ):
        raise ValueError("Missing reviewed name or provenance")
    if not re.fullmatch("[0-9a-f]{64}", row["source"]) or not re.fullmatch("0x[0-9a-f]+", row["entry"]):
        raise ValueError("Bad source identity")
    if not {"exact", "normalized"} <= set(row["prints"]) or len(encode(row)) > 4 << 20:
        raise ValueError("Incomplete or oversized signature")
    for level, fp in row["prints"].items():
        size, first, second = fp["key"]
        if not 0 < size <= LIMIT or any(not re.fullmatch("[0-9a-f]{64}", h) for h in (first, second)):
            raise ValueError("Bad fingerprint")
        if "material" in fp and fingerprint(level, row["platform"], fp["material"]) != fp:
            raise ValueError("Signature material mismatch")


def _insert(db, pack, key, row):
    db.execute(
        "INSERT OR REPLACE INTO records VALUES(?,?,?,?,?,0)",
        (pack, key, row["source"], row["entry"], encode(row)),
    )
    for level, fp in row["prints"].items():
        n, anchor, sha = fp["key"]
        db.execute("INSERT OR IGNORE INTO keys VALUES(?,?,?,?,?,?)", (pack, level, n, anchor, sha, key))


def _has_learning(db):
    return bool(db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='learning'").fetchone())


DEFAULT_COLLECTION = "imprint_auto"
_DEFAULT_POLICY = (DEFAULT_COLLECTION, 0, None)


def learning_scope(path, source):
    return digest([os.path.normcase(os.path.abspath(path)), source])


def _learning_tables(db):
    db.execute(
        "CREATE TABLE IF NOT EXISTS learning(scope TEXT PRIMARY KEY, pack TEXT, retain INTEGER, epoch TEXT)"
    )
    db.execute("CREATE TABLE IF NOT EXISTS learning_paused(scope TEXT PRIMARY KEY)")
    # Older workers pause or disconnect a collector by deleting its row.
    db.execute(
        "CREATE TRIGGER IF NOT EXISTS pause_learning AFTER DELETE ON learning BEGIN "
        "INSERT OR IGNORE INTO learning_paused VALUES(OLD.scope); END"
    )


def _policy(db, scope):
    if _has_learning(db):
        policy = db.execute("SELECT pack,retain,epoch FROM learning WHERE scope=?", (scope,)).fetchone()
        if policy:
            return policy
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='learning_paused'").fetchone():
            if db.execute("SELECT 1 FROM learning_paused WHERE scope=?", (scope,)).fetchone():
                return None
    state = db.execute("SELECT state FROM packs WHERE name=?", (DEFAULT_COLLECTION,)).fetchone()
    return _DEFAULT_POLICY if state in (None, ("enabled",)) else None


def learning(scope, action="learning", pack="", material=False):
    """Report policy without writing. Bind a new default once, before the first paired check."""
    if action in ("learning", "ensure"):
        current = _DEFAULT_POLICY
        if (root(create=False) / "knowledge.sqlite3").is_file():
            with store() as db:
                current = _policy(db, scope)
        if action == "learning" or current != _DEFAULT_POLICY:
            return current
    elif action not in ("learn", "pause"):
        raise ValueError("Invalid learning action")

    with store(write=True) as db:
        _learning_tables(db)
        if action == "pause":
            db.execute("DELETE FROM learning WHERE scope=?", (scope,))
            db.execute("INSERT OR IGNORE INTO learning_paused VALUES(?)", (scope,))
            return None
        if action == "ensure":
            # Never override a concurrent pause or an explicit destination.
            current = _policy(db, scope)
            if current != _DEFAULT_POLICY:
                return current
            pack, material = DEFAULT_COLLECTION, False
        identifier(pack)
        if not available():
            raise ValueError("Install the reuse extra (blake3) first")
        db.execute("INSERT OR IGNORE INTO packs VALUES(?, 'enabled', 0)", (pack,))
        if db.execute("SELECT state FROM packs WHERE name=?", (pack,)).fetchone() != ("enabled",):
            raise ValueError("Select an enabled local collection")
        policy = (pack, int(material), os.urandom(16).hex())
        db.execute("INSERT OR REPLACE INTO learning VALUES(?,?,?,?)", (scope, *policy))
        db.execute("DELETE FROM learning_paused WHERE scope=?", (scope,))
        return policy


def _facts(row):
    """Compare explicit facts only. Never combine unrelated snapshots into a fabricated record."""
    values = {}
    if not row.get("unnamed"):
        values["name"] = row["name"]
    for index, text in enumerate(row.get("comments", [])):
        if text:
            values["comment", index] = text
    for addr, comments in row.get("notes", {}).items():
        for i, text in enumerate(comments):
            if text:
                values["note", addr, i] = text
    packet = row.get("metadata") or {}
    if packet.get("prototype"):
        values["prototype"] = packet["prototype"]
    for name, shape in packet.get("types", {}).get("shapes", {}).items():
        values["type", name] = shape
    for name, item in packet.get("observed_types", {}).items():
        values["type", name] = item["shape"]
    for group in ("globals", "locals"):
        for var in packet.get(group, []):
            for field, value in var["values"].items():
                values[group, var["id"], field] = value
    for chunk, offset, kind, internal, name, *_ in row.get("refs", []):
        if internal is None and name and not name.startswith("literal:"):
            values["ref", chunk, offset, kind] = name
    return values


def learn_records(scope, policy, records):
    pack, retain, _ = policy
    result = dict(collection=pack, stored=0, unchanged=0, conflicts=[], skipped=0)
    groups = {}
    with store(write=True) as db:
        if db.execute(
            "SELECT pack,retain,epoch FROM learning WHERE scope=?", (scope,)
        ).fetchone() != policy or db.execute("SELECT state FROM packs WHERE name=?", (pack,)).fetchone() != (
            "enabled",
        ):
            raise ValueError("Learning settings changed during inspection")
        for row in records:
            validate(row)
            if (
                not row.get("automatic")
                or not row["unsafe"]
                or any(("material" in fp) != bool(retain) for fp in row["prints"].values())
            ):
                raise ValueError("Invalid observational record")
            facts = _facts(row)
            if not facts:
                result["skipped"] += 1
                continue
            origin = pack, row["source"], row["entry"]
            retire = []
            differences = set()
            redundant = False
            for key, body in db.execute(
                "SELECT id,body FROM records WHERE pack=? AND src=? AND entry=? AND retired=0", origin
            ):
                if hashlib.sha256(body).hexdigest() != key:
                    raise ValueError("Knowledge record checksum mismatch")
                old = json.loads(body)
                if old["prints"]["exact"]["key"] != row["prints"]["exact"]["key"]:
                    continue
                previous = _facts(old)
                old_material = "material" in old["prints"]["exact"]
                differences.update(k for k in facts.keys() & previous.keys() if facts[k] != previous[k])
                if facts.items() <= previous.items() and (old_material or not retain):
                    redundant = True
                elif (
                    old.get("automatic")
                    and previous.items() <= facts.items()
                    and (retain or not old_material)
                ):
                    retire.append((pack, key))
            if differences:
                # Keep the original addresses and strict classification. Share compact
                # fact paths across functions affected by one edited declaration.
                paths = tuple(sorted((k if isinstance(k, tuple) else (k,) for k in differences), key=repr))
                groups.setdefault(paths, []).append(len(result["conflicts"]))
                result["conflicts"].append(row["entry"])
            if redundant:
                result["unchanged"] += 1
                continue
            db.executemany("UPDATE records SET retired=1 WHERE pack=? AND id=?", retire)
            _insert(db, pack, digest(row), row)
            result["stored"] += 1
        if result["stored"]:
            db.execute("UPDATE packs SET revision=revision+1 WHERE name=?", (pack,))
    if groups:
        result["conflict_groups"] = [
            dict(indexes=indexes, facts=[list(path) for path in paths[:12]], omitted=max(0, len(paths) - 12))
            for paths, indexes in groups.items()
        ]
    return result


def save(pack, records, *, supersede=False, imported=False):
    identifier(pack)
    rows = {}
    for row in records:
        validate(row)
        rows[digest(row)] = row
    if not rows:
        return 0
    with store(write=True) as db:
        if imported and db.execute("SELECT 1 FROM packs WHERE name=?", (pack,)).fetchone():
            raise ValueError("Import requires an unused collection")
        db.execute(
            "INSERT OR IGNORE INTO packs VALUES(?,?,0)", (pack, "untrusted" if imported else "enabled")
        )
        if db.execute("SELECT state FROM packs WHERE name=?", (pack,)).fetchone()[0] != (
            "untrusted" if imported else "enabled"
        ):
            raise ValueError("Collection is not writable")
        for key, row in rows.items():
            origin = pack, row["source"], row["entry"]
            if supersede:
                db.execute("UPDATE records SET retired=1 WHERE pack=? AND src=? AND entry=?", origin)
            _insert(db, pack, key, row)
        db.execute("UPDATE packs SET revision=revision+1 WHERE name=?", (pack,))
    return len(rows)


def load(pack, *, active=True, selectors=None):
    identifier(pack)
    with store() as db:
        status = db.execute("SELECT state,revision FROM packs WHERE name=?", (pack,)).fetchone()
        if not status or (active and status[0] != "enabled"):
            raise ValueError("Select an enabled collection")
        results = {}

        def read(cursor):
            for key, body in cursor:
                if key != hashlib.sha256(body).hexdigest():
                    raise ValueError("Knowledge record checksum mismatch")
                results[key] = json.loads(body)

        if selectors is None:
            read(db.execute("SELECT id,body FROM records WHERE pack=? AND retired=0 ORDER BY id", (pack,)))
        else:
            for level, size, anchor in sorted(set(selectors)):
                read(
                    db.execute(
                        """SELECT r.id,r.body FROM keys k JOIN records r
                     ON r.pack=k.pack AND r.id=k.id WHERE k.pack=? AND k.level=? AND k.size=?
                     AND k.anchor=? AND r.retired=0 ORDER BY r.id""",
                        (pack, level, size, anchor),
                    )
                )
        return status[1], results


def legacy(name, arch, raw):
    """Read v1 suggestions only. Legacy hashes cannot authorize application."""
    base = Path(os.environ.get("IDA_AUTO_MCP_LIBRARY_DIR") or Path.home() / ".ida-auto-mcp" / "libraries")
    path = base / (identifier(name) + ".sqlite3")
    if not path.is_absolute() or path.is_symlink() or not path.is_file():
        raise ValueError("Missing local name_library")
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=0.25)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        return [
            r[0]
            for r in db.execute(
                "SELECT DISTINCT name FROM symbols_v1 WHERE arch=? AND raw=? ORDER BY name LIMIT 20",
                (arch, raw),
            )
        ]


def packfile(key):
    path = root() / (identifier(key) + ".iamcp.json")
    if path.is_symlink():
        raise ValueError("Unexpected pack link")
    return path


def export(pack, filename, include_material=False):
    _, rows = load(pack)
    if include_material and any("material" not in row["prints"]["exact"] for row in rows.values()):
        raise ValueError("Re-capture all selected functions with retain_material first")
    if not include_material:
        for record in rows.values():
            for fp in record["prints"].values():
                fp.pop("material", None)
    data = dict(
        format=1, technology="IMPRINT", records=sorted(rows.values(), key=digest), material=include_material
    )
    raw = encode(dict(data, checksum=digest(data)))
    if len(raw) > LIMIT:
        raise ValueError("Pack exceeds 32 MiB")
    path = packfile(filename)
    with tempfile.TemporaryDirectory(dir=root()) as folder:
        tmp = Path(folder) / "pack"
        tmp.write_bytes(raw)
        os.link(tmp, path)  # No clobber, even with concurrent exporters.
    return dict(path=str(path), records=len(rows), checksum=digest(data))


def inspect_file(filename):
    with packfile(filename).open("rb") as f:
        raw = f.read(LIMIT + 1)
    if len(raw) > LIMIT:
        raise ValueError("Pack exceeds 32 MiB")
    data = json.loads(raw)
    if (
        data.pop("checksum") != digest(data)
        or data["format"] != 1
        or data.get("technology") != "IMPRINT"
        or not data["records"]
    ):
        raise ValueError("Invalid pack or checksum")
    if type(data.get("material")) is not bool or not isinstance(data["records"], list):
        raise ValueError("Invalid pack manifest")
    for row in data["records"]:
        validate(row)
        if any(("material" in fp) != data["material"] for fp in row["prints"].values()):
            raise ValueError("Material policy mismatch")
    return data


def control(action, pack="", filename="", include_material=False, confirm=""):
    if action == "export":
        return export(pack, filename, include_material)
    if action in ("validate", "import"):
        data = inspect_file(filename)
        if action == "import":
            save(pack, data["records"], imported=True)
        return dict(checksum=digest(data), records=len(data["records"]), material=data["material"])
    if action == "list":
        with store() as db:
            return dict(
                technology="IMPRINT",
                collections=list(db.execute("SELECT name,state,revision FROM packs ORDER BY name")),
                dual_hash=available(),
            )
    identifier(pack)
    if action == "trust":
        revision, rows = load(pack, active=False)
        material = any("material" in row["prints"]["exact"] for row in rows.values())
        checksum = digest(
            dict(format=1, technology="IMPRINT", records=list(rows.values()), material=material)
        )
        # A trust decision names the entire collection as actually stored.
        if confirm != checksum:
            return dict(checksum=checksum, revision=revision, trusted=False)
    state = {"enable": "enabled", "disable": "disabled", "revoke": "revoked", "trust": "enabled"}.get(action)
    if not state and action != "delete":
        raise ValueError("Unsupported collection action")
    with store(write=True) as db:
        old = db.execute("SELECT state,revision FROM packs WHERE name=?", (pack,)).fetchone()
        if not old or old[0] == "revoked" and action != "delete":
            raise ValueError("Unknown or revoked collection")
        if action in ("delete", "disable", "revoke") and _has_learning(db):
            _learning_tables(db)
            db.execute("DELETE FROM learning WHERE pack=?", (pack,))
        if action == "delete":
            if confirm != pack:
                raise ValueError("Confirm deletion with the exact collection name")
            for table in ("keys", "records", "inventory", "packs"):
                db.execute(
                    f"DELETE FROM {table} WHERE " + ("name" if table == "packs" else "pack") + "=?", (pack,)
                )
            return dict(deleted=True)
        if old[0] == "untrusted" and action not in ("trust", "revoke"):
            raise ValueError("Trust the imported pack first")
        if action == "trust" and old != ("untrusted", revision):
            raise ValueError("Collection changed or already trusted")
        db.execute("UPDATE packs SET state=?,revision=revision+1 WHERE name=?", (state, pack))
        return dict(
            state=state,
            previous_applications=[
                r[0] for r in db.execute("SELECT token FROM history WHERE pack=? ORDER BY created", (pack,))
            ],
        )
