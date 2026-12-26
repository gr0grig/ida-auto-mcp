"""Bounded fingerprints of successful fresh scans, separate from the IDB."""

import hashlib
import json
import os
from pathlib import Path
from contextlib import closing

from .registry import get_default_registry_path

_MAX_ROWS = 150_000


def database_key(selection, version):
    import ida_loader
    from .identity import read_input_fingerprint

    path = ida_loader.get_path(ida_loader.PATH_TYPE_IDB)
    identity = read_input_fingerprint()
    if not path or not identity:
        raise ValueError("Missing database identity")
    key = [os.path.normcase(os.path.realpath(path)), identity, version, selection]
    return hashlib.sha256(json.dumps(key, sort_keys=True).encode()).hexdigest()


def exchange(scope, addresses, updates=None):
    """No IDB path, raw findings, pseudocode or symbol names are stored."""
    import sqlite3

    target = Path(get_default_registry_path() + ".scans.sqlite3")
    if updates is None and not target.exists():
        return {}
    target.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(target, timeout=0.05)) as db, db:
        db.execute("""CREATE TABLE IF NOT EXISTS pages (
            scope TEXT, ea TEXT, tree TEXT, findings TEXT, UNIQUE(scope,ea))""")
        if updates is not None:
            db.executemany(
                "INSERT OR REPLACE INTO pages VALUES(?,?,?,?)",
                [(scope, ea, tree, raw) for ea, (tree, raw) in updates.items()],
            )
            # Row numbers increase on replacement. Expire old observations
            # by write count without sorting or reading the whole history.
            db.execute(
                "DELETE FROM pages WHERE rowid <= (SELECT max(rowid) FROM pages) - ?",
                (_MAX_ROWS,),
            )
            return
        slots = ",".join("?" for _ in addresses)
        rows = db.execute(
            f"SELECT ea,tree,findings FROM pages WHERE scope=? AND ea IN ({slots})",
            [scope, *addresses],
        )
        return {ea: (tree, raw) for ea, tree, raw in rows}
