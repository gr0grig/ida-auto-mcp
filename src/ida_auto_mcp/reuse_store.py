"""Private, bounded transactions for the two local reuse stores."""

from contextlib import closing, contextmanager
import hashlib
import json
import os
from pathlib import Path
import sqlite3


def root(*, create=True):
    from .registry import get_default_registry_path

    folder = Path(
        os.environ.get("IDA_AUTO_MCP_REUSE_DIR") or Path(get_default_registry_path()).parent / "reuse"
    )
    if not folder.is_absolute() or folder.is_symlink() or folder.as_posix().startswith("//"):
        raise ValueError("Expected a local absolute reuse directory")
    if create:
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    return folder


def encode(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(data):
    return hashlib.sha256(encode(data)).hexdigest()


@contextmanager
def transaction(name, schema, *, write=False, timeout=0.25):
    path = root() / (name + ".sqlite3")
    if path.is_symlink():
        raise ValueError("Unexpected storage link")
    with closing(sqlite3.connect(path, timeout=timeout, isolation_level=None)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if version not in (0, 1):
            raise ValueError("Unsupported local storage schema")
        if not version:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("BEGIN IMMEDIATE;\n" + schema + "\nPRAGMA user_version=1; COMMIT;")
        db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        yield db
        db.commit()
