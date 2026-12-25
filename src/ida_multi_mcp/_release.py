"""Small, SDK-independent bootstrap shared by the launcher and publisher."""
import hashlib
import json
import os
import re
from pathlib import Path


def version_key(value: str) -> tuple[int, int]:
    if not isinstance(value, str) or not re.fullmatch(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", value):
        raise ValueError("Expected major.minor integers")
    major, minor = value.split(".")
    return int(major), int(minor)


def update_dir(base: Path) -> Path:
    key = hashlib.sha256(os.fsencode(os.path.normcase(str(base)))).hexdigest()[:20]
    return Path.home() / ".ida-mcp" / "updates" / key


def manifest(data: bytes) -> dict:
    item = json.loads(data)
    if not isinstance(item, dict) or item.get("format") != 1:
        raise ValueError("Unsupported update format")
    version_key(item.get("version"))
    digest = item.get("sha256")
    if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
        raise ValueError("Invalid update checksum")
    return dict(format=1, version=item["version"], sha256=digest)


def installed(base: Path, version: str) -> tuple[str, Path]:
    folder = update_dir(base)
    try:
        info = manifest((folder / "current.json").read_bytes())
        path = folder / info["sha256"]
        if (version_key(info["version"]) > version_key(version)
                and (path / "ida_mcp" / "api_core.py").is_file()
                and (path / "server.py").is_file()):
            return info["version"], path
    except (OSError, ValueError):
        pass
    return version, base


def digest_files(files: dict[str, bytes]) -> str:
    """Hash normalized package paths and raw file digests, independent of ZIP metadata."""
    checksum = hashlib.sha256()
    for name in sorted(files):
        checksum.update(name.encode("utf-8") + b"\0" + hashlib.sha256(files[name]).digest())
    return checksum.hexdigest()
