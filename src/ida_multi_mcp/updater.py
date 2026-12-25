"""Download the fixed GitHub distribution. Never write into a checkout or site-packages."""
from io import BytesIO
import json
import os
from pathlib import Path
import re
import stat
import shutil
import tempfile
from urllib.request import build_opener, HTTPRedirectHandler, Request
from zipfile import ZipFile

import ida_multi_mcp as package
from ._release import digest_files, installed, manifest, update_dir, version_key
from .filelock import FileLock

REPO = "gr0grig/ida-auto-mcp"
MANIFEST = f"https://raw.githubusercontent.com/{REPO}/updates/release.json"
ARCHIVE = f"https://codeload.github.com/{REPO}/zip/"
PREFIX = "src/ida_multi_mcp/"
MAX_ARCHIVE = 16 * 1024 * 1024
MAX_CONTENT = 48 * 1024 * 1024


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _download(url: str, limit: int) -> bytes:
    request = Request(url, headers={"User-Agent": "ida-auto-mcp", "Cache-Control": "no-cache"})
    with build_opener(_NoRedirect).open(request, timeout=12) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Update exceeds the download limit")
    return data


def package_files(data: bytes, prefix: str = PREFIX) -> dict[str, bytes]:
    files = {}
    seen = set()
    remaining = MAX_CONTENT
    with ZipFile(BytesIO(data)) as archive:
        if len(archive.infolist()) > 2000:
            raise ValueError("Too many archive entries")
        for entry in archive.infolist():
            if entry.is_dir() or not entry.filename.startswith(prefix):
                continue
            if entry.orig_filename != entry.filename:
                raise ValueError("Noncanonical archive name")
            name = entry.filename[len(prefix):]
            if (not re.fullmatch(r"(?:[a-zA-Z0-9_]+/)*[\w-]+\.(?:py|txt|json|md)", name, re.ASCII)
                    or name.lower() in seen or stat.S_ISLNK(entry.external_attr >> 16)
                    or any(re.fullmatch(r"CON|PRN|AUX|NUL|COM\d|LPT\d", part.split(".")[0], re.I)
                           for part in name.split("/"))):
                raise ValueError(f"Invalid update entry {name!r}")
            seen.add(name.lower())
            remaining -= entry.file_size
            if remaining < 0:
                raise ValueError("Unpacked update is too large")
            files[name] = archive.read(entry)
    return files


def validate(files: dict[str, bytes], info: dict) -> None:
    if digest_files(files) != info["sha256"]:
        raise ValueError("GitHub update checksum mismatch. Retry after publication completes.")
    required = {"__init__.py", "ida_mcp/__init__.py", "ida_mcp/api_core.py", "plugin/ida_multi_mcp.py",
                "server.py", "ida_tool_schemas.json", "recovery-guide.md", "_release.py", "updater.py",
                "hot_reload.py", "__main__.py", "idalib_worker.py"}
    if not required.issubset(files):
        raise ValueError("Incomplete plugin package")
    match = re.search(rb'^__version__ = "([0-9.]+)"\r?$', files["__init__.py"], re.M)
    if not match or match[1].decode() != info["version"]:
        raise ValueError("Package and manifest versions differ")
    tools = {row["name"] for row in json.loads(files["ida_tool_schemas.json"])}
    if not {"plugin_update", "server_health", "idb_save"}.issubset(tools):
        raise ValueError("Incomplete worker catalogue")
    for name, content in files.items():
        if name.endswith(".py"):
            compile(content, name, "exec", dont_inherit=True)


def _stage(folder, info, files):
    destination = folder / info["sha256"]
    if destination.exists():
        # A previous process may already be using this immutable runtime.
        actual = {p.relative_to(destination).as_posix(): p.read_bytes()
                  for p in destination.rglob("*") if p.is_file() and "__pycache__" not in p.parts}
        if actual != files:
            raise ValueError("The cached update has been modified")
        return destination
    with tempfile.TemporaryDirectory(dir=folder) as temp:
        staging = Path(temp) / "runtime"
        for name, content in files.items():
            path = staging / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        staging.rename(destination)
    return destination


def prepare(action: str):
    """Network and syntax checks run outside the GUI thread."""
    if action == "reload":
        return None, None
    if action not in ("check", "install"):
        raise ValueError("Use check, install or reload")
    # GitHub can cache a branch manifest for several minutes. Its source
    # archive must be immutable even if a newer publication just landed.
    raw = _download(MANIFEST, 4096)
    info = manifest(raw)
    revision = json.loads(raw).get("revision")
    if not isinstance(revision, str) or not re.fullmatch("[0-9a-f]{40}", revision):
        raise ValueError("Invalid GitHub update revision")
    current, _ = installed(package.BASE_PACKAGE, package.BASE_VERSION)
    files = None
    if action == "install" and version_key(info["version"]) > version_key(current):
        files = package_files(_download(ARCHIVE + revision, MAX_ARCHIVE),
                              f"ida-auto-mcp-{revision}/{PREFIX}")
        validate(files, info)
    return info, files


def _publish(folder, info):
    with tempfile.TemporaryDirectory(dir=folder) as temp:
        pointer = Path(temp) / "current.json"
        pointer.write_text(json.dumps(info), encoding="utf-8")
        os.replace(pointer, folder / "current.json")


def apply(action, prepared, server, *, from_request=False):
    """Select the newest installed runtime again under the cross-process lock."""
    from .hot_reload import activate

    info, files = prepared
    base = package.BASE_PACKAGE
    folder = update_dir(base)
    before = server.version
    latest = info["version"] if info else None

    def result(status, version):
        return dict(ok=True, status=status, previous_version=before, installed_version=version,
                    running_version=server.version, latest_version=latest,
                    restart_server=package.__version__ != version)

    current, path = installed(base, package.BASE_VERSION)
    if action == "check":
        if version_key(latest) > version_key(current):
            return result("available", current)
        return result("reload_required" if before != current else "current", current)

    with FileLock(str(folder / "install.lock"), timeout=0.25):
        current, path = installed(base, package.BASE_VERSION)
        update = action == "install" and version_key(latest) > version_key(current)
        new_directory = update and not (folder / info["sha256"]).exists()
        if update:
            if files is None:
                raise ValueError("Installation changed during download. Check again.")
            current = latest
            path = _stage(folder, info, files)
        elif action == "install" and before == current:
            return result("current", current)
        if version_key(current) < version_key(before):
            raise ValueError("Refusing to downgrade the running plugin")
        try:
            activate(server, path, current, from_request=from_request,
                     publish=(lambda: _publish(folder, info)) if update else None)
        except Exception:
            if new_directory and installed(base, package.BASE_VERSION)[1] != path:
                shutil.rmtree(path)
            raise
        return result("updated" if update else "reloaded", current)
