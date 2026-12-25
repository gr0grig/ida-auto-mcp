"""Install the latest stable GitHub release from a single package download."""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import tempfile
import tomllib
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import build_opener, HTTPRedirectHandler, Request
import zipfile

import ida_auto_mcp as package
from ._release import digest_files, installed, update_dir, version_key
from .filelock import FileLock

REPO = "gr0grig/ida-auto-mcp"
RELEASES = f"https://github.com/{REPO}/releases"
ASSET = "ida-auto-mcp.zip"
LATEST = f"{RELEASES}/latest/download/{ASSET}"
PREFIX = "src/ida_auto_mcp/"
MAX_ARCHIVE = 16 * 1024 * 1024
MAX_FILE = 8 * 1024 * 1024
MAX_CONTENT = 48 * 1024 * 1024


class _ReleaseRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urlsplit(newurl)
        if target.scheme != "https" or not (
            target.netloc in ("release-assets.githubusercontent.com", "objects.githubusercontent.com")
            or (target.netloc == "github.com" and re.fullmatch(
                rf"/{REPO}/releases/download/v?[0-9]+\.[0-9]+/{re.escape(ASSET)}", target.path))
        ):
            raise ValueError("Unexpected GitHub release redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _download() -> bytes:
    request = Request(LATEST, headers={"User-Agent": "ida-auto-mcp", "Cache-Control": "no-cache"})
    try:
        with build_opener(_ReleaseRedirect).open(request, timeout=20) as response:
            data = response.read(MAX_ARCHIVE + 1)
    except HTTPError as exc:
        exc.close()
        if exc.code == 404:
            raise ValueError(f"No stable GitHub release with {ASSET} is available") from exc
        raise
    if len(data) > MAX_ARCHIVE:
        raise ValueError("Update exceeds the download limit")
    return data


def _project(raw: bytes) -> tuple[str, dict[str, str]]:
    metadata = tomllib.loads(raw.decode("utf-8"))
    project = metadata.get("project")
    if not isinstance(project, dict) or project.get("name") != "ida-auto-mcp":
        raise ValueError("Unexpected GitHub project")
    version = project.get("version")
    version_key(version)
    files = metadata.get("tool", {}).get("ida-auto-mcp", {}).get("files")
    if not isinstance(files, dict) or not 1 <= len(files) <= 2000:
        raise ValueError("Missing or invalid package file list")
    seen = set()
    for name, digest in files.items():
        if (not re.fullmatch(r"(?:[a-zA-Z0-9_]+/)*[\w-]+\.(?:py|txt|json|md)", name, re.ASCII)
                or name.lower() in seen or len(name) > 240
                or any(re.fullmatch(r"CON|PRN|AUX|NUL|COM\d|LPT\d", part.split(".")[0], re.I)
                       for part in name.split("/"))):
            raise ValueError(f"Invalid update entry {name!r}")
        seen.add(name.lower())
        if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
            raise ValueError(f"Invalid checksum for {name}")
    return version, files


def _read_release(data: bytes, current: str, install: bool):
    """Read only declared files into memory. Never unpack paths supplied by the ZIP."""
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        entries = archive.infolist()
        names = {entry.filename for entry in entries}
        if len(entries) != len(names) or len(entries) > 2002:
            raise ValueError("Duplicate or excessive release entries")
        if "pyproject.toml" not in names or archive.getinfo("pyproject.toml").file_size > 512 * 1024:
            raise ValueError("Missing or oversized release metadata")
        if any(entry.file_size > MAX_FILE or entry.orig_filename != entry.filename
               or (entry.external_attr >> 16) & 0o170000 == 0o120000 for entry in entries):
            raise ValueError("Invalid or oversized release entry")
        if sum(entry.file_size for entry in entries) > MAX_CONTENT:
            raise ValueError("Update is too large")
        version, expected = _project(archive.read("pyproject.toml"))
        if names - {"pyproject.toml", "README.md"} != {PREFIX + name for name in expected}:
            raise ValueError("Release content does not match the manifest")
        info = dict(format=1, version=version)
        if not install or version_key(version) <= version_key(current):
            return info, None
        files = {}
        for name, digest in expected.items():
            content = archive.read(PREFIX + name)
            if hashlib.sha256(content).hexdigest() != digest:
                raise ValueError(f"GitHub release checksum mismatch for {name}")
            files[name] = content
        info["sha256"] = digest_files(files)
        validate(files, info)
        return info, files


def validate(files: dict[str, bytes], info: dict) -> None:
    required = {"__init__.py", "ida_mcp/__init__.py", "ida_mcp/api_core.py", "plugin/ida_auto_mcp.py",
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
    current, _ = installed(package.BASE_PACKAGE, package.BASE_VERSION)
    try:
        return _read_release(_download(), current, action == "install")
    except zipfile.BadZipFile as exc:
        raise ValueError("Invalid GitHub release archive") from exc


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
        if update and files is None:
            raise ValueError("Installation changed during download. Check again.")
        new_directory = update and not (folder / info["sha256"]).exists()
        if update:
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
