"""Load the verified package files from the project's single GitHub branch."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import tempfile
import tomllib
from urllib.request import build_opener, HTTPRedirectHandler, Request

import ida_multi_mcp as package
from ._release import digest_files, installed, update_dir, version_key
from .filelock import FileLock

REPO = "gr0grig/ida-auto-mcp"
MAIN = f"https://raw.githubusercontent.com/{REPO}/main"
PROJECT = f"{MAIN}/pyproject.toml"
SOURCE = f"{MAIN}/src/ida_multi_mcp/"
MAX_FILE = 8 * 1024 * 1024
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


def _read_files(folder: Path, expected: dict[str, str]) -> dict[str, bytes]:
    """Reuse exact matches, including Windows checkouts with converted line endings."""
    files = {}
    remaining = MAX_CONTENT
    for name, digest in expected.items():
        limit = min(MAX_FILE, remaining)
        path = folder / name
        data = None
        if path.is_file() and not path.is_symlink() and path.stat().st_size <= 2 * limit:
            local = path.read_bytes().replace(b"\r\n", b"\n")
            if hashlib.sha256(local).hexdigest() == digest:
                data = local
        if data is None:
            data = _download(f"{SOURCE}{name}?sha256={digest}", limit)
            if hashlib.sha256(data).hexdigest() != digest:
                raise ValueError(f"GitHub checksum mismatch for {name}. Check again after main refreshes.")
        if len(data) > limit:
            raise ValueError("Update is too large")
        files[name] = data
        remaining -= len(data)
    return files


def validate(files: dict[str, bytes], info: dict) -> None:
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
    # One response fixes the version and the SHA-256 of every runtime file.
    # A branch change during installation cannot mix mismatching source files.
    version, expected = _project(_download(PROJECT, 512 * 1024))
    current, folder = installed(package.BASE_PACKAGE, package.BASE_VERSION)
    info = dict(format=1, version=version)
    files = None
    if action == "install" and version_key(version) > version_key(current):
        files = _read_files(folder, expected)
        info["sha256"] = digest_files(files)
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
