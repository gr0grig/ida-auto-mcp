"""Prepare one isolated generation of central tools from a published local release."""

import importlib
import importlib.util
import os
from pathlib import Path
import sys
import types
import uuid

from . import BASE_PACKAGE, BASE_VERSION
from ._release import digest_files
from .updater import MAX_FILE, MAX_CONTENT, validate


def _files(path, version, digest):
    files = {}
    total = 0
    if path.is_symlink() or path.resolve().parent != path.parent.resolve():
        raise ValueError("Unexpected installation link")
    for root, dirs, names in os.walk(path, followlinks=False):
        root = Path(root)
        if "__pycache__" in dirs:
            dirs.remove("__pycache__")
        for name in dirs + names:
            item = root / name
            if item.is_symlink() or item.resolve().parent != root.resolve():
                raise ValueError("Unexpected link in installed runtime")
        for name in names:
            item = root / name
            size = item.stat().st_size
            total += size
            if size > MAX_FILE or total > MAX_CONTENT or len(files) >= 2000:
                raise ValueError("Excessive runtime size")
            files[item.relative_to(path).as_posix()] = item.read_bytes()
    if digest_files(files) != digest:
        raise ValueError("Installed runtime checksum mismatch")
    validate(files, dict(version=version))
    return files


class Generation:
    """Load verified source bytes, including late imports. Ignore on-disk bytecode."""

    def __init__(self, path, version, digest):
        self.path = path
        self.prefix = "_ida_auto_live_" + uuid.uuid4().hex
        self.version = version
        self.files = _files(path, version, digest)

    def find_spec(self, fullname, path=None, target=None):
        if not fullname.startswith(self.prefix + "."):
            return None
        rel = fullname[len(self.prefix) + 1 :].replace(".", "/")
        package = rel + "/__init__.py"
        key = package if package in self.files else rel + ".py"
        if key not in self.files:
            raise ModuleNotFoundError(fullname)
        return importlib.util.spec_from_file_location(
            fullname, self.path / key, loader=self, submodule_search_locations=[] if key == package else None
        )

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        key = os.path.relpath(module.__file__, self.path).replace(os.sep, "/")
        exec(compile(self.files[key], module.__file__, "exec", dont_inherit=True), module.__dict__)

    def prepare(self, control):
        # Do not execute __init__ again: it would select a different installation key.
        package = types.ModuleType(self.prefix)
        package.__package__ = self.prefix
        package.__path__ = [str(self.path)]
        package.__file__ = str(self.path / "__init__.py")
        package.__version__ = self.version
        package.BASE_PACKAGE = BASE_PACKAGE
        package.BASE_VERSION = BASE_VERSION
        sys.modules[self.prefix] = package
        # The transport owns queued cancellation events. Exception classes and output
        # handles must also have one identity for the lifetime of the host.
        for key in (
            "vendor",
            "vendor.zeromcp",
            "vendor.zeromcp.mcp",
            "vendor.zeromcp.jsonrpc",
            "filelock",
            "cache",
        ):
            stable = importlib.import_module("." + key, __package__)
            sys.modules[self.prefix + "." + key] = stable
            if "." not in key:
                setattr(package, key, stable)
        sys.meta_path.insert(0, self)
        module = importlib.import_module(self.prefix + ".server")
        if getattr(module, "CENTRAL_ABI", None) != 1:
            raise ValueError("Incompatible central API. Reconnect required")
        candidate = module.IdaAutoMcpServer(_central=control)
        candidate.prepare()
        required = {
            "server_status",
            "server_update",
            "list_instances",
            "list_funcs",
            "plugin_update",
            "server_health",
            "idb_save",
        }
        if (
            candidate.server.version != self.version
            or not required.issubset(candidate._tool_cache)
            or not candidate.server.instructions.strip()
            or candidate.idalib_manager is not control.owner.idalib_manager
            or candidate.registry is not control.owner.registry
        ):
            raise ValueError("Invalid central runtime or incomplete catalogue")
        for name in control.owner._extension_names:
            if name not in candidate._tool_cache:
                candidate._tool_cache[name] = control.owner._tool_cache[name]
                candidate._extension_names.add(name)
        return candidate

    def close(self):
        if self in sys.meta_path:
            sys.meta_path.remove(self)
        for key in tuple(sys.modules):
            if key == self.prefix or key.startswith(self.prefix + "."):
                sys.modules.pop(key, None)
