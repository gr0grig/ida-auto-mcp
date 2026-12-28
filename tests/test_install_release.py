"""Installation regressions in disposable client profiles."""
from argparse import Namespace
import json
import os
from pathlib import Path
import sys
import tomllib

import pytest

from ida_auto_mcp import __main__ as cli


@pytest.fixture
def home(tmp_path, monkeypatch):
    for key in ("APPDATA", "HOME", "USERPROFILE", "XDG_CONFIG_HOME"):
        monkeypatch.setenv(key, str(tmp_path))
    monkeypatch.delenv("IDADIR", raising=False)
    monkeypatch.setattr(cli.sys, "platform", "win32")
    monkeypatch.setattr(cli, "_detect_ida_dir", lambda: str(tmp_path))
    (tmp_path / ".codex").mkdir()
    return tmp_path


def test_python_is_the_running_interpreter(home, monkeypatch):
    # A non-activated venv includes the base interpreter's zip in sys.path.
    exe = home / "python.exe"
    exe.touch()
    monkeypatch.delenv("VIRTUAL_ENV", raising=False)
    monkeypatch.setattr(sys, "path", [str(home / "python312.zip"), *sys.path])
    assert cli.get_python_executable() == sys.executable
    monkeypatch.setenv("VIRTUAL_ENV", str(home))
    (home / "Scripts").mkdir()
    (home / "Scripts/python.exe").touch()
    assert cli.get_python_executable() == sys.executable


@pytest.mark.parametrize("original", [
    b"not-json", b"[]", b'{"Paths": null}', b'{"Paths":{"ida-install-dir":17}}', b"\xff",
])
def test_bad_ida_config_survives(home, original):
    dest = home / "Hex-Rays/IDA Pro/ida-config.json"
    dest.parent.mkdir(parents=True)
    dest.write_bytes(original)
    cli._configure_idalib_path()
    assert dest.read_bytes() == original


def test_ida_config_failed_publish(home, monkeypatch):
    dest = home / "Hex-Rays/IDA Pro/ida-config.json"
    dest.parent.mkdir(parents=True)
    original = b'{"Paths":{"other":"xyz"}}'
    dest.write_bytes(original)
    replace = os.replace

    def fail(src, dst):
        if Path(dst) == dest:
            raise OSError("disk failure")
        return replace(src, dst)

    monkeypatch.setattr(os, "replace", fail)
    cli._configure_idalib_path()
    assert dest.read_bytes() == original
    assert list(dest.parent.iterdir()) == [dest]
    monkeypatch.setattr(os, "replace", replace)
    cli._configure_idalib_path()
    assert json.loads(dest.read_bytes())["Paths"] == {"other": "xyz", "ida-install-dir": str(home)}


def test_codex_preserves_other_text_and_custom_env(home, monkeypatch, capsys):
    dest = home / ".codex/config.toml"
    before = b'# keep formatting\r\nmodel="demo" # keep this too\r\n'
    after = b'# other server\r\n[mcp_servers.other]\r\ncommand="keep"\r\n'
    dest.write_bytes(before + b'[mcp_servers.ida-auto-mcp]\r\ncommand="old"\r\n'
                     b'enabled=false\r\n[mcp_servers.ida-auto-mcp.env]\r\nLOCAL="yes"\r\n' + after)
    monkeypatch.setenv("PYTHONPATH", str(home))
    cli.install_mcp_servers(quiet=True)
    result = dest.read_bytes()
    assert result.startswith(before) and result.endswith(after)
    data = tomllib.loads(result.decode())["mcp_servers"][cli.SERVER_NAME]
    assert data["env"]["LOCAL"] == "yes" and data["env"]["PYTHONPATH"] == str(home)
    assert data["enabled"] is False and data["command"] == sys.executable
    cli.install_mcp_servers()
    assert dest.read_bytes() == result and "No MCP clients found" not in capsys.readouterr().out
    cli.install_mcp_servers(uninstall=True, quiet=True)
    assert dest.read_bytes() == before + after
    cli.install_mcp_servers(quiet=True)
    assert dest.read_bytes().startswith(before + after)
    assert cli.SERVER_NAME in tomllib.loads(dest.read_text())["mcp_servers"]


def test_uninstall_preserves_shared_registry(home, monkeypatch):
    folder = home / ".ida-mcp"
    folder.mkdir()
    reg = folder / "instances.json"
    lock = folder / "instances.json.lock"
    reg.write_bytes(b'{"instances":{"live":{"pid":42}}}')
    lock.touch()
    monkeypatch.setattr(cli, "install_mcp_servers", lambda **kw: None)
    assert cli.cmd_uninstall(Namespace(ida_dir=str(home))) == 0
    assert lock.exists() and json.loads(reg.read_bytes())["instances"]["live"]["pid"] == 42


def test_loader_replace_denied_leaves_previous_file(home, monkeypatch):
    folder = home / "plugins"
    folder.mkdir()
    dest = folder / "ida_auto_mcp.py"
    dest.write_bytes(b"old")
    original = os.replace

    def reject(src, dst):
        if Path(dst) == dest:
            raise PermissionError("locked")
        return original(src, dst)

    monkeypatch.setattr(os, "replace", reject)
    assert cli.cmd_install(Namespace(ida_dir=str(home))) == 1
    assert dest.read_bytes() == b"old"
    assert list(folder.iterdir()) == [dest]


def test_busy_config_changed_during_retry(home, monkeypatch):
    dst = home / "config.json"
    dst.write_bytes(b"original")
    src = home / "staging"
    src.write_bytes(b"updated")

    def denied(*args):
        dst.write_bytes(b"changed by client")
        raise PermissionError("busy")

    monkeypatch.setattr(os, "replace", denied)
    monkeypatch.setattr(cli.time, "sleep", lambda delay: None)
    assert not cli._replace_or_overwrite_file(src, dst, expected=b"original")
    assert dst.read_bytes() == b"changed by client"


def test_busy_config_disk_failure_restores_original(home, monkeypatch):
    dst = home / "config.json"
    dst.write_bytes(b"original")
    src = home / "staging"
    src.write_bytes(b"updated and longer")

    def denied(*args):
        raise PermissionError("busy")

    fsync = os.fsync

    def failed(fd):
        monkeypatch.setattr(os, "fsync", fsync)
        raise OSError("flush failure")

    monkeypatch.setattr(os, "replace", denied)
    monkeypatch.setattr(os, "fsync", failed)
    with pytest.raises(OSError, match="flush failure"):
        cli._replace_or_overwrite_file(src, dst, expected=b"original", attempts=1)
    assert dst.read_bytes() == b"original"


def test_interleaved_config_preserved(home):
    dest = home / ".codex/config.toml"
    original = (b'[mcp_servers.ida-auto-mcp]\ncommand="custom"\n'
                b'[mcp_servers.other]\ncommand="untouched"\n'
                b'[mcp_servers.ida-auto-mcp.env]\nTAG="test"\n')
    dest.write_bytes(original)
    cli.install_mcp_servers(quiet=True)
    assert dest.read_bytes() == original
