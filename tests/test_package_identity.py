"""Check the package and generated launch command without installed site packages."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tomllib


ROOT = Path(__file__).resolve().parents[1]


def test_package_entry_points(tmp_path):
    project = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]
    assert project["name"] == "ida-auto-mcp"
    assert project["scripts"] == {"ida-auto-mcp": "ida_auto_mcp.__main__:main"}
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"), HOME=str(tmp_path), USERPROFILE=str(tmp_path))
    result = subprocess.check_output(
        [sys.executable, "-B", "-S", "-m", "ida_auto_mcp", "--config"],
        cwd=tmp_path, env=env, timeout=30,
    )
    servers = json.loads(result)["mcpServers"]
    instructions = (ROOT / "docs/installation.md").read_text("utf-8")
    assert "ida-multi-mcp" in instructions and "python -m ida_auto_mcp" in instructions
    assert project["name"] in instructions
    assert list(servers) == [project["name"]]
    entry = servers[project["name"]]
    assert entry["args"] == ["-m", "ida_auto_mcp"]
    assert Path(entry["command"]).samefile(sys.executable)


def test_loader_install_and_verify(tmp_path, monkeypatch):
    from ida_auto_mcp import __main__ as cli
    from argparse import Namespace

    monkeypatch.setattr(cli, "_configure_idalib_path", lambda: None)
    monkeypatch.setattr(cli, "install_mcp_servers", lambda: None)
    args = Namespace(ida_dir=str(tmp_path))
    assert cli.cmd_install(args) in (None, 0)
    loader = tmp_path / "plugins" / "ida_auto_mcp.py"
    assert loader.is_file()
    assert cli.cmd_verify(args) == 0
    assert (ROOT / "src/ida_auto_mcp/plugin/ida_auto_mcp.py").is_file()
