"""Build twice, install the exact ZIP and exercise the real CLI and stdio transport."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib

from prepare_update import build_archive, render


def check(work):
    manifest, text = render()
    if manifest.read_text("utf-8") != text:
        raise ValueError("Update manifest does not match the checkout")
    project = tomllib.loads(text)
    version = project["project"]["version"]
    files = project["tool"]["ida-auto-mcp"]["files"]
    archive = build_archive(work, text)
    duplicate = build_archive(work / "repeat", text)
    if archive.read_bytes() != duplicate.read_bytes():
        raise ValueError("ZIP builds differ")

    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("IDA", "PYTHON")) and k != "VIRTUAL_ENV"}
    env.update(HOME=str(work), USERPROFILE=str(work), APPDATA=str(work),
               LOCALAPPDATA=str(work), XDG_CONFIG_HOME=str(work / ".config"),
               TMPDIR=str(work), TMP=str(work), TEMP=str(work),
               IDA_AUTO_MCP_DISABLE_DISCOVERY="1", PYTHONUTF8="1", PYTHONNOUSERSITE="1",
               IDA_AUTO_MCP_REGISTRY_PATH=str(work / "private-registry.json"))

    def run(*cmd, stdin=None, expect=0):
        proc = subprocess.run(cmd, input=stdin, env=env, cwd=work, capture_output=True,
                              encoding="utf-8", errors="replace", timeout=180)
        if proc.returncode != expect:
            raise RuntimeError(f"Command failed {cmd[:3]}: {proc.stdout[-800:]} {proc.stderr[-1400:]}")
        return proc.stdout

    run(sys.executable, "-m", "venv", "clean")
    python = work / "clean" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    run(python, "-m", "pip", "install", "--disable-pip-version-check", str(archive))
    run(python, "-m", "pip", "check")
    pkg = Path(run(python, "-c", "import ida_auto_mcp as p; print(p.__path__[0])").strip())
    assert pkg.resolve().is_relative_to((work / "clean").resolve())
    for name, digest in files.items():
        assert hashlib.sha256((pkg / name).read_bytes()).hexdigest() == digest, name

    config = work / ".codex/config.toml"
    config.parent.mkdir()
    original = b'# preserved\n[mcp_servers.other]\ncommand="keep"\n'
    config.write_bytes(original)
    cli = [python, "-m", "ida_auto_mcp"]
    run(*cli, "--install")
    assert json.loads(run(*cli, "--verify"))["match"]
    content = config.read_bytes()
    assert content.startswith(original)
    settings = tomllib.loads(content.decode())["mcp_servers"]["ida-auto-mcp"]
    assert Path(settings["command"]) == python
    run(*cli, "--install")
    assert config.read_bytes() == content

    frames = [
        dict(id=0, method="server/discover", params={"_meta": {}}),
        dict(id=1, method="initialize", params=dict(protocolVersion="2025-06-18", capabilities={},
                                                   clientInfo=dict(name="release-test", version="1"))),
        dict(method="notifications/initialized"),
        dict(id=2, method="tools/list"),
        dict(id=3, method="tools/call", params=dict(name="server_status", arguments={})),
        dict(id=4, method="tools/call", params=dict(name="get_instructions", arguments={})),
    ]
    stream = "".join(json.dumps(dict(jsonrpc="2.0", **f)) + "\n" for f in frames)
    output = run(settings["command"], *settings["args"], stdin=stream)
    responses = [json.loads(line) for line in output.splitlines()]
    replies = {row["id"]: row["result"] for row in responses if "id" in row}
    assert sorted(replies) == [0, 1, 2, 3, 4]
    assert replies[1]["protocolVersion"] in replies[0]["supportedVersions"]
    assert replies[0]["capabilities"] == replies[1]["capabilities"]
    assert replies[1]["serverInfo"]["version"] == version
    names = [row["name"] for row in replies[2]["tools"]]
    bundled = json.loads((pkg / "ida_tool_schemas.json").read_text("utf-8"))
    assert len(names) == len(set(names))
    assert {"get_instructions", "server_update", "server_status", "list_instances"} <= set(names)
    assert {row["name"] for row in bundled} <= set(names)
    status = replies[3]["structuredContent"]
    assert status["running_version"] == status["installed_version"] == version
    assert not status["workers"] and not status["last_error"]
    assert replies[4]["structuredContent"]["text"]
    run(*cli, "--uninstall")
    assert config.read_bytes() == original
    run(*cli, "--verify", expect=1)
    print(f"Verified {version}, {len(files)} files and {len(names)} MCP tools")
    print("ZIP SHA-256", hashlib.sha256(archive.read_bytes()).hexdigest())


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run release checks without -O")
    with tempfile.TemporaryDirectory(prefix="ida release \u0422\u0435\u0441\u0442 ") as folder:
        check(Path(folder).resolve())
