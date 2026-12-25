"""Shared fixtures for ida-multi-mcp test suite."""

import sys
from pathlib import Path

# Ensure src/ is importable for all tests
REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

import pytest

from ida_multi_mcp.registry import InstanceRegistry
from ida_multi_mcp.cache import ResponseCache


@pytest.fixture
def tmp_registry(tmp_path):
    """InstanceRegistry backed by a temporary file."""
    registry_path = str(tmp_path / "instances.json")
    return InstanceRegistry(registry_path)


@pytest.fixture
def populated_registry(tmp_registry):
    """Registry pre-loaded with 3 instances."""
    tmp_registry.register(
        pid=100, port=5000, idb_path="/tmp/a.i64",
        binary_name="a.exe", host="127.0.0.1",
    )
    tmp_registry.register(
        pid=200, port=5001, idb_path="/tmp/b.i64",
        binary_name="b.exe", host="127.0.0.1",
    )
    tmp_registry.register(
        pid=300, port=5002, idb_path="/tmp/c.i64",
        binary_name="c.exe", host="127.0.0.1",
    )
    return tmp_registry


@pytest.fixture
def response_cache():
    """ResponseCache with small capacity and short TTL for testing."""
    return ResponseCache(max_entries=5, ttl_seconds=2)


@pytest.fixture(autouse=True)
def isolated_gui_profile(request, monkeypatch):
    """Only opt-in GUI runs get a private loader and a per-process Qt event log."""
    import os

    if not os.getenv("IDA_GUI") or os.getenv("IDA_HEADLESS") == "1":
        return
    import json
    import shutil

    if os.name == "nt":
        from gui_observer import current_desktop

        expected = os.getenv("MCP_TEST_DESKTOP", "")
        if not expected.startswith("IdaMcpTests") or current_desktop() != expected:
            pytest.fail("Use python scripts/ida_gui_tests.py to isolate GUI tests on Windows")

    profile = request.getfixturevalue("tmp_path_factory").mktemp("gui_profile")
    plugins = profile / "plugins"
    plugins.mkdir(parents=True)
    loader = plugins / "ida_multi_mcp.py"
    shutil.copyfile(SRC_ROOT / "ida_multi_mcp" / "plugin" / "ida_multi_mcp_loader.py", loader)
    observer = Path(__file__).with_name("gui_observer.py").resolve()
    with loader.open("a", encoding="utf-8") as stream:
        stream.write(f"\nimport runpy\nrunpy.run_path({str(observer)!r})\n")
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(profile / "registry.json"))
    monkeypatch.setenv("IDAUSR", str(profile))
    monkeypatch.setenv("PYTHONPATH", str(SRC_ROOT), prepend=os.pathsep)
    monkeypatch.setenv("MCP_TEST_DIALOG_DIR", str(profile))

    def verify():
        events = [json.loads(row) for f in profile.glob("*.jsonl")
                  for row in f.read_text(encoding="utf-8").splitlines()]
        dialogs = [e for e in events if e["event"] not in ("attached", "progress")]
        expected = getattr(request.node, "expected_update_messages", [])
        if expected:
            assert len(dialogs) == len(expected), dialogs
            for event, message in zip(dialogs, expected):
                assert event["event"] == "dialog" and event["title"] == "ida-auto-mcp"
                assert message in event["labels"] and event["buttons"] == ["OK"], event
            return
        unexpected = dialogs
        assert not unexpected, unexpected

    request.addfinalizer(verify)
