"""The idalib worker must point download URLs at its own port.

Truncated tool output returns a `/output/<id>.json` URL, and only the process
holding the output cache can serve it. The GUI plugin already sets its own port;
the worker used to leave rpc's default in place, so URLs from headless sessions
pointed at port 13337 with nothing listening.
"""

import sys
import types
from unittest.mock import MagicMock, call

import pytest


@pytest.fixture
def stubbed_worker_env(monkeypatch):
    """Stub idalib/IDA imports so worker.main() runs without IDA."""
    idapro = MagicMock()
    idapro.open_database.return_value = 0
    nalt = MagicMock()
    nalt.get_root_filename.return_value = "sample.bin"
    nalt.retrieve_input_file_sha256.return_value = bytes(range(32))
    monkeypatch.setitem(sys.modules, "ida_segment", types.SimpleNamespace(get_segm_qty=lambda: 1))
    monkeypatch.setitem(sys.modules, "ida_nalt", nalt)
    monkeypatch.setitem(sys.modules, "idapro", idapro)
    monkeypatch.setitem(sys.modules, "ida_auto", MagicMock())
    monkeypatch.setattr("ida_auto_mcp.masked_xor", types.SimpleNamespace(enabled=lambda: False), raising=False)

    ida_mcp = types.ModuleType("ida_auto_mcp.ida_mcp")
    ida_mcp.MCP_SERVER = MagicMock()
    ida_mcp.ctree_repairs = MagicMock()
    ida_mcp.MCP_UNSAFE = set()
    monkeypatch.setitem(sys.modules, "ida_auto_mcp.ida_mcp", ida_mcp)

    rpc = types.ModuleType("ida_auto_mcp.ida_mcp.rpc")
    rpc.set_download_base_url = MagicMock()
    monkeypatch.setitem(sys.modules, "ida_auto_mcp.ida_mcp.rpc", rpc)

    return ida_mcp, rpc


def _run_worker(monkeypatch, tmp_path, port):
    binary = tmp_path / "sample.bin"
    binary.write_bytes(b"\x00" * 16)
    monkeypatch.setattr(sys, "argv", [
        "idalib_worker", "--host", "127.0.0.1", "--port", str(port), str(binary),
    ])
    from ida_auto_mcp import idalib_worker
    idalib_worker.main()


def test_download_base_url_uses_the_workers_own_port(
    stubbed_worker_env, monkeypatch, tmp_path,
):
    _, rpc = stubbed_worker_env
    _run_worker(monkeypatch, tmp_path, 54321)

    rpc.set_download_base_url.assert_called_once_with("http://127.0.0.1:54321")


def test_database_open_error_stops_before_analysis_and_serving(
    stubbed_worker_env, monkeypatch, tmp_path, caplog,
):
    ida_mcp, _ = stubbed_worker_env
    sys.modules["idapro"].open_database.return_value = 4
    with pytest.raises(SystemExit) as exc:
        _run_worker(monkeypatch, tmp_path, 54321)
    assert exc.value.code == 1
    assert "idapro.open_database returned 4" in caplog.text
    assert "unpacked sidecars" in caplog.text and "fresh packed copy" in caplog.text
    sys.modules["ida_auto"].auto_wait.assert_not_called()
    ida_mcp.MCP_SERVER.serve.assert_not_called()


def test_download_base_url_is_set_before_serving(
    stubbed_worker_env, monkeypatch, tmp_path,
):
    """A URL set after serve() would never apply — serve blocks until shutdown."""
    ida_mcp, rpc = stubbed_worker_env
    call_order = []
    rpc.set_download_base_url.side_effect = lambda url: call_order.append("set_url")
    ida_mcp.MCP_SERVER.serve.side_effect = lambda **kw: call_order.append("serve")

    _run_worker(monkeypatch, tmp_path, 54321)

    assert call_order == ["set_url", "serve"]


@pytest.mark.parametrize("suffix", [".i64", ".IDB"])
def test_empty_snapshot_reopens_without_saving(stubbed_worker_env, tmp_path, suffix, monkeypatch):
    from ida_auto_mcp import idalib_worker
    waits = []
    monkeypatch.setattr(idalib_worker, "time", types.SimpleNamespace(sleep=waits.append))

    path = tmp_path / ("copy" + suffix)
    path.write_bytes(b"fixture")
    loader, nalt = sys.modules["idapro"], sys.modules["ida_nalt"]
    nalt.get_root_filename.side_effect = [None, "original.dll"]
    nalt.retrieve_input_file_sha256.side_effect = [None, bytes(range(32))]
    idalib_worker._open_verified(loader, path)
    assert waits == [idalib_worker.EMPTY_SNAPSHOT_BACKOFF]
    opened = call.open_database(str(path), run_auto_analysis=True)
    assert loader.mock_calls == [opened, call.close_database(save=False), opened]


@pytest.mark.parametrize("case", ["changed", "during_wait", "partial", "binary", "exhausted", "exception"])
def test_incomplete_worker_never_saves_or_serves(stubbed_worker_env, tmp_path, monkeypatch, case):
    from ida_auto_mcp import idalib_worker

    path = tmp_path / ("sample.bin" if case == "binary" else "copy.i64")
    path.write_bytes(b"fixture")
    loader, nalt = sys.modules["idapro"], sys.modules["ida_nalt"]
    nalt.get_root_filename.return_value = "sample.bin" if case == "partial" else None
    nalt.retrieve_input_file_sha256.return_value = None

    def sleep(_):
        if case == "during_wait":
            path.write_bytes(b"replacement")

    monkeypatch.setattr(idalib_worker, "time", types.SimpleNamespace(sleep=sleep))
    if case == "changed":
        loader.close_database.side_effect = lambda **kw: path.write_bytes(b"replacement")
    if case == "exception":
        nalt.get_root_filename.side_effect = RuntimeError("unreadable")
    monkeypatch.setattr(sys, "argv", ["worker", "--port", "54321", str(path)])
    with pytest.raises(SystemExit) as exc:
        idalib_worker.main()
    assert exc.value.code == (idalib_worker.EMPTY_SNAPSHOT_EXIT if case == "exhausted" else 1)
    count = 4 if case == "exhausted" else 1
    assert loader.open_database.call_count == count
    assert loader.close_database.call_args_list == [call(save=False)] * count
    stubbed_worker_env[0].MCP_SERVER.serve.assert_not_called()


def test_cancelled_autoanalysis_is_not_a_usable_session(stubbed_worker_env, tmp_path):
    from ida_auto_mcp.idalib_worker import _open_verified
    path = tmp_path / "copy.i64"
    path.write_bytes(b"fixture")
    loader = sys.modules["idapro"]
    sys.modules["ida_auto"].auto_wait.return_value = False
    with pytest.raises(RuntimeError, match="interrupted"):
        _open_verified(loader, path)
    loader.close_database.assert_called_once_with(save=False)


@pytest.mark.parametrize("sidecar", [False, True])
def test_packed_status4_exit_is_retryable_only_when_clean(stubbed_worker_env, tmp_path, monkeypatch, sidecar):
    from ida_auto_mcp import idalib_worker, identity
    path = tmp_path / "copy.i64"
    path.write_bytes(b"IDA2" + bytes(28))
    if sidecar:
        path.with_suffix(".id1").touch()
    monkeypatch.setattr(sys, "argv", ["worker", "--port", "54321", str(path)])
    loader = sys.modules["idapro"]
    loader.open_database.return_value = 4
    with pytest.raises(SystemExit) as exc:
        idalib_worker.main()
    assert exc.value.code == (identity.PACKED_CONFLICT_EXIT if sidecar else identity.PACKED_OPEN_EXIT)
    loader.close_database.assert_not_called()
    stubbed_worker_env[0].MCP_SERVER.serve.assert_not_called()
