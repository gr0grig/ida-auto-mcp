"""Tests for IdalibManager — subprocess lifecycle manager.

All tests mock subprocesses; no idapro required.
"""

import sys
import subprocess
from unittest.mock import MagicMock, patch

import pytest

from ida_auto_mcp.idalib_manager import IdalibManager, _find_free_port


class TestFindFreePort:
    def test_returns_positive_int(self):
        port = _find_free_port()
        assert isinstance(port, int)
        assert port > 0

    def test_returns_different_ports(self):
        ports = {_find_free_port() for _ in range(5)}
        # At least 2 unique ports (unlikely all 5 collide)
        assert len(ports) >= 2


@pytest.fixture(autouse=True)
def _mock_idalib_available():
    """Assume IDA Pro (idalib) is available in all manager tests."""
    # Mock processes must not recreate registry locks after pytest has removed tmp_path.
    with patch("ida_auto_mcp.idalib_manager.atexit"), patch(
        "ida_auto_mcp.idalib_manager.is_idalib_available", return_value=True
    ), patch(
        "ida_auto_mcp.idalib_manager.query_binary_identity",
        return_value={"module": "test.exe", "input_fingerprint": {
            "algorithm": "sha256", "digest": "ab" * 32,
        }},
    ):
        yield


class TestIdalibManagerSpawn:
    def test_spawn_rejected_without_ida_pro(self, tmp_path, tmp_registry):
        """Without IDA Pro, spawn_session should return a clear error."""
        binary = tmp_path / "test.bin"
        binary.write_bytes(b"\x00" * 16)
        with patch("ida_auto_mcp.idalib_manager.is_idalib_available", return_value=False):
            mgr = IdalibManager(tmp_registry)
            result = mgr.spawn_session(str(binary))
            assert "error" in result
            assert "IDA Pro" in result["error"]

    def test_spawn_file_not_found(self, tmp_path, tmp_registry):
        mgr = IdalibManager(tmp_registry)
        result = mgr.spawn_session(str(tmp_path / "nonexistent.exe"))
        assert "error" in result
        assert "not found" in result["error"].lower()

    def test_worker_exit_reports_status_and_leaves_registry_empty(self, tmp_path, tmp_registry):
        binary = tmp_path / "corrupt.i64"
        binary.touch()
        worker = MagicMock()
        worker.poll.return_value = 1
        worker.stderr.read.side_effect = [b"idapro.open_database returned 4", b""]
        manager = IdalibManager(tmp_registry)
        with patch("ida_auto_mcp.idalib_manager.subprocess.Popen", return_value=worker):
            result = manager.spawn_session(str(binary))
        assert "exited with code 1" in result["error"]
        assert "open_database returned 4" in result["error"]
        assert not tmp_registry.list_instances()

    def test_spawn_bad_python_executable(self, tmp_path, tmp_registry):
        binary = tmp_path / "test.bin"
        binary.write_bytes(b"\x00" * 16)
        mgr = IdalibManager(tmp_registry, python_executable="/no/such/python")
        result = mgr.spawn_session(str(binary))
        assert "error" in result

    @patch("ida_auto_mcp.idalib_manager.subprocess.Popen")
    @patch("ida_auto_mcp.idalib_manager.ping_instance")
    def test_spawn_success(self, mock_ping, mock_popen, tmp_path, tmp_registry):
        binary = tmp_path / "test.bin"
        binary.write_bytes(b"\x00" * 16)

        mock_proc = MagicMock()
        mock_proc.pid = 99999
        mock_proc.poll.return_value = None  # still running
        mock_proc.stderr.read.return_value = b""  # drain thread sentinel
        mock_popen.return_value = mock_proc
        mock_ping.return_value = True

        mgr = IdalibManager(tmp_registry)
        result = mgr.spawn_session(str(binary))

        assert "error" not in result
        assert "instance_id" in result
        assert result["pid"] == 99999
        assert result["binary"] == "test.exe"  # worker identity takes precedence over the path

        # Verify registered in registry
        info = tmp_registry.get_instance(result["instance_id"])
        assert info is not None
        assert info["type"] == "idalib"
        assert info["input_fingerprint"] == {"algorithm": "sha256", "digest": "ab" * 32}

    @patch("ida_auto_mcp.idalib_manager.subprocess.Popen")
    @patch("ida_auto_mcp.idalib_manager.ping_instance")
    def test_spawn_uses_devnull_stdin(self, mock_ping, mock_popen, tmp_path, tmp_registry):
        """The worker must inherit stdin=DEVNULL, otherwise idalib.dll blocks
        reading the MCP protocol pipe when the server is a stdio child."""
        binary = tmp_path / "test.bin"
        binary.write_bytes(b"\x00" * 16)

        mock_proc = MagicMock()
        mock_proc.pid = 99999
        mock_proc.poll.return_value = None
        mock_proc.stderr.read.return_value = b""  # drain thread sentinel
        mock_popen.return_value = mock_proc
        mock_ping.return_value = True

        mgr = IdalibManager(tmp_registry)
        mgr.spawn_session(str(binary))

        assert mock_popen.call_args.kwargs["stdin"] == subprocess.DEVNULL

    @patch("ida_auto_mcp.idalib_manager.subprocess.Popen")
    @patch("ida_auto_mcp.idalib_manager.ping_instance", return_value=True)
    def test_spawn_on_idb_uses_canonical_module_name(
        self, mock_ping, mock_popen, tmp_path, tmp_registry,
    ):
        """Opening an IDB (.i64) must register the original binary name so the
        router's metadata-resource check doesn't flag the instance as stale."""
        idb = tmp_path / "test.exe.i64"
        idb.write_bytes(b"\x00" * 16)

        mock_proc = MagicMock()
        mock_proc.pid = 77777
        mock_proc.poll.return_value = None
        mock_proc.stderr.read.return_value = b""  # drain thread sentinel
        mock_popen.return_value = mock_proc

        mgr = IdalibManager(tmp_registry)
        result = mgr.spawn_session(str(idb))

        assert "error" not in result
        info = tmp_registry.get_instance(result["instance_id"])
        assert info["binary_name"] == "test.exe"

    @patch("ida_auto_mcp.idalib_manager.subprocess.Popen")
    @patch("ida_auto_mcp.idalib_manager.ping_instance", return_value=False)
    def test_spawn_timeout(self, mock_ping, mock_popen, tmp_path, tmp_registry):
        binary = tmp_path / "test.bin"
        binary.write_bytes(b"\x00" * 16)

        mock_proc = MagicMock()
        mock_proc.pid = 99999
        mock_proc.poll.return_value = None
        # Simulate the worker writing to stderr before the drain thread reads
        # it: first read returns the data, second read returns b"" (EOF) which
        # stops the iter() in _drain_stderr.
        mock_proc.stderr.read.side_effect = [b"analysis failed", b""]
        mock_popen.return_value = mock_proc

        mgr = IdalibManager(tmp_registry)
        result = mgr.spawn_session(str(binary), timeout=1)

        assert "error" in result
        assert "ready" in result["error"].lower()
        # The drain thread must have captured the worker's stderr and surfaced
        # it in the diagnostic — this verifies the terminate→wait→join→read
        # ordering produces the worker's dying output, not an empty string.
        assert "analysis failed" in result["error"]


class TestIdalibManagerClose:
    @patch("ida_auto_mcp.idalib_manager.subprocess.Popen")
    @patch("ida_auto_mcp.idalib_manager.ping_instance", return_value=True)
    def test_close_session(self, mock_ping, mock_popen, tmp_path, tmp_registry):
        binary = tmp_path / "test.bin"
        binary.write_bytes(b"\x00" * 16)

        mock_proc = MagicMock()
        mock_proc.pid = 99999
        mock_proc.poll.return_value = None
        mock_proc.stderr.read.return_value = b""  # drain thread sentinel
        mock_popen.return_value = mock_proc

        mgr = IdalibManager(tmp_registry)
        spawn_result = mgr.spawn_session(str(binary))
        iid = spawn_result["instance_id"]

        close_result = mgr.close_session(iid)
        assert close_result.get("ok") is True

        # Verify unregistered
        assert tmp_registry.get_instance(iid) is None

    def test_close_nonexistent_session(self, tmp_registry):
        mgr = IdalibManager(tmp_registry)
        result = mgr.close_session("nonexistent")
        assert "error" in result


class TestGracefulTermination:
    def test_skips_already_exited(self):
        proc = MagicMock()
        proc.poll.return_value = 0  # already exited
        IdalibManager._terminate_gracefully(proc)
        proc.wait.assert_not_called()
        proc.kill.assert_not_called()

    def test_graceful_signal_then_wait(self):
        proc = MagicMock()
        proc.poll.return_value = None
        IdalibManager._terminate_gracefully(proc)
        # Graceful path: no force-kill needed.
        proc.wait.assert_called_once()
        proc.kill.assert_not_called()

    def test_falls_back_to_kill_on_timeout(self):
        proc = MagicMock()
        proc.poll.return_value = None
        # Both graceful and terminate waits time out → hard kill.
        timeout = subprocess.TimeoutExpired(cmd="worker", timeout=10)
        proc.wait.side_effect = [timeout, timeout, 0] if sys.platform == "win32" else [timeout, 0]
        IdalibManager._terminate_gracefully(proc)
        proc.terminate.assert_called_once()
        proc.kill.assert_called_once()

    @patch("ida_auto_mcp.idalib_manager.sys.platform", "win32")
    def test_windows_uses_ctrl_break(self):
        import signal
        # CTRL_BREAK_EVENT only exists on Windows; create it so the win32 code
        # path is exercisable on Linux/macOS CI runners too.
        sentinel = getattr(signal, "CTRL_BREAK_EVENT", 1)
        with patch.object(signal, "CTRL_BREAK_EVENT", sentinel, create=True):
            proc = MagicMock()
            proc.poll.return_value = None
            IdalibManager._terminate_gracefully(proc)
            proc.send_signal.assert_called_once_with(sentinel)


class TestIdalibManagerList:
    @patch("ida_auto_mcp.idalib_manager.subprocess.Popen")
    @patch("ida_auto_mcp.idalib_manager.ping_instance", return_value=True)
    @patch("ida_auto_mcp.idalib_manager.is_process_alive", return_value=True)
    def test_list_sessions(self, mock_alive, mock_ping, mock_popen, tmp_path, tmp_registry):
        binary = tmp_path / "test.bin"
        binary.write_bytes(b"\x00" * 16)

        mock_proc = MagicMock()
        mock_proc.pid = 99999
        mock_proc.poll.return_value = None
        mock_proc.stderr.read.return_value = b""  # drain thread sentinel
        mock_popen.return_value = mock_proc

        mgr = IdalibManager(tmp_registry)
        mgr.spawn_session(str(binary))

        sessions = mgr.list_sessions()
        assert len(sessions) == 1
        assert sessions[0]["type"] == "idalib"
        assert sessions[0]["binary_name"] == "test.exe"


class TestIdalibManagerStatus:
    @patch("ida_auto_mcp.idalib_manager.subprocess.Popen")
    @patch("ida_auto_mcp.idalib_manager.ping_instance", return_value=True)
    @patch("ida_auto_mcp.idalib_manager.is_process_alive", return_value=True)
    def test_status_healthy(self, mock_alive, mock_ping, mock_popen, tmp_path, tmp_registry):
        binary = tmp_path / "test.bin"
        binary.write_bytes(b"\x00" * 16)

        mock_proc = MagicMock()
        mock_proc.pid = 99999
        mock_proc.poll.return_value = None
        mock_proc.stderr.read.return_value = b""  # drain thread sentinel
        mock_popen.return_value = mock_proc

        mgr = IdalibManager(tmp_registry)
        spawn_result = mgr.spawn_session(str(binary))
        iid = spawn_result["instance_id"]

        status = mgr.get_status(iid)
        assert status["alive"] is True
        assert status["reachable"] is True


class TestListInstancesTypeField:
    """Verify that list_instances includes the 'type' field."""

    def test_gui_instance_defaults_to_gui(self, tmp_registry):
        """Existing instances without explicit type should default to 'gui'."""
        from ida_auto_mcp.tools.management import list_instances, set_registry
        set_registry(tmp_registry)

        tmp_registry.register(pid=1, port=100, idb_path="/a.i64",
                              binary_name="a.exe", host="127.0.0.1")
        result = list_instances()
        assert result["count"] == 1
        assert result["instances"][0]["type"] == "gui"

    def test_idalib_instance_shows_idalib(self, tmp_registry):
        from ida_auto_mcp.tools.management import list_instances, set_registry
        set_registry(tmp_registry)

        tmp_registry.register(pid=2, port=200, idb_path="/b.i64",
                              binary_name="b.exe", host="127.0.0.1",
                              type="idalib")
        result = list_instances()
        assert result["count"] == 1
        assert result["instances"][0]["type"] == "idalib"


def test_failed_registration_reaps_worker(tmp_registry, tmp_path):
    binary = tmp_path / "test.bin"
    binary.write_bytes(bytes(16))
    mgr = IdalibManager(tmp_registry)
    with patch("ida_auto_mcp.idalib_manager.subprocess.Popen") as popen, \
         patch.object(mgr, "_wait_for_ready", return_value=True), \
         patch.object(tmp_registry, "register", side_effect=ValueError("Registry full")):
        proc = popen.return_value
        proc.poll.return_value = None
        proc.stderr.read.return_value = b""
        result = mgr.spawn_session(str(binary))
        assert "Registry full" in result["error"]
        proc.wait.assert_called()
        assert not mgr._processes


def test_manager_preserves_another_managers_session(tmp_registry):
    other = tmp_registry.register(pid=1234, port=4321, idb_path="other.i64", type="idalib")
    assert "error" in IdalibManager(tmp_registry).close_session(other)
    assert tmp_registry.get_instance(other)["pid"] == 1234


@pytest.mark.parametrize("eventual_success", [True, False])
def test_registration_waits_for_a_routable_identity(tmp_registry, tmp_path, eventual_success):
    worker = "ida_auto_mcp.idalib_manager"
    idb = tmp_path / "renamed-copy.i64"
    idb.write_bytes(bytes(16))
    fingerprint = {"algorithm": "sha256", "digest": "cd" * 32}
    valid = {"module": "original.dll", "input_fingerprint": fingerprint}
    responses = [
        None,
        {"module": "original.dll"},
        {"input_fingerprint": fingerprint},
        dict(valid, input_fingerprint={"algorithm": "sha256", "digest": "short"}),
    ]
    responses += [valid, valid] if eventual_success else [None, None]
    manager = IdalibManager(tmp_registry)
    with (
        patch(worker + ".subprocess.Popen") as popen,
        patch.object(manager, "_wait_for_ready", return_value=True),
        patch(worker + ".query_binary_identity", side_effect=responses),
        patch(worker + ".time.sleep"),
    ):
        proc = popen.return_value
        proc.pid = 54321
        proc.poll.return_value = None
        proc.stderr.read.return_value = b""
        result = manager.spawn_session(str(idb))
        if eventual_success:
            info = tmp_registry.get_instance(result["instance_id"])
            assert info["binary_name"] == "original.dll" and info["input_fingerprint"] == fingerprint
            assert manager.close_session(result["instance_id"])["ok"]
        else:
            assert "valid stored input fingerprint" in result["error"]
            assert not tmp_registry.list_instances() and not manager._processes
            proc.wait.assert_called()


@pytest.mark.parametrize("case", ["recovered", "changed", "binary", "exhausted"])
def test_restart_only_on_unchanged_empty_snapshot(tmp_registry, tmp_path, case):
    from ida_auto_mcp.identity import EMPTY_SNAPSHOT_EXIT

    path = tmp_path / ("sample.dll" if case == "binary" else "snapshot.i64")
    path.write_bytes(b"fixture")
    manager = IdalibManager(tmp_registry)

    def worker(code, pid):
        p = MagicMock(pid=pid)
        p.poll.return_value = code
        p.stderr.read.return_value = b""
        return p

    def launch(*args, **kw):
        if case == "changed":
            path.write_bytes(b"replacement")
        return workers.pop(0)

    workers = [
        worker(EMPTY_SNAPSHOT_EXIT, 9901),
        worker(None if case == "recovered" else EMPTY_SNAPSHOT_EXIT, 9902),
    ]
    with (
        patch("ida_auto_mcp.idalib_manager.subprocess.Popen", side_effect=launch) as spawn,
        patch("ida_auto_mcp.idalib_manager.ping_instance", return_value=True),
    ):
        result = manager.spawn_session(str(path), unsafe=True)
    assert spawn.call_count == (2 if case in ("recovered", "exhausted") else 1)
    assert "_empty_snapshot" not in result
    if case == "recovered":
        assert result["pid"] == 9902 and result["worker_restarted"]
        assert "--unsafe" in spawn.call_args.args[0]
        assert len(tmp_registry.list_instances()) == 1
    else:
        assert result["error"] and not tmp_registry.list_instances()


@pytest.mark.parametrize("case", ["recovery", "sidecar", "changed", "opens", "rejected", "timeout"])
def test_status4_only_retries_same_clean_snapshot(tmp_path, tmp_registry, monkeypatch, case):
    from ida_auto_mcp import idalib_manager
    from ida_auto_mcp.tools import database

    path = tmp_path / "test.i64"
    path.write_bytes(b"IDA2" + bytes(28))
    manager = IdalibManager(tmp_registry)
    monkeypatch.setattr(idalib_manager, "EMPTY_SNAPSHOT_BACKOFF", 0)
    def worker(*args):
        if case == "sidecar":
            path.with_suffix(".id1").touch()
        if case == "changed":
            path.write_bytes(b"IDA2" + bytes(64))
        if case == "recovery" and launch.call_count > 1:
            return dict(instance_id="abcd")
        return dict(error="native status 4", _packed_open=True, native_open=dict(version="9.5"))
    launch = MagicMock(side_effect=worker)
    monkeypatch.setattr(manager, "_spawn_worker", launch)
    monkeypatch.setattr(database, "_executable", MagicMock())
    check = MagicMock(return_value=dict(ok=case == "opens", version="9.5", reason="initialization_failed"))
    monkeypatch.setattr(database, "_verify", check)
    result = manager.spawn_session(str(path), timeout=0 if case == "timeout" else 60)
    assert launch.call_count == (1 if case in {"changed", "sidecar", "timeout"} else 2)
    assert "_packed_open" not in result
    assert check.called == (case in {"opens", "rejected"})
    if case == "recovery":
        assert result["instance_id"] == "abcd" and result["worker_restarted"]
    if check.called:
        assert result["reason"] == ("packed_copy_opens" if case == "opens" else "packed_copy_rejected")

def test_status4_after_empty_root_retains_both_attempts(tmp_registry, tmp_path):
    path = tmp_path / "input.i64"
    path.write_bytes(b"IDA2" + bytes(28))
    manager = IdalibManager(tmp_registry)
    with patch.object(manager, "_spawn_worker", side_effect=[
        dict(error="missing root", _empty_snapshot=True),
        dict(error="status 4", _packed_open=True),
    ]), patch.object(manager, "_diagnose_packed") as diagnose:
        result = manager.spawn_session(str(path))
    assert result["first_attempt"] == {"error": "missing root"}
    assert result["attempts"] == 2 and result["native_status"] == 4
    diagnose.assert_called_once()

@pytest.mark.parametrize("response", [None, dict(module=None), dict(module="test.exe",input_fingerprint=None)])
def test_missing_live_identity_keeps_owned_session_open(tmp_registry, response):
    mgr=IdalibManager(tmp_registry)
    iid=tmp_registry.register(pid=99999,port=12345,idb_path="test.i64",binary_name="test.exe",type="idalib",
                             input_fingerprint=dict(algorithm="sha256",digest="ab"*32))
    proc=MagicMock()
    proc.poll.return_value=None
    mgr._processes[iid]=proc
    with patch("ida_auto_mcp.idalib_manager.query_binary_identity",return_value=response) as read, \
            patch.object(mgr,"_terminate_gracefully") as terminate:
        assert "No close request" in mgr.close_session(iid)["error"]
        assert not read.call_args.kwargs.get("control")
        terminate.assert_not_called()
        assert tmp_registry.get_instance(iid) and mgr._processes[iid] is proc
