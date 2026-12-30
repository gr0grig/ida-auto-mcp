import pytest
from ida_auto_mcp.server import _scan_summary, _json_text


@pytest.mark.parametrize("field", ["reviews", "pairs", "conflicts", "groups", "changes"])
def test_review_preview_cursor_covers_only_visible_rows(field):
    from ida_auto_mcp.server import _review_summary
    rows = [[str(i), "данные" * 10] for i in range(12)]
    original = {field: rows, "total": 42, "next_offset": None, "batch_group": {"rule": "r"}}
    page = _review_summary(original, 391, "cache", 30)
    assert len(_json_text(page)) <= 391
    count = len(page[field])
    assert 0 < count < 12 and page[field] == rows[:count]
    assert page["next_offset"] == 30 + count and page["partial"]
    assert "batch_group" not in page and "batch_group" in original
    tiny = _review_summary(original, 20, "cache", 30)
    assert tiny[field] == [] and tiny["cache_id"] == "cache" and tiny["coverage_warning"]


def test_scan_preview_keeps_whole_rows_and_page_identity():
    rows = [{"value": str(i) * 125} for i in range(10)]
    original = dict(
        findings=rows,
        findings_total=51,
        errors=["err"] * 300,
        ctree_digests={"addr": "a" * 2000},
        page_digest="a" * 64,
        next_offset=80,
        next_finding_offset=40,
    )
    preview = _scan_summary(original, 940, "key", 30)
    assert 0 < len(preview["findings"]) < 10
    assert preview["next_finding_offset"] == 30 + len(preview["findings"])
    assert preview["findings"] == rows[: len(preview["findings"])]
    assert preview["errors_total"] == 300 and preview["errors"] == []
    assert preview["page_digest"] == original["page_digest"]
    assert preview["partial"] and preview["cache_id"] == "key"
    assert len(_json_text(preview)) <= 940
    assert len(original["errors"]) == 300 and original["next_finding_offset"] == 40
    tiny = _scan_summary(original, 64, "key", 30)
    assert tiny["next_finding_offset"] is tiny["next_offset"] is None
    assert tiny["truncated"] and tiny["cache_id"] == "key"


def test_guard_checks_replacement_even_when_physical_item_did_not_shrink():
    from unittest.mock import Mock, MagicMock
    from test_review_10 import _worker_function

    watch = Mock(flexible={}, before={16: (24, 123, "S", True, {})})
    created = Mock(idle=True, auto=set(), records=set())
    created.protect.return_value = 0
    data = Mock(
        get_item_size=Mock(return_value=24),
        get_item_head=Mock(return_value=16),
        is_struct=Mock(return_value=False),
    )
    t = MagicMock()
    alt = Mock(get_tinfo=Mock(return_value=True))
    protect = _worker_function(
        "data_guard.py",
        "protect_records",
        dict(
            _Records=lambda: watch,
            _Created=lambda: created,
            b=data,
            ti=Mock(tinfo_t=Mock(return_value=t)),
            ida_nalt=alt,
            ida_auto=Mock(peek_auto_queue=Mock(return_value=-1)),
            BADADDR=-1,
        ),
    )
    for name, size, expected in [
        ("S", 24, False),
        ("int", 4, False),
        ("int[6]", 24, False),
    ]:
        t.__str__.return_value = name
        t.get_size.return_value = size
        row = protect(lambda: dict(ok=True))
        assert row["ok"] is expected
    explicit = dict(addr="0x10", ok=True, declared_size=24, stored_type="int[6]",
                    layout_matches=True, declaration_verified=True)
    assert protect(lambda: [explicit.copy()])[0]["ok"]
    assert not protect(lambda: [dict(explicit, stored_type="long[6]")])[0]["ok"]
    data.create_struct.assert_not_called()


def test_rule_counts_can_overflow_the_preview_without_any_rows():
    counts = {"rule" + str(i): i for i in range(160)}
    page = _scan_summary(
        dict(findings=[], counts=counts, unreviewed_by_rule=counts), 1024, "key", 0
    )
    assert page["counts_omitted"] and page["counts"] == {}
    assert len(_json_text(page)) <= 1024 and page["cache_id"] == "key"


def test_history_is_bounded_and_scope_specific(tmp_path, monkeypatch):
    from ida_auto_mcp import scan_history as h

    monkeypatch.setenv("IDA_AUTO_MCP_REGISTRY_PATH", str(tmp_path / "private.json"))
    monkeypatch.setattr(h, "_MAX_ROWS", 3)
    for i in range(5):
        h.exchange("a", (), {str(i): ("tree", str(i))})
    assert h.exchange("a", ["1", "2", "4"]) == {"2": ("tree", "2"), "4": ("tree", "4")}
    assert not h.exchange("b", ["2", "4"])


@pytest.mark.parametrize("native,ok", [("9.5", True), ("9.5", False), ("", True)])
def test_diagnostic_refuses_another_ida_version(tmp_path, monkeypatch, native, ok):
    import time
    from unittest.mock import Mock
    from ida_auto_mcp import idalib_manager
    from ida_auto_mcp.tools import database

    path = tmp_path / "c1.i64"
    path.write_bytes(b"test")
    stamp = idalib_manager.snapshot_stamp(path)
    exe = Mock(return_value="idat")
    monkeypatch.setattr(database, "_executable", exe)
    monkeypatch.setattr(
        database,
        "_verify",
        Mock(
            return_value={"ok": ok, "version": "9.2", "reason": "initialization_failed"}
        ),
    )
    result = dict(error="open failed", native_open=dict(version=native))
    idalib_manager.IdalibManager._diagnose_packed(
        result, path, stamp, time.monotonic() + 10
    )
    if native:
        exe.assert_called_once_with("9.5", False)
    else:
        exe.assert_not_called()
    assert result["reason"] == "probe_inconclusive"


def test_version_resolution_with_sdk_filtered_environment(tmp_path, monkeypatch):
    from ida_auto_mcp.tools import database
    import sys

    install = tmp_path / "IDA Professional 9.5"
    install.mkdir()
    exe = install / ("idat.exe" if sys.platform == "win32" else "idat")
    exe.touch()
    monkeypatch.setenv("IDADIR", str(install))
    monkeypatch.delenv("ProgramFiles", raising=False)
    assert database._executable("9.5", False) == exe
    with pytest.raises(ValueError):
        database._executable("9.2", False)


@pytest.mark.parametrize(
    "fault", ["deadline", "module", "stale_report", "left_sidecar"]
)
def test_verification_requires_a_new_second_report(tmp_path, monkeypatch, fault):
    from pathlib import Path
    from types import SimpleNamespace
    from unittest.mock import MagicMock
    from ida_auto_mcp.tools import database
    import json

    path = tmp_path / "chk.i64"
    path.write_bytes(b"IDA2" + bytes(256))
    launches = []

    def launch(args, **kw):
        file = Path(args[-1])
        launches.append(file)
        report = Path(kw["env"]["IDA_VERIFY_RESULT"])
        assert not report.exists()
        if len(launches) == 1 or fault != "stale_report":
            module = (
                "changed" if len(launches) == 2 and fault == "module" else "original"
            )
            report.write_text(
                json.dumps(
                    dict(
                        module=module,
                        version="9.0sp1",
                        functions=2,
                        segments=1,
                        input_fingerprint=dict(algorithm="sha256", digest="55" * 32),
                        stable_metadata=True,
                        decompilation=dict(ok=True),
                    )
                ),
                encoding="utf-8",
            )
        if fault == "left_sidecar":
            file.with_suffix(".id1").touch()
        context = MagicMock()
        proc = context.__enter__.return_value
        proc.poll.return_value = proc.returncode = 0
        return context

    monkeypatch.setattr(
        database, "subprocess", SimpleNamespace(Popen=launch, DEVNULL=-1, STDOUT=-2)
    )
    monkeypatch.setattr(
        database,
        "time",
        SimpleNamespace(
            sleep=lambda delay: None,
            monotonic=lambda: 11 if launches and fault == "deadline" else 0
        ),
    )
    result = database._verify_once(
        path, tmp_path / "idat", 10, None, None, dict(mode="all")
    )
    assert not result["ok"] and not launches[0].exists()
    if fault == "left_sidecar":
        assert result["reason"] == "unpacked_after_close" and len(launches) == 1
    elif fault == "deadline":
        assert (
            result["second_reason"] == "timeout"
            and len(launches) == result["opens"] == 1
        )
    else:
        assert len(launches) == result["opens"] == 2 and launches[0] == launches[1]
        if fault == "module":
            assert (
                result["reason"] == "second_open_changed"
                and result["field"] == "module"
            )
        else:
            assert result["second_reason"] == "missing_report"


@pytest.mark.parametrize("console", [True, False])
def test_native_empty_database_log_is_specific_even_with_valid_header(
    tmp_path, monkeypatch, console
):
    from ida_auto_mcp import idalib_manager
    from ida_auto_mcp.tools import database
    from unittest.mock import Mock, MagicMock
    from types import SimpleNamespace
    import time
    from pathlib import Path

    path = tmp_path / "c1.i64"
    path.write_bytes(b"IDA2" + bytes(256))

    def launch(args, **kw):
        file = Path(args[-1])
        assert file != path and file.read_bytes() == path.read_bytes()
        Path(args[2][2:]).write_text(
            "Database is empty -> OK\nDatabase initialization failed with error 4\n",
            encoding="utf-8",
        )
        kw["stdout"].write(b"Failed to initialize IDA as library (error code 4)\n")
        if console:
            Path(args[2][2:]).write_text("cannot open", encoding="utf-8")
            kw["stdout"].seek(0)
            kw["stdout"].write(b"x" * 65530 + b"Database is empty" + b" " * 8000)
        ctx = MagicMock()
        p = ctx.__enter__.return_value
        p.poll.return_value = p.returncode = 4
        return ctx

    monkeypatch.setattr(database, "_executable", Mock(return_value=tmp_path / "idat"))
    monkeypatch.setattr(
        database, "subprocess", SimpleNamespace(Popen=launch, DEVNULL=-1, STDOUT=-2)
    )
    monkeypatch.setattr(database, "EMPTY_SNAPSHOT_BACKOFF", 0)
    result = dict(error="open failed", native_open=dict(version="9.5"))
    idalib_manager.IdalibManager._diagnose_packed(
        result, path, idalib_manager.snapshot_stamp(path), time.monotonic() + 10
    )
    assert result["reason"] == "empty_database" and "backup" in result["recovery"]
    assert result["probe"]["first_attempt"]["native_detail"] == "Database is empty"
    assert result["probe"]["open_evidence"]["source"]["reason"] == "undetermined"


@pytest.mark.parametrize(
    "module,identity,save",
    [
        (None, None, False),
        ("x", None, False),
        (OSError(), {}, False),
        ("   ", {"digest": "ok"}, False),
        ("x", {"digest": "ok"}, True),
    ],
)
def test_shutdown_never_repacks_a_missing_root(monkeypatch, module, identity, save):
    import sys
    from unittest.mock import Mock
    from ida_auto_mcp import idalib_worker
    from ida_auto_mcp import identity as metadata

    worker = Mock()
    api = Mock()
    api.get_root_filename.side_effect = [module]
    monkeypatch.setitem(sys.modules, "ida_segment", Mock(get_segm_qty=lambda: 1))
    monkeypatch.setitem(sys.modules, "ida_nalt", api)
    monkeypatch.setattr(metadata, "read_input_fingerprint", lambda: identity)
    idalib_worker._close_verified(worker)
    if save:
        worker.close_database.assert_called_once_with()
    else:
        worker.close_database.assert_called_once_with(save=False)


def test_close_stage_reports_last_complete_marker_only():
    from ida_auto_mcp.idalib_manager import _close_failure
    from types import SimpleNamespace
    from unittest.mock import Mock
    reader = Mock()
    reader.is_alive.return_value = False
    chunks = [b"private path\nshutdown-stage=identity\nshutdown-st", b"age=native-close\r\nprivate address\n"]
    proc = SimpleNamespace(returncode=3221225477, _ida_shutdown_capture=(reader, chunks))
    failure = _close_failure(proc)
    assert failure["shutdown_stage"] == "native-close"
    assert "private" not in str(failure) and "Save not confirmed" in failure["error"]
    chunks.append(b"shutdown-stage=native-returned\n")
    assert _close_failure(proc)["shutdown_stage"] == "native-returned"
    assert "Save not confirmed" in _close_failure(proc)["error"]
    reader.is_alive.return_value = True
    assert "shutdown_stage" not in _close_failure(proc)
    assert "shutdown_stage" not in _close_failure(SimpleNamespace(returncode=77))


def test_worker_releases_native_objects_even_on_cleanup_error(monkeypatch):
    from ida_auto_mcp import idalib_worker
    import sys
    import gc
    from types import SimpleNamespace
    order = []

    def clear():
        order.append("clear")
        raise RuntimeError("controlled failure")

    monkeypatch.setitem(sys.modules, "ida_auto_mcp.ida_mcp.api_python",
                        SimpleNamespace(clear_python_contexts=clear))
    monkeypatch.setitem(sys.modules, "ida_auto_mcp.masked_xor",
                        SimpleNamespace(uninstall=lambda: order.append("unhook")))
    monkeypatch.setattr(gc, "collect", lambda: order.append("collect"))
    idalib_worker._release_analysis_objects()
    assert order == ["clear", "unhook", "collect"]
