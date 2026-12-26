from ida_auto_mcp.server import _scan_summary, _json_text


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

    watch = Mock(before={16: (24, 123, "S", True, {})})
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
        ("int[6]", 24, True),
    ]:
        t.__str__.return_value = name
        t.get_size.return_value = size
        row = protect(lambda: dict(ok=True))
        assert row["ok"] is expected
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
