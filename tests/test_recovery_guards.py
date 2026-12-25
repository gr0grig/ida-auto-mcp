"""Independent negative controls for cross-version recovery tools."""

# ruff: noqa: F401, F811
import pytest
from test_original_cases import build, sample, pytestmark


def test_newer_edit_blocks_undo(build):
    with sample(build, fixture="decomp_callsite") as c:
        addr = c.exports["one_value"]

        def apply(value):
            result = c.call(
                "apply_annotations",
                items=[dict(addr=addr, comment=value)],
                on_conflict="overwrite",
                dry_run=False,
                undo_on_error=True,
            )
            assert result["ok"], result
            return result["undo_token"]

        first = apply("old")
        second = apply("new")
        with pytest.raises(AssertionError, match="stale"):
            c.call("undo_annotations", undo_token=first)
        assert c.python(f"print(ida_bytes.get_cmt({addr},False))") == "new"
        if c.python("import ida_undo\nprint(hasattr(ida_undo,'get_undo_action_label'))") == "False":
            c.python(f"assert ida_bytes.set_cmt({addr},'external',False)")
            with pytest.raises(AssertionError, match="stale"):
                c.call("undo_annotations", undo_token=second)
            assert c.python(f"print(ida_bytes.get_cmt({addr},False))") == "external"
        else:
            assert c.call("undo_annotations", undo_token=second)["rolled_back"]


def test_summary_preserves_skipped_address(build):
    with sample(build, fixture="decomp_callsite") as c:
        a = c.exports
        opts = dict(addrs=[a["one_value"], a["one_value"]], whole=True, count=1)
        error = dict(addr=a["one_value"], error="timeout")
        result = c.call("recovery_stats", **opts, max_pages=1, skip_failed=[error])
        assert result["page_limit"] and result["errors"] == [error]
        last = c.call("recovery_stats", **opts, resume=result["resume"])
        assert last["errors"] == [error] and not last["complete"] and last["resume"] is None
        assert last["coverage"][0]["functions_skipped"] == 2
        with pytest.raises(AssertionError, match="Selection"):
            c.call("recovery_stats", **opts, resume=result["resume"], kinds="warning")


def test_generated_names_do_not_count_twice(build):
    with sample(build, fixture="scenarios") as c:
        a = c.exports
        ea = int(a["weights"], 0) + 256
        c.python(f"""import ida_name,ida_xref as xr
p={ea}
ida_bytes.del_items(p,0,10)
ida_bytes.patch_bytes(p,b'Hi there!\\0')
assert ida_bytes.create_strlit(p,10,0)
assert xr.add_dref({a["label"]},p,xr.dr_R|xr.XREF_USER)
assert ida_name.set_name(p,'asc_%X'%p,ida_name.SN_AUTO|ida_name.SN_NOCHECK)""")
        opts = dict(global_start=hex(ea), count=1)

        def page(kind, dedup):
            return c.call("decomp_scan", kinds=kind, deduplicate_globals=dedup, **opts)["counts"]

        assert page("globals", True) == {"global_name": 1}
        assert page("data_audit", False).get("global_auto_name") == 1
        assert not page("data_audit", True).get("global_auto_name")
