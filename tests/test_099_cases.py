"""Opt-in 0.99 incident regressions. Use disposable copies of local, untracked IDBs."""

import os
import shutil
from pathlib import Path

import pytest
from test_decomp_scan_gui import live_session, pytestmark as live_mark

pytestmark = [
    live_mark,
    pytest.mark.skipif(not os.getenv("IDA_MCP_CASES"), reason="requires private reproduction IDBs"),
]


@pytest.fixture
def copy_case(tmp_path, monkeypatch):
    monkeypatch.setenv("IDA_AUTO_MCP_REGISTRY_PATH", str(tmp_path / "registry.json"))

    def copy(pattern):
        files = list(Path(os.environ["IDA_MCP_CASES"]).glob("*/repro/" + pattern + ".i64"))
        assert len(files) == 1, (pattern, len(files))
        return Path(shutil.copyfile(files[0], tmp_path / "sample.i64"))

    return copy


def test_09_large_review_timeout(copy_case):
    with live_session(copy_case("*vdbeexec_timeout"), load_exports=False) as c:
        item = dict(
            rule="type_conflict",
            function="0x1800be3b0",
            ea="0x1800c1933",
            subject="1800be3b0:1800be3f7:r120",
            note="Disposable large function timing test",
        )
        result = c.call("review_batch", items=[item], timeout_sec=600, max_output_chars=1500)
        assert result["saved"] == 1, result
        item["addr"] = item.pop("ea")
        one = c.call("review_finding", action="record", **item, timeout_sec=600, use_cache=True)
        assert one["review_id"] == result["reviews"][0]["review_id"]


def test_12_legacy_evidence_extension(copy_case):
    with live_session(copy_case("*pre_rerecord"), load_exports=False) as c:
        result = c.scan(
            addrs=["0x180001f90", "0x180006af0"],
            kinds=["warning", "call_signature"],
            include_reviewed=True,
            max_output_chars=0,
        )
        for ea in ("0x18000226e", "0x180006be5"):
            row = next(r for r in result["findings"] if r["ea"] == ea)
            assert row["review_state"] == "reopened" and row["review_note"], row
            assert row["changed_components"] == ["legacy review needs verification"]
        assert result["legacy_reopened"] >= 2


def test_14_old_store_before_gui_save(copy_case):
    with live_session(copy_case("*filters_pre*"), load_exports=False) as c:
        saved = c.call("review_finding", action="list", count=25, max_output_chars=0)
        assert saved["total"] == 3136
        addresses = list({r["finding"]["function"] for r in saved["reviews"] if r["finding"].get("function")})
        result = c.scan(addrs=addresses, kinds="all", limit=500, max_output_chars=0)
        assert result["legacy_reopened"] > 0, result["counts"]
        assert result["legacy_reopened"] == sum(
            "legacy review needs verification" in r.get("changed_components", []) for r in result["findings"]
        )


def test_01_tail_field_stride(copy_case):
    with live_session(copy_case("*gap184"), load_exports=False) as c:
        name = "CTC::Module::libctc_msgbus_Filter"
        edit = dict(
            kind="field",
            struct=name,
            field="gap_184",
            expected_type="unsigned __int8[4]",
            ty="bool",
            allow_resize=True,
        )
        (row,) = c.call("set_type", edits=[edit])
        assert row["ok"] and row["new_bytes"] == row["old_bytes"] == 392, row
        assert (
            c.python(
                f"import ida_typeinf as t\nv=t.tinfo_t()\nassert v.get_named_type(None,{name!r})\nprint(v.get_size())"
            )
            == "392"
        )


def test_02_preserve_argument(copy_case):
    with live_session(copy_case("exceptions_before*"), load_exports=False) as c:
        for addr in ["0x180024d20", "0x180024d40"]:
            edit = dict(
                kind="function",
                addr=addr,
                preserve_locals=True,
                verify_locals=True,
                signature="void __fastcall f(Exceptions::Module::Object *this, __int64 a2)",
            )
            (row,) = c.call("set_type", edits=[edit])
            assert row["ok"] and "argValue64" in row["stored_signature"], row
            assert "argValue64" in {v["name"] for v in c.call("list_locals", addr=addr)["locals"]}


def test_02_explicit_argument_name_consent(copy_case):
    with live_session(copy_case("exceptions_before*"), load_exports=False) as c:
        edit = dict(
            kind="function",
            addr="0x180024d20",
            preserve_locals=True,
            signature="void __fastcall f(Exceptions::Module::Object *this, __int64 renamedArgument)",
        )
        (row,) = c.call("set_type", edits=[edit])
        assert not row["ok"] and row["lost_names"][0]["before"] == "argValue64", row
        (row,) = c.call("set_type", edits=[dict(edit, allow_rename=True)])
        assert row["ok"] and "renamedArgument" in row["stored_signature"], row


def test_k2_function_readback(copy_case):
    with live_session(copy_case("*pre_rerecord"), load_exports=False) as c:
        edit = dict(
            addr="0x1800FAED4",
            kind="function",
            preserve_locals=True,
            verify_locals=True,
            signature="int __cdecl _scrt_is_ucrt_dll_in_use(void);",
        )
        (row,) = c.call("set_type", edits=[edit], max_output_chars=0)
        assert row["ok"] and row["name"] and row["name"] in row["stored_signature"], row
        for record in row["local_comparison"]:
            for change in record["changes"]:
                if any(not var[0] for var in change["after"] or ()):
                    assert "explanation" in change


def test_11_legacy_stable_after_cosmetic_edit(copy_case):
    with live_session(copy_case("exceptions_before*"), load_exports=False) as c:

        def statuses():
            r = c.scan(addrs=["0x180020f20"], kinds="field_type", max_output_chars=0)
            assert r["legacy_reopened"] >= 2, r
            return [(v["review_id"], v["review_state"]) for v in r["findings"] if "review_id" in v]

        before = statuses()
        c.python("assert ida_funcs.set_func_cmt(ida_funcs.get_func(0x180020f20), 'cosmetic', False)")
        assert before == statuses()


def test_19_qualified_references(copy_case):
    with live_session(copy_case("*declare_type_qualified"), load_exports=False) as c:
        for lang, suffix in (("c", "Plain"), ("c++", "Cpp")):
            name = "Gambit::Utils::ReproView" + suffix
            (row,) = c.call(
                "declare_type",
                decls=f"struct {name} {{ const char *data; unsigned __int64 length; }};",
                language=lang,
                expected_layouts=dict(name=name, size=16),
            )
            assert row.get("ok"), row
        (row,) = c.call(
            "declare_type",
            decls="struct Filter_repro { CTC::Module::libctc_msgbus_FilterField fields[16]; unsigned int fieldCount; };",
        )
        assert row.get("ok"), row


def test_20_local_batch_rebind(copy_case):
    with live_session(copy_case("*gap184"), load_exports=False) as c:
        for ea, first, second in [("0x180016b60", "v12", "v33"), ("0x180016cf0", "growLimit", "v37")]:
            ty = "CTC::Module::libctc_msgbus_Filter"
            entries = c.call("list_locals", addr=ea, max_output_chars=0)["locals"]
            keys = {v["name"]: v["local_id"] for v in entries}
            edits = [
                dict(kind="local", addr=ea, variable=v, ty=t, allow_resize=True)
                for v, t in [(first, ty + "Field[7]"), (second, ty)]
            ]
            rows = c.call("set_type", edits=edits)
            assert all(r.get("ok") for r in rows), rows
            assert [r["local_id"] for r in rows] == [keys[first], keys[second]], rows


def test_18_massive_local_batch(copy_case):
    with live_session(copy_case("dynml_before*"), load_exports=False) as c:
        addr = "0x18001d340"
        c.call("ida_settings", action="set", name="MAX_FUNCSIZE", value=256)
        data = c.call("list_locals", addr=addr, count=20000, timeout_sec=600, max_output_chars=0)
        edits = [
            dict(func_addr=addr, old=v["local_id"], new=f"testLocal{i}")
            for i, v in enumerate(data["locals"])
            if v["name"] and not v["argument"]
        ]
        assert len(edits) > 11000, len(edits)
        rows = c.call("rename", batch=dict(local=edits), timeout_sec=900, max_output_chars=0)
        assert rows["local_verified"] == len(edits), str([r for r in rows["local"] if not r["ok"]][:2])
        assert all(r["name_after"] == r["new"] for r in rows["local"])
        saved = c.call("saved_local_names", addr=addr, max_output_chars=0, timeout_sec=120)
        assert all(saved["names"][r["local_id"]] == r["new"] for r in rows["local"])


@pytest.mark.parametrize("pattern", ["*vdbeexec_timeout", "backup_17_52*"])
def test_25_packed_idat(copy_case, pattern):
    from ida_auto_mcp.tools import database

    path = copy_case(pattern)
    result = database.dispatch(None, "idb_verify", dict(path=str(path), timeout=240))
    assert result.get("ok") and result["functions"] > 0, result
    if pattern.startswith("*vdbe"):
        assert result["functions"] == 2766


def test_16_switch_and_stale_register(copy_case):
    with live_session(copy_case("*engines_after*"), load_exports=False) as c:
        # The supplied copy is after the repair. Remove only the local call override
        # on this disposable copy to reproduce the original mismatch.
        c.python(
            "import ida_nalt,ida_hexrays\nida_nalt.del_op_tinfo(0x180112bfe,0)\nida_hexrays.mark_cfunc_dirty(0x180112a20)"
        )
        args = dict(addrs=["0x1800174f0", "0x180112a20"], kinds=["warning", "call_signature"])
        page = c.scan(**args, max_output_chars=0)
        switch = next(r for r in page["findings"] if r["ea"] == "0x18001754b")
        assert switch["status"] == "remnant" and "cmp/ja" in switch["evidence"], switch
        call = next(r for r in page["findings"] if r["ea"] == "0x180112bfe")
        assert call["status"] == "review" and "stale register r9" in call["evidence"], call
        assert page["legacy_reopened"] >= 1
        c.call("review_finding", action="forget", review_id=call["review_id"])
        stats = c.call("recovery_stats", **args)
        assert stats["rules_version"] == c.call("server_health")["plugin_version"] and stats["unreviewed_by_rule"]["call_signature"] > 0, stats
        whole = c.call("recovery_stats", **args, whole=True, count=1)
        assert whole["coverage"][0]["unreviewed_by_rule"] == stats["unreviewed_by_rule"]
        assert not any(
            r["ea"] == "0x18001754b" and r["rule"] == "warning"
            for r in c.scan(addrs=args["addrs"][:1], kinds="all", limit=500, max_output_chars=0)["findings"]
        )


def test_24_signed_stride(copy_case):
    with live_session(copy_case("*pre_rerecord"), load_exports=False) as c:
        addrs = ["0x18003b210", "0x1800804c0", "0x1800808d0", "0x1800adec0"]
        page = c.scan(addrs=addrs, kinds="type_conflict", include_reviewed=True, max_output_chars=0)
        for ea in ("0x18003b39d", "0x180080550", "0x180080a1a", "0x1800adfcc", "0x1800ae040"):
            row = next(r for r in page["findings"] if r["ea"] == ea)
            assert row["status"] == "remnant" and "128-byte block copy" in row["evidence"], row
            assert "-112" in row["evidence"] and "-16" in row["evidence"]
            assert "split_register_local" not in row["evidence"]
