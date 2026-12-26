"""Optional 1.0 report reproductions. All writes target disposable copies."""
import pytest
from test_099_cases import copy_case as copy_case, live_session, pytestmark as pytestmark


def test_fieldwise_lifetime(copy_case):
    with live_session(copy_case("split_fieldwise"), load_exports=False) as c:
        addr = "0x1800eef00"
        args = dict(addr=addr, local="1800eef00:1800ef0a6:s310", at="0x1800ef459",
                    boundary="first_store", new_type="CTC_AnomalyDetection_SendEventRequest")
        before = c.call("list_locals", addr=addr, count=500, max_output_chars=0)["locals"]
        result = c.call("split_stack_local", **args, preview=True)
        assert result["ok"], result
        assert c.call("list_locals", addr=addr, count=500, max_output_chars=0)["locals"] == before
        saved = c.call("split_stack_local", **args)
        assert saved["ok"] and saved["new"]["type"] == args["new_type"], saved


def test_register_locals_become_arguments(copy_case):
    with live_session(copy_case("settype_reg_to_arg"), load_exports=False) as c:
        edit = dict(addr="0x180123560", kind="function", preserve_locals=True, verify_locals=True, caller_limit=5,
                    signature="void __fastcall f(__int64 this, __int64 *storageRef, __int128 *signatureNameRef, __int128 *keyRef, __int128 *subkeyRef)")
        row, = c.call("set_type", edits=edit, max_output_chars=0)
        assert row["ok"], (row.get("error"),row.get("preserved_locals"))
        assert {"signatureNameRef", "keyRef"} <= {r["expected"] for r in row["preserved_locals"] if r.get("promoted_to_argument")}


def test_user_named_global(copy_case):
    with live_session(copy_case("settype_global_drops_name"), load_exports=False) as c:
        # The supplied snapshot is after the destructive conversion. Recreate
        # its named scalar and adjacent items before repeating the edit.
        c.python("""a=0x180173240
assert ida_bytes.del_items(a, ida_bytes.DELIT_SIMPLE, 152)
for n in range(0, 152, 4):
    assert ida_bytes.create_dword(a+n,4)
assert idc.set_name(a, 'GS_ExceptionRecord')
assert idc.get_item_size(a)==4""")
        row, = c.call("set_type", edits=dict(addr="0x180173240", kind="global", ty="EXCEPTION_RECORD", expected_size=152))
        assert row["ok"] and row["name"] == "GS_ExceptionRecord", row


def test_template_member(copy_case):
    with live_session(copy_case("declare_template_member"), load_exports=False) as c:
        decl = ("struct CTC::Events::RBTMap { Gambit::Collections::RedBlackTree<unsigned __int64, unsigned int> tree; "
                "unsigned __int8 field_50; unsigned __int8 _pad51[3]; int field_54; };")
        row, = c.call("declare_type", decls=decl, expected_layouts=dict(name="CTC::Events::RBTMap",size=88,
                                                                       offsets=dict(field_50=80, field_54=84)))
        assert row["ok"], row


def test_index2(copy_case):
    with live_session(copy_case("rename_index2_1800dfa40"), load_exports=False) as c:
        row, = c.call("rename", batch=dict(local=[dict(func_addr="0x1800dfa40", old="v33", new="index2")]))["local"]
        assert row["ok"] or ("Observed" in row["error"] and "observed_name" in row), row
        current = c.call("list_locals", addr="0x1800dfa40", count=500, max_output_chars=0)["locals"]
        assert row["name_after"] == next(v["name"] for v in current if v["local_id"] == row["local_id"])


def test_anonymous_and_qualified(copy_case):
    with live_session(copy_case("settype_func_signature_invalid"), load_exports=False) as c:
        for name in ("std::string::string", ""):
            sig = f"MSVC_std_string *__fastcall {name}(MSVC_std_string *this, const MSVC_std_string *_Right)"
            row, = c.call("set_type", edits=dict(kind="function", addr="0x1800E6E80", signature=sig,
                                                 verify_locals=True, caller_limit=0))
            assert row["ok"] and "_Right" in row["stored_signature"], row
