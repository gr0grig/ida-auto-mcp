"""Invalid inputs must fail without opening or briefly flashing a native prompt."""

# ruff: noqa: F401, F811
import pytest

from test_decomp_scan_gui import HEADLESS
from test_original_cases import build, pytestmark, sample


@pytest.mark.parametrize(
    "operation",
    ["dref", "pattern", "find", "type", "declaration", "declarations", "name", "warning", "question"],
)
def test_invalid_python_argument(build, operation):
    with sample(build) as c:
        addr = c.exports["read_index"]
        hole = int(c.exports["blob"], 0) + 115
        scripts = {
            "dref": f"""import ida_xref as xr, ida_bytes as b
b.del_items({hole}, 0, 1)
assert not b.is_head(b.get_flags({hole}))
print(xr.add_dref({hole}, {addr}, xr.dr_R))
assert {addr} not in list(idautils.DataRefsFrom({hole}))""",
            "pattern": f"""import ida_bytes as b
patterns = b.compiled_binpat_vec_t()
print(b.parse_binpat_str(patterns, {addr}, "ZZ 99", 16))
assert not patterns.size()""",
            "find": f"""import ida_bytes as b
try:
    b.find_bytes('bad digits here', {addr}, range_size=16)
except Exception as error:
    assert "Could not parse pattern" in str(error), error
    print(False)
else:
    raise AssertionError('bad pattern accepted')""",
            "declarations": """import idc
print(idc.parse_decls("int broken[???];") == 0)""",
            "type": """import ida_typeinf as t
decl = t.tinfo_t()
print(t.parse_decl(decl, None, "struct ???;", 0))
assert decl.empty()""",
            "declaration": """import idc
print(idc.parse_decl("int (??bad ;", 0))""",
            "name": f"""import ida_name as n
assert not n.set_name({addr}, "invalid\\nname", n.SN_CHECK)
print(n.get_name({addr}))""",
            "warning": """import ida_kernwin
ida_kernwin.warning("test warning")""",
            "question": """import ida_kernwin
ida_kernwin.ask_yn(0, "test question")""",
        }
        result = c.call("py_eval", code=scripts[operation], timeout_sec=8)
        text = result["stdout"].strip()
        if operation == "question":
            assert "Interactive IDA request suppressed" in result["stderr"], result
        else:
            assert not result["stderr"], result
            if operation == "warning":
                assert "Suppressed IDA warning" in text
            elif operation == "name":
                assert text == "read_index"
            elif operation in ("type", "declaration"):
                assert text in ("None", "False"), text
            else:
                assert text == "False", result
        assert c.python("print(7)") == "7"
        if not HEADLESS:
            assert c.call("instance_dialogs") == {"dialogs": []}


def test_python_aliases_across_requests(build):
    with sample(build) as c:
        addr = c.exports["read_index"]
        hole = int(c.exports["blob"], 0) + 115
        ctx = c.call("py_context", action="create")["context_id"]
        try:

            def check(script):
                result = c.call("py_eval", code=script, context_id=ctx, timeout_sec=8)
                assert not result["stderr"], result

            check("""import ida_bytes as b, idc, ida_typeinf
from ida_bytes import parse_binpat_str as parse
from idc import add_dref as link
from ida_typeinf import parse_decl as declare""")
            check(f"""patterns = b.compiled_binpat_vec_t()
assert parse(patterns, {addr}, 'invalid digits', 16) is False
assert not patterns.size()
parse(patterns, {addr}, '90 ? "A,B" 00', 16)
assert patterns.size() == 1
if tuple(map(int, idaapi.get_kernel_version().split('.')[:2])) >= (9, 4):
    nibbles = b.compiled_binpat_vec_t()
    parse(nibbles, {addr}, '48 8? ?? ?F', 16)
    assert nibbles.size() == 1 and bytes(nibbles[0].mask) == bytes([255, 240, 0, 15])
t=ida_typeinf.tinfo_t()
assert not declare(t, None, "struct ???;", 0)
assert declare(t, None, "int named_value;", 0)
assert t.get_size() == 4
b.del_items({hole}, 0, 1)
assert link({hole}, {addr}, idc.dr_R) is False
assert b.create_byte({hole}, 1)
assert link({hole}, {addr}, idc.dr_R)
assert {addr} in list(idautils.DataRefsFrom({hole}))""")
        finally:
            c.call("py_context", action="delete", context_id=ctx)
