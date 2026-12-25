"""Live workflow regression tests. Every test owns a disposable database."""
import shutil

from test_gui_exit import gui, build, pytestmark
from test_recovery_tools_gui import exports


def test_sequential_library(build, tmp_path, monkeypatch):
    monkeypatch.setenv("IDA_AUTO_MCP_LIBRARY_DIR", str(tmp_path / "libraries"))
    first = build("decomp_callsite")
    other = tmp_path / "second.dll"
    shutil.copyfile(first, other)
    with gui(first, create=True) as (c, path):
        addr = exports(c)["one_value"]
        args = dict(addrs=addr, library="sample")
        assert c.call("apply_annotations", items=[dict(addr=addr, name="read_record",
                      signature="int __cdecl read_record(int index)")], dry_run=False, on_conflict="overwrite")["ok"]
        assert c.call("name_library", action="export", **args)["exported"] == 1
    with gui(other, create=True) as (c, path):
        c.python(f"assert ida_name.set_name({addr}, 'unknown_libname_3')")
        preview = c.call("name_library", action="preview", **args)
        assert preview["candidates"][0]["item"]["name"] == "read_record"
        assert c.python(f"print(ida_name.get_ea_name({addr}))") == "unknown_libname_3"
        applied = c.call("name_library", action="import", token=preview["token"], **args)
        assert applied["candidates"][0]["result"]["ok"], applied
        assert c.python(f"print(ida_name.get_ea_name({addr}))") == "read_record"
        assert "index" in c.python(f"print(idc.get_type({addr}))")
        assert not c.call("name_library", action="preview", **args)["candidates"]
