import os
import pytest

from test_decomp_scan_gui import build as build, live_session
from ida_auto_mcp.read_generation import current

pytestmark = pytest.mark.skipif(os.name!="nt" or os.getenv("IDA_HEADLESS")!="1" or not os.getenv("MSVC_X86_BIN"),
                                 reason="Windows IDALib generation tests")


def test_generation(build):
    with live_session(build("decomp_scan")) as c:
        info = c.server.registry.get_instance(c.instance)
        opts = dict(queries={"count":100})
        def read():
            return current(info,"list_funcs")
        c.call("list_funcs", **opts)
        first = read()
        assert first, info
        assert not current(dict(info,type="gui"),"list_funcs")
        assert not current(info,"pseudocode_check")
        c.call("list_funcs",**opts)
        assert read()==first
        c.python("pass")
        assert read()!=first
        before=read()
        c.python(f"assert idc.set_cmt({c.exports['raw_record']},'manual',0)")
        c.call("analysis_wait")
        assert read() and before!=read()
    assert not read()
