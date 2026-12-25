"""Reproduce the original cases on disposable, noninteractive IDBs."""

# ruff: noqa: F401, F811
from contextlib import contextmanager
import pytest
from test_gui_exit import database, build, HEADLESS, pytestmark as live_mark
from test_recovery_tools_gui import exports

pytestmark = [live_mark, pytest.mark.skipif(not HEADLESS, reason="Requires IDA_HEADLESS")]


@contextmanager
def sample(build, arch="x86", fixture="decomp_extended"):
    with database(build(fixture, arch, optimization="/Od"), create=True) as (c, _):
        c.exports = exports(c)
        yield c


def test_locals(build):
    with sample(build) as c:
        addr = c.exports["read_index"]
        pages = []
        while True:
            page = c.call("local_usage", addr=addr, offset=len(pages), count=2)
            pages.extend(page["uses"])
            if page["next_offset"] is None:
                break
        expected = c.python(
            f"import ida_hexrays as h\ncf=h.decompile({addr})\ncf.get_pseudocode()\nprint(sum(x.op==h.cot_var for x in cf.treeitems))"
        )
        assert int(expected) == len(pages) == page["total"]
        assert {r["local_id"] for r in page["bindings"]} == {
            r["local_id"] for r in c.call("list_locals", addr=addr)["locals"]
        }
        assert {"write", "address", "read"} <= {r["access"] for r in pages}, pages
        assert any("+" in r["expression"] for r in pages if r["access"] == "write"), pages
        assert any(sum(x["counts"].values()) >= 3 for x in page["lifetimes"].values())


def test_selectors(build):
    with sample(build) as c:
        edits = []
        for name, key in [("read_index", "stack_offset"), ("regs", "register"), ("branch", "position")]:
            addr = c.exports[name]
            rows = c.call("list_locals", addr=addr)["locals"]
            v = next((x for x in rows if x.get(key) is not None and x["name"] and not x["argument"]), None)
            assert v, rows
            edits.append(
                dict(kind="local", addr=addr, ty="unsigned int", definition=v["definition"], **{key: v[key]})
            )
        c.edit("set_type", edits=edits)
        for e in edits:
            rows = c.call("list_locals", addr=e["addr"])["locals"]
            assert any(r["definition"] == e["definition"] and "unsigned" in r["type"] for r in rows), rows


def test_table(build):
    with sample(build, "x64") as c:
        c.declare(
            "struct Api { " + " ".join(f"int (__stdcall *fn{i})(int i, void *p);" for i in range(177)) + " };"
        )
        kw = dict(struct="Api", source="stdcall", convention="fastcall")
        p = c.call("table_convention", **kw)
        assert p["total"] == 177, p
        r = c.call("table_convention", **kw, preview=False)
        assert r["applied"], r.get("reason")
        assert not c.call("table_convention", **kw)["total"]
        assert (
            c.python("""import ida_typeinf as t
a=t.tinfo_t()
assert a.get_named_type(None,'Api')
d=t.udt_type_data_t()
assert a.get_udt_details(d)
for i,m in enumerate(d):
    assert m.name=='fn'+str(i) and m.offset==64*i
    f=t.func_type_data_t()
    assert m.type.get_pointed_object().get_func_details(f)
    try: cc=f.get_explicit_cc()
    except AttributeError: cc=f.get_cc()
    assert cc==t.CM_CC_FASTCALL and len(f)==2 and f[1].type.is_ptr()
print(len(d))""")
            == "177"
        )


def test_strings(build):
    with sample(build) as c:
        ea = int(c.exports["blob"], 0) + 32
        raw = "ПримерXY".encode() + b"\0"
        assert len(raw) == 15
        c.python(f"""import ida_xref as xr, ida_idaapi
ea={ea}
assert ida_bytes.del_items(ea,0,30)
ida_bytes.patch_bytes(ea,{raw * 2!r})
for i in range(2):
    for w,f in [(8,ida_bytes.FF_QWORD),(4,ida_bytes.FF_DWORD),(2,ida_bytes.FF_WORD),(1,ida_bytes.FF_BYTE)]:
        assert ida_bytes.create_data(ea,f,w,ida_idaapi.BADADDR)
        if not i: assert xr.add_dref({c.exports["read_index"]},ea,xr.dr_R|xr.XREF_USER)
        ea+=w""")
        kw = dict(start=hex(ea), end=hex(ea + 30))
        p = c.call("join_string_items", **kw)
        assert len(p["rows"]) == 1 and p["rows"][0]["widths"] == [8, 4, 2, 1], p
        assert p["rows"][0]["text"] == "ПримерXY"
        r = c.call("join_string_items", **kw, preview=False)
        assert r["applied"], r
        assert c.python(f"print(ida_bytes.get_item_size({ea}),ida_bytes.get_item_size({ea + 15}))") == "15 8"


def test_guide(build):
    with sample(build) as c:
        call = c.server.server.registry.methods["tools/call"]
        offset = 0
        guide = ""
        while offset is not None:
            page = call("get_instructions", dict(offset=offset))["structuredContent"]
            guide += page["text"]
            offset = page["next_offset"]
        for word in (
            "append_comments",
            'scope="func"',
            "func_comment",
            "analyze_batch",
            "decompile_to_file",
            "xref_query",
            "declare_type",
            "analysis_wait",
            'decomp_scan(kinds="ida_problem")',
        ):
            assert word in guide


def test_embedded(build):
    import struct

    with sample(build, "x64") as c:
        data = bytearray(1024)
        ea = int(c.exports["blob"], 0) + 256
        expected = {}
        for start in [0, 512]:
            struct.pack_into("<8I", data, start, 0xFEEDFACF, 0x1000007, 3, 2, 2, 96, 0, 0)
            struct.pack_into(
                "<II16s4Q4I", data, start + 32, 25, 72, b"__TEXT", 0x1000, 512, 0, 512, 7, 5, 0, 0
            )
            struct.pack_into("<6I", data, start + 104, 2, 24, 128, 4, 192, 64)
            for i in range(4):
                off = 320 + i * 16
                struct.pack_into("<IBBHQ", data, start + 128 + 16 * i, 1 + 12 * i, 15, 1, 0, 0x1000 + off)
                struct.pack_into("10s", data, start + 193 + i * 12, f"_test{i}".encode())
                struct.pack_into("<BIB", data, start + off, 0xB8, i, 0xC3)
                expected[ea + start + off] = f"embedded_{start:x}__test{i}"
        c.python(f"ida_bytes.del_items({ea},0,1024)\nida_bytes.patch_bytes({ea},{bytes(data)!r})")
        args = dict(start=hex(ea), end=hex(ea + 1024))
        assert not any(x["eligible"] for x in c.call("embedded_images", **args)["rows"])
        r = c.call("embedded_images", **args, create_functions=True)
        assert len(r["images"]) == 2 and sum(x["eligible"] for x in r["rows"]) == 8, r
        r = c.call("embedded_images", **args, create_functions=True, preview=False)
        assert r["applied"], r
        c.python(f"""import ida_funcs
for ea,name in {expected!r}.items():
    f=ida_funcs.get_func(ea)
    assert f.start_ea==ea and f.end_ea==ea+6 and ida_name.get_name(ea)==name""")
