"""Reproduce the original cases on disposable, noninteractive IDBs."""

# ruff: noqa: F401, F811
from contextlib import contextmanager
import pytest
from test_gui_exit import database, build, pytestmark as live_mark
from test_recovery_tools_gui import exports

pytestmark = [live_mark]


@contextmanager
def sample(build, arch="x86", fixture="decomp_extended"):
    with database(build(fixture, arch, optimization="/Od"), create=True) as (c, _):
        c.exports = exports(c)
        yield c


def test_locals(build):
    with sample(build) as c:
        c.types(observe="void __cdecl observe(unsigned *counter)")
        addr = c.exports["read_index"]
        pages = []
        while True:
            page = c.call("local_usage", addr=addr, offset=len(pages), count=2)
            reduced = c.call("local_usage", addr=addr, offset=len(pages), count=2,
                             include_summary=False, timeout_sec=600)
            assert reduced == {k:v for k,v in page.items() if k not in ("lifetimes", "bindings")}
            pages.extend(page["uses"])
            if page["next_offset"] is None:
                break
        expected = c.python(
            f"import ida_hexrays as h\ncf=h.decompile({addr})\ncf.get_pseudocode()\nprint(sum(x.op==h.cot_var for x in cf.treeitems))"
        )
        assert any(
            row.get("parameter") == "counter" and row["argument_index"] == 0 and "observe" in row["call"]
            for row in pages
        ), pages
        assert int(expected) == len(pages) == page["total"]
        for offset in (0, len(pages)):
            arg = dict(addr=addr, local=pages[0]["local_id"], offset=offset)
            full = c.call("local_usage", **arg)
            assert c.call("local_usage", **arg, include_summary=False) == {
                k:v for k,v in full.items() if k not in ("lifetimes", "bindings")}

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


def test_table(build, tmp_path):
    dll = assemble(
        tmp_path,
        """.code
useApi proc frame
    sub rsp,28h
    .allocstack 28h
    .endprolog
    mov rax,rcx
    mov ecx,edx
    mov rdx,r8
    call qword ptr [rax+580h]
    add rsp,28h
    ret
useApi endp
""",
        "useApi",
    )
    with database(dll, create=True) as (c, _):
        c.exports = exports(c)
        c.declare(
            "struct Api { " + " ".join(f"int (__stdcall *fn{i})(int i, void *p);" for i in range(177)) + " };"
        )
        c.types(useApi="int __fastcall useApi(Api *api,int value,void *arg)")
        assert "api->fn176)(" in c.code("useApi"), c.code("useApi")
        kw = dict(struct="Api", source="stdcall", convention="fastcall")
        p = c.call("table_convention", **kw)
        assert p["total"] == 177, p
        r = c.call("table_convention", **kw, preview=False)
        assert r["applied"], r.get("reason")
        assert "api->fn176(value, arg)" in c.code("useApi"), c.code("useApi")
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
    except AttributeError: cc=f.get_cc() if hasattr(f,"get_cc") else f.cc & t.CM_CC_MASK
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
        # A comment on an interior item must survive, even when unreferenced
        # chunks are explicitly enabled.
        c.python(f"assert ida_bytes.set_cmt({ea + 15 + 8},'keep me',False)")
        r = c.call("join_string_items", **kw, preview=False, require_refs=False)
        assert len(r["rows"]) == 1, r
        assert c.python(f"print(ida_bytes.get_cmt({ea + 15 + 8},False))") == "keep me"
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


@pytest.mark.parametrize("branches",[False,True])
def test_embedded(build, branches):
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
        if branches:
            struct.pack_into("<I",data,516,0x100000C)
            data[320:330]=bytes.fromhex("85 c9 74 03 89 c8 c3 31 c0 c3")
            data[336:338]=bytes.fromhex("eb fe")
            data[352:354]=bytes.fromhex("74 01") # jump into immediate
            expected={ea+320:expected[ea+320]}
        c.python(f"ida_bytes.del_items({ea},0,1024)\nida_bytes.patch_bytes({ea},{bytes(data)!r})")
        if branches:
            c.python(f"assert ida_bytes.create_dword({ea+368},4)")
        args = dict(start=hex(ea), end=hex(ea + 1024))
        assert not any(x["eligible"] for x in c.call("embedded_images", **args)["rows"])
        r = c.call("embedded_images", **args, create_functions=True)
        assert len(r["images"]) == 2 and sum(x["eligible"] for x in r["rows"]) == len(expected), r
        r = c.call("embedded_images", **args, create_functions=True, preview=False)
        assert r["applied"], r
        c.python(f"""import ida_funcs
for ea,name in {expected!r}.items():
    f=ida_funcs.get_func(ea)
    assert f.start_ea==ea and f.end_ea==ea+{10 if branches else 6} and ida_name.get_name(ea)==name""")


def test_resume_ctree(build):
    with sample(build, fixture="scenarios") as c:
        addresses = [int(c.exports[f"action_{i}"], 0) for i in range(60)]
        ctx = c.call("py_context", action="create")["context_id"]
        script = f"""import ida_hexrays as h
seen=[]
for ea in {addresses}:
    cf=h.decompile(ea,None,h.DECOMP_NO_CACHE)
    cf.get_pseudocode()
    seen.append((ea,len(cf.treeitems)))
print(len(seen))"""
        kw = dict(context_id=ctx, code=script, checkpoint="traversal", batch_size=17, timeout_sec=15)
        for expected in [17, 34, 51, 60]:
            r = c.call("py_eval", **kw)
            assert not r["stderr"] and r["next_index"] == expected, r
        assert r["complete"] and r["stdout"].strip() == "60"
        assert (
            c.call("py_eval", context_id=ctx, code=f"assert [a for a,n in seen if n>0]=={addresses}")[
                "stderr"
            ]
            == ""
        )
        assert c.call("py_eval", **kw)["processed"] == 0


def test_silent_prompts(build):
    with sample(build) as c:
        out = c.python("""import ida_kernwin as k
k.warning('Decompilation failure')
for ask in (k.ask_yn,idaapi.ask_yn,k.ask_str):
    try:
        ask()
    except RuntimeError as err:
        print(err)""")
        assert "Suppressed IDA warning" in out and out.count("request suppressed") == 3, out


def test_busy_and_cancel(build):
    import time
    from concurrent.futures import ThreadPoolExecutor

    with sample(build) as c, ThreadPoolExecutor(1) as pool:
        assert c.call("operation_status")["main_thread"]["state"] == "responding"
        f = pool.submit(
            c.server.router.route_request,
            "tools/call",
            dict(
                name="py_eval",
                arguments=dict(
                    instance_id=c.instance, code="for i in range(2**64-1):\n    n=i", timeout_sec=10
                ),
            ),
        )
        try:
            for _ in range(50):
                status = c.call("operation_status")
                if status["main_thread"]["state"] == "no_response":
                    break
                time.sleep(0.05)
            (op,) = [o for o in status["operations"] if o["tool"] == "py_eval"]
            assert status["main_thread"]["seconds_since_response"] >= 1, status
        finally:
            for op in c.call("operation_status")["operations"]:
                if op["tool"] == "py_eval":
                    assert c.call("cancel_operation", operation_id=op["operation_id"])["cancel_requested"]
        assert f.result(timeout=5)["isError"]
        assert c.python("print(1)") == "1"
        assert c.call("operation_status")["main_thread"]["state"] == "responding"


@pytest.mark.parametrize("save", [False, True])
def test_discard(build, save):
    import subprocess
    import sys

    with database(build("decomp_extended"), create=True) as (c, path):
        ea = exports(c)["read_index"]
        assert c.call("idb_save")["ok"]
    before = path.read_bytes()
    script = f"""
import idapro,os
from pathlib import Path
from ida_auto_mcp.idalib_worker import _open_verified
_open_verified(idapro,Path({str(path)!r}))
from ida_auto_mcp.ida_mcp import api_core
import ida_bytes,ida_kernwin
assert not ida_kernwin.is_idaq()
from concurrent.futures import Future
from ida_auto_mcp.ida_mcp.rpc import MCP_SERVER
from unittest.mock import patch
assert ida_bytes.set_cmt({ea},"session edit",0)
reply, server, queue = Future(), object(), []
with patch.object(MCP_SERVER,"_http_server",server), patch.object(ida_kernwin,"is_idaq",return_value=True), patch.object(ida_kernwin,"execute_ui_requests",side_effect=lambda requests: queue.extend(requests) or True):
    result=api_core._save_and_schedule_exit.__wrapped__({str(path)!r},server,reply,{save},os.getpid())
    assert result["ok"] and result["close_scheduled"]
    assert result["mode"] == ("gui-in-place" if {save} else "discard")
    callback, = queue
    assert callback() is True
    reply.set_result(None)
    print("before exit",flush=True)
    callback()
raise AssertionError("qexit returned")
"""
    proc = subprocess.run([sys.executable, "-B", "-c", script], timeout=30, capture_output=True)
    assert proc.returncode == 0 and b"before exit" in proc.stdout, (proc.stdout, proc.stderr)
    assert (path.read_bytes() != before) == save
    with database(path) as (c, _):
        assert (c.python(f"print(ida_bytes.get_cmt({ea},0))") == "session edit") == save


def test_alias_writes(build):
    with sample(build, fixture="scenarios") as c:
        a = c.exports
        c.declare("struct Entry { int kind; int amount; };", "struct Box { int marker; Entry items[3]; };")
        c.types(
            assign_entry="void __cdecl assign_entry(Entry *entry)",
            select_entry="void __cdecl select_entry(Box *box)",
        )
        c.edit("set_type", edits=dict(kind="global", addr=a["ledger"], ty="Box"))
        args = dict(
            addrs=a["update_ledger"], global_addr=a["ledger"], depth=2, field="amount", writes_only=True
        )
        r = c.call("field_accesses", **args)
        assert not r["errors"] and len(r["rows"]) == 1, (r, c.code("select_entry"))
        item = r["rows"][0]
        assert item["value"] == "37" and item["function"] == a["assign_entry"], item
        assert item["path"][1]["expression"] and len(item["path"]) == 2
        assert not c.call("field_accesses", **dict(args, global_addr=a["weights"]))["rows"]


@pytest.mark.parametrize("source,target,way", [(0, 13, "to_caller"), (13, 0, "to_callee")])
def test_graph(build, source, target, way):
    with sample(build, fixture="scenarios") as c:
        c.declare("struct Entry { int kind; int amount; };")
        c.types(**{f"layer{source}": f"int __cdecl layer{source}(Entry *record)"})
        args = dict(whole=True, until_stable=True, direction=way, names=True)
        r = c.call("propagate_types", **args, preview=False)
        assert r["applied"] and r["stable"] and r["passes"] == 13, (
            r.get("reason"),
            r["passes"],
            r["proposals"][-2:],
        )
        code = c.code(f"layer{target}")
        assert "Entry" in code and "record" in code, code
        assert not c.call("propagate_types", **args)["proposals"]


def test_record_functions(build):
    with sample(build, fixture="scenarios") as c:
        start = int(c.exports["weights"], 0) + 32
        c.python(f"""import ida_funcs,ida_ua,ida_xref
base={start}
ida_bytes.del_items(base,0,8*364)
ida_bytes.patch_bytes(base,bytes([7,0,0,0,195,0,0,0])*364)
for i in range(364):
    ea=base+8*i+4
    assert ida_ua.create_insn(ea)
    assert ida_funcs.add_func(ea,ea+1)
assert ida_xref.add_cref({c.exports["action_0"]},base+4,ida_xref.fl_CN|ida_xref.XREF_USER)""")
        r = c.call(
            "find_tables",
            start=hex(start),
            end=hex(start + 8 * 364),
            stride=8,
            fields=[dict(offset=0, width=4, equals=7), dict(offset=4, width=4, max=255)],
            check_functions=True,
        )
        assert r["tables"], r
        (row,) = r["tables"]
        assert row["count"] == 364
        entries = row["uncalled_entries"]
        assert {int(x, 0) for x in entries} == {start + i * 8 + 4 for i in range(1, 364)}, len(entries)


def test_closed_build_transfer(build, tmp_path, monkeypatch):
    monkeypatch.setenv("IDA_AUTO_MCP_LIBRARY_DIR", str(tmp_path / "library"))

    import os
    from pathlib import Path
    import subprocess

    def make_pdb(name, constant, pdb):
        root = tmp_path
        src = root / (name + ".c")
        src.write_text(
            f"__declspec(noinline) int computeValue(int inputValue) {{ int b=0; for(int i=1;i<20;i++) {{ b+=inputValue*i; b=b*{constant}+inputValue; if(b<inputValue)b=i; }} return b+2; }} __declspec(dllexport) int start(int a){{return computeValue(a)+1;}}"
        )
        tools = Path(os.environ["MSVC_X86_BIN"])
        subprocess.run([tools / "cl.exe", "/nologo", "/Z7", "/c", "/GS-", "/Od", src], cwd=root, check=True)
        subprocess.run(
            [
                tools / "link.exe",
                "/nologo",
                "/dll",
                "/noentry",
                "/nodefaultlib",
                "/incremental:no",
                *(["/debug:full"] if pdb else []),
                name + ".obj",
            ],
            cwd=root,
            check=True,
        )
        return root / (name + ".dll")

    def inner(c):
        return c.python(
            f"print(hex(next(r for i in idautils.FuncItems({exports(c)['start']}) for r in idautils.CodeRefsFrom(i,False))))"
        )

    with database(make_pdb("source", 17, True), create=True) as (c, _):
        a = inner(c)
        assert (tmp_path / "source.pdb").exists()
        assert "inputValue" in c.python(f"print(idc.get_type({a}))")
        assert (
            c.call("name_library", library="built", action="export", addrs=a, include_inferred=True)[
                "exported"
            ]
            == 1
        )
    with database(make_pdb("target", 19, False), create=True) as (c, _):
        a = inner(c)
        assert "computeValue" not in c.call("decompile", addr=a)["code"]
        kw = dict(library="built", addrs=a)
        assert not c.call("name_library", action="preview", normalized=True, **kw)["candidates"]
        p = c.call("name_library", action="preview", fuzzy=True, **kw)
        assert len(p["candidates"]) == 1 and p["candidates"][0]["match"] == "similar", p
        r = c.call("name_library", action="import", fuzzy=True, token=p["token"], **kw)
        assert r["candidates"][0]["result"]["ok"], r
        code = c.call("decompile", addr=a)["code"]
        assert "computeValue" in code and "inputValue" in code, code


def test_over_fifty(build, tmp_path, monkeypatch):
    import shutil

    monkeypatch.setenv("IDA_AUTO_MCP_LIBRARY_DIR", str(tmp_path / "library"))
    first = build("scenarios", optimization="/Od")
    second = tmp_path / "second.dll"
    shutil.copyfile(first, second)
    with database(first, create=True) as (c, _):
        a = exports(c)
        kw = dict(library="sixty", addrs=[a[f"action_{i}"] for i in range(60)])
        for addr in kw["addrs"]:
            c.edit(
                "set_type",
                edits=dict(kind="function", addr=addr, signature="unsigned __cdecl f(unsigned value)"),
            )
        assert c.call("name_library", action="export", **kw)["exported"] == 60
    with database(second, create=True) as (c, _):
        p = c.call("name_library", action="preview", **kw)
        r = c.call("name_library", action="import", token=p["token"], **kw)
        assert r["candidate_count"] == r["ok_count"] == 60, r
        c.python(f"for addr in {kw['addrs']!r}:\n    assert 'unsigned' in idc.get_type(int(addr,0))")


def test_narrow_cast(build):
    with sample(build, fixture="scenarios") as c:
        c.declare(
            "struct Stream;",
            "struct Hooks { void *reserved; int (__cdecl *get)(void *, int); };",
            "struct StreamTable { void *reserved; int (__cdecl *read)(Stream *, int); };",
            "struct Device { Hooks *methods; int extra; };",
            "struct Stream { StreamTable *methods; };",
        )
        c.types(
            use_hook="int __cdecl use_hook(Device *dev,int arg)",
            unsafe_hook="int __cdecl unsafe_hook(Device *dev,int arg)",
        )
        for name in ["unsafe_hook", "use_hook"]:
            args = dict(addr=c.exports[name], argument=0, base="Stream", preview=False)
            r = c.call("narrow_parameter", **args)
            if name == "unsafe_hook":
                assert r["rejected"] and not r["applied"], r
            else:
                assert r["applied"] and r["highest_slot"] == 1, (r, c.code(name))
                assert "->read(" in c.code(name)


def test_lexer(build, tmp_path):
    ec = [0] * 256
    for i in range(13):
        ec[65 + i] = i + 1
    base = [0] * 179
    chk = [0] * 210
    nxt = [0] * 210
    accept = [0] * 179
    expected = {}
    for i in range(13):
        chk[i + 1] = 1
        nxt[i + 1] = 2 + i
        base[2 + i] = 14 * (i + 1)
        for j in range(13):
            rule = 13 * i + j + 1
            if rule > 164:
                break
            index = base[2 + i] + j + 1
            chk[index] = 2 + i
            nxt[index] = 14 + rule
            accept[14 + rule] = rule
            expected[rule] = (chr(65 + i) + chr(65 + j), 300 + rule)
    arrays = {"ec": ec, "base": base, "nxt": nxt, "chk": chk, "def": [0] * 179, "accept": accept}
    src = tmp_path / "lexer.c"
    src.write_text(
        "\n".join(
            f"__declspec(dllexport) unsigned short yy_{key}[]={{" + ",".join(map(str, values)) + "};"
            for key, values in arrays.items()
        )
        + "\n__declspec(dllexport) int scan(int rule){switch(rule){"
        + "".join(f"case {i}: return {tok};" for i, (_, tok) in expected.items())
        + "default:return -1;}}",
        encoding="ascii",
    )
    with database(build(str(src), optimization="/Od"), create=True) as (c, _):
        a = exports(c)
        tables = {
            key: dict(addr=a["yy_" + key], count=len(values), width=2) for key, values in arrays.items()
        }
        actual = {}
        for pos in range(0, 164, 20):
            r = c.call(
                "parser_tables", tables=tables, action_addr=a["scan"], start_states=[1], offset=pos, count=20
            )
            assert r["total"] == 164 and not r["truncated"], r
            actual.update({x["rule"]: (x["example"], x["token"]) for x in r["rows"]})
        assert actual == expected
        r = c.call("parser_tables", tables=tables, action_addr=a["scan"], enum_prefix="Scanner", count=164)
        assert len(r["declarations"]) == 2 and " = 464" in r["declarations"][1], r.keys()
        c.declare(*r["declarations"])
        c.python("""import ida_typeinf as t
for name in ['Scanner_rule','Scanner_token']:
    obj=t.tinfo_t()
    assert obj.get_named_type(None,name)
    assert obj.get_enum_nmembers()==164""")


def assemble(tmp_path, body, names):
    import os
    from pathlib import Path
    import subprocess

    tools = Path(os.environ["MSVC_X86_BIN"]).parent / "x64"
    src = tmp_path / "generated.asm"
    # Keep FRAME directives on non-leaf routines. ml64 emits the PE64
    # exception directory needed by the GUI when reopening these databases.
    src.write_text("option casemap:none\n" + body + "\nend\n", encoding="ascii")
    subprocess.run([tools / "ml64.exe", "/nologo", "/c", src], cwd=tmp_path, check=True)
    subprocess.run(
        [
            tools / "link.exe",
            "/nologo",
            "/dll",
            "/noentry",
            "/nodefaultlib",
            "/out:generated.dll",
            "generated.obj",
            *["/export:" + n for n in names.split()],
        ],
        cwd=tmp_path,
        check=True,
    )
    return tmp_path / "generated.dll"


def test_undefined_rax(build, tmp_path):
    dll = assemble(
        tmp_path,
        """
.data
public slot
slot dq offset missingResult
.code
missingResult proc
  mov r9d,1
  ret
missingResult endp
noRead proc frame
  sub rsp,28h
  .allocstack 28h
  .endprolog
  call missingResult
  xor eax,eax
  add rsp,28h
  ret
noRead endp
indirectRead proc frame
  sub rsp,28h
  .allocstack 28h
  .endprolog
  call qword ptr [slot]
  add eax,4
  add rsp,28h
  ret
indirectRead endp
""",
        "missingResult noRead indirectRead slot",
    )
    with database(dll, create=True) as (c, _):
        a = c.exports = exports(c)
        c.types(missingResult="__int64 __fastcall missingResult(void)")
        addr = a["missingResult"]
        r = c.call("register_evidence", addrs=addr)["rows"][0]
        assert r["unassigned_returns"] and r["return_register"] == "rax", r
        assert r["consumer"] and r["caller_search"]["indirect_slots"][r["consumer"]["call"]] == a["slot"], r
        assert c.scan(addrs=addr, kinds="unused_return")["findings"]
        c.python(f"ida_bytes.patch_qword({a['slot']},0)")
        r = c.call("register_evidence", addrs=addr)["rows"][0]
        assert r["consumer"] is None and r["caller_search"]["sites"] == 1, r


def test_spoils_tree(build, tmp_path):
    dll = assemble(
        tmp_path,
        """
.code
worker proc
  mov r10d,3
  ret
worker endp
wrapper proc frame
  sub rsp,28h
  .allocstack 28h
  .endprolog
  call worker
  mov ecx,4
  add rsp,28h
  ret
wrapper endp
""",
        "worker wrapper",
    )
    with database(dll, create=True) as (c, _):
        a = c.exports = exports(c)
        c.types(wrapper="void __fastcall wrapper(void)")
        r = c.call("register_evidence", addrs=a["wrapper"], spoils="apply")
        assert r["applied"] and set(r["rows"][0]["written"]) == {"rcx", "r10"}, r
        saved = c.python(f"print(idc.get_type({a['wrapper']}))")
        assert "__spoils" in saved and "rcx" in saved and "r10" in saved and "rdx" not in saved


def test_field_masks(build):
    with sample(build, fixture="scenarios") as c:
        c.declare("enum __bitmask Modes { A_RD=32, B_WR=64 };", "struct Options { Modes flags; };")
        names = ["set_mode", "clear_mode", "set_one"]
        c.types(**{n: f"void {n}(Options *obj)" for n in names})
        r = c.call("apply_constants", addrs=[c.exports[n] for n in names], bitwise=True, preview=False)
        assert r["total"] == 3 and all(x.get("ok") for x in r["results"]), r
        for n, text in zip(names, ["A_RD|B_WR", "~B_WR", "A_RD"]):
            assert text in c.code(n), c.code(n)


def test_generated_bytes(build):
    with sample(build, fixture="scenarios") as c:
        c.types(emit_pair="void __cdecl emit_pair(unsigned char *dst, unsigned int value)")
        kw = dict(addrs=c.exports["emit_pair"], combine=True, decode=True)
        assert not c.call("constant_stores", **kw)["runs"]
        r = c.call("constant_stores", arguments={"value": 16}, **kw)
        assert len(r["runs"]) == 1 and r["runs"][0]["data"] == "669090", r
        assert r["runs"][0]["instructions"] == ["nop", "nop"], r


def test_preserve_return_change(build):
    with sample(build, fixture="scenarios") as c:
        a = c.exports
        c.types(test_size="bool __cdecl test_size(int size)")
        addr = a["reader_size"]
        locals_ = c.call("list_locals", addr=addr)["locals"]
        v = next(x for x in locals_ if x["name"] and "stack_offset" in x and not x["argument"])
        assert c.call("rename", batch={"local": dict(func_addr=addr, old=v["local_id"], new="zero_size")})[
            "local"
        ][0]["ok"]
        kw = dict(
            kind="function",
            preserve_locals=True,
            addr=a["test_size"],
            signature="int __cdecl test_size(int size)",
        )
        (row,) = c.call("set_type", edits=kw)
        assert row["ok"] and "int" in row["stored_signature"], row
        assert (
            next(x for x in c.call("list_locals", addr=addr)["locals"] if x["name"] == "zero_size")[
                "local_id"
            ]
            == v["local_id"]
        )
        # A failed second edit must not leave the first signature installed.
        rows = c.call(
            "set_type",
            edits=[
                dict(kw, signature="bool test_size(int size)"),
                dict(kind="local", addr=addr, position=9999, ty="int"),
            ],
        )
        assert all(not x["ok"] and x["rolled_back"] for x in rows), rows
        assert "bool" not in c.python(f"print(idc.get_type({a['test_size']}))")
        assert "zero_size" in c.code("reader_size")


def test_unaligned_store(build, tmp_path):
    dll = assemble(
        tmp_path,
        """.code
consume proc
  mov eax,dword ptr [rcx]
  ret
consume endp
getinfo proc frame
  sub rsp,48h
  .allocstack 48h
  .endprolog
  mov dword ptr [rsp+20h],19
  mov qword ptr [rsp+24h],1
  mov dword ptr [rsp+2ch],8
  mov dword ptr [rsp+24h],edx
  mov dword ptr [rsp+28h],ecx
  lea rcx,[rsp+20h]
  call consume
  add rsp,48h
  ret
getinfo endp
""",
        "consume getinfo",
    )
    with database(dll, create=True) as (c, path):
        a = c.exports = exports(c)
        c.declare("struct Info { int kind; unsigned priority; unsigned record_count; int limit; };")
        c.types(consume="int __fastcall consume(Info *obj)")
        ea = a["getinfo"]
        assert c.call("merge_stack_locals", addr=ea, offset=32, ty="Info", name="info", preview=False, timeout_sec=600)[
            "applied"
        ]
        assert "info.priority = 1" not in c.code("getinfo")
        (row,) = c.call("reconstruct_stack_store", addr=ea)["rows"]
        assert row["width"] == 8 and row["offset"] == 4
        kw = dict(addr=ea, sites=[row["site"]], insert=True, preview=False)

        def verify(c):
            assert c.call("repair_status", addrs=ea)["rows"][0]["active"] == 1
            code = c.call("decompile", addr=ea)["code"]
            assert (
                "info.priority = 1" in code
                and "info.record_count = 0" in code
                and "Machine store" not in code
            ), code
            assert (
                c.python(f"""import ida_hexrays as h
cf=h.decompile({ea},None,h.DECOMP_NO_CACHE)
cf.get_pseudocode()
print(sum(i.op==h.cot_asg and i.ea=={row["site"]} for i in cf.treeitems))""")
                == "2"
            )

        # Wait for the previous frame edit before creating a new undo point.
        assert c.call("analysis_wait")["finished"]
        result = c.call("reconstruct_stack_store", **kw)
        assert result["applied"], result
        verify(c)
        assert c.call("undo_annotations", undo_token=result["undo_token"])["rolled_back"]
        assert "info.priority = 1" not in c.code("getinfo")
        assert c.call("reconstruct_stack_store", **kw)["applied"]
        assert c.call("idb_save")["ok"]
    with database(path) as (c, _):
        verify(c)
        c.python(f"ida_bytes.patch_byte({row['site']}+5,2)")
        assert "info.priority = 1" not in c.call("decompile", addr=ea)["code"]


@pytest.mark.parametrize(
    "name,offset,delta,mode,ty",
    [("ctor", 32, 32, "constructor", "Text"), ("reuse", 80, 24, "argument_home", "unsigned __int64")],
)
def test_stack_lifetimes(build, tmp_path, name, offset, delta, mode, ty):
    dll = assemble(
        tmp_path,
        """.code
observe proc
  mov rax,qword ptr [rcx]
  ret
observe endp
copyObj proc
  mov [rcx],rdx
  ret
copyObj endp
tell proc
  mov eax,42
  ret
tell endp
reuse proc frame
  sub rsp,48h
  .allocstack 48h
  .endprolog
  mov [rsp+50h],rcx
  lea rcx,[rsp+50h]
  call observe
  call tell
  mov [rsp+50h],rax
  lea rcx,[rsp+50h]
  call observe
  add rsp,48h
  ret
reuse endp
ctor proc frame
  sub rsp,38h
  .allocstack 38h
  .endprolog
  mov qword ptr [rsp+20h],rcx
  mov qword ptr [rsp+28h],rdx
  lea rcx,[rsp+20h]
  call observe
  mov rdx,rax
  lea rcx,[rsp+20h]
  call copyObj
  lea rcx,[rsp+20h]
  call observe
  add rsp,38h
  ret
ctor endp
""",
        "observe copyObj ctor reuse tell",
    )
    with database(dll, create=True) as (c, path):
        a = c.exports = exports(c)
        c.declare("struct Keys { __int64 len; void *ptr; };", "struct Text { void *buf; __int64 size; };")
        c.types(
            observe="__int64 __fastcall observe(void *obj)",
            copyObj="void __fastcall copyObj(Text *out, __int64 value)",
            reuse="__int64 __fastcall reuse(void *ctx)",
        )
        c.types(tell="__int64 __fastcall tell(void)")
        ea = a[name]
        if mode == "constructor":
            assert c.call("merge_stack_locals", addr=ea, offset=32, ty="Keys", name="keys", preview=False)[
                "applied"
            ]

        def bindings(c):
            return [x for x in c.call("list_locals", addr=ea)["locals"] if x.get("stack_offset") == offset]

        # Decompiling after changing the callees may propagate an argument
        # name to the stack slot. Record the baseline after propagation.
        bindings(c)
        assert c.call("analysis_wait")["finished"]
        (old,) = bindings(c)
        args = dict(addr=ea, local=old["local_id"], at=hex(int(ea, 0) + delta), boundary=mode, new_type=ty)
        assert c.call("split_stack_local", **args, preview=True, timeout_sec=600)["ok"]
        assert bindings(c) == [old]
        r = c.call("split_stack_local", **args, preview=False)
        assert r["ok"], r
        c.call("idb_save")
    with database(path) as (c, _):
        current = bindings(c)
        assert len(current) == 2 and any(x["type"] == ty for x in current), current
        code = c.call("decompile", addr=ea)["code"]
        if mode == "constructor":
            assert "keys.len" in code and "copyObj(&" in code and "Text " in code, code
        else:
            assert " = ctx;" in code and "tell()" in code and "SPLIT" in code, code


@pytest.mark.parametrize("first,second", [("Buffer", "Encoder"), ("RuntimeEntry", "UnwindInfo")])
def test_merged_rdx(build, tmp_path, first, second):
    dll = assemble(
        tmp_path,
        """.code
consume proc
  mov eax,dword ptr [rdx]
  ret
consume endp
dual proc frame
  sub rsp,28h
  .allocstack 28h
  .endprolog
  mov rdx,qword ptr [rcx]
  mov eax,[rdx]
  add [rdx+4],eax
  cmp byte ptr [rcx+10h],0
  jz done
  mov rdx,[rcx+8]
  mov eax,[rdx+8]
  add [rdx+12],eax
done:
  call consume
  add rsp,28h
  ret
dual endp
""",
        "consume dual",
    )
    with database(dll, create=True) as (c, path):
        a = c.exports = exports(c)
        c.declare(f"struct {first} {{ int a; int b; }};", f"struct {second} {{ __int64 c; int d; int e; }};")
        c.types(
            consume="void __fastcall consume(void *owner,void *arg)",
            dual=f"void __fastcall dual({first} **objects)",
        )
        ea = a["dual"]

        def bindings(c):
            return [x for x in c.call("list_locals", addr=ea)["locals"] if x.get("register") == "rdx"]

        (old,) = bindings(c)
        (issue,) = [
            x
            for x in c.scan(addrs=ea, kinds="type_conflict")["findings"]
            if "split_register_local" in x["evidence"]
        ]
        assert issue["subject"] == old["local_id"] and "[8, 12]" in issue["evidence"]
        kw = dict(addr=ea, at=issue["ea"], local=old["local_id"], name="second", new_type=second + " *")
        assert c.call("split_register_local", **kw, timeout_sec=600)["ok"]
        assert bindings(c) == [old]
        r = c.call("split_register_local", preview=False, **kw)
        assert r["ok"] and r["applied"], r
        assert c.call("idb_save")["ok"]
    with database(path) as (c, _):
        assert c.call("repair_status", addrs=ea)["rows"][0]["active"] == 1
        assert {x["type"] for x in bindings(c)} == {first + " *", second + " *"}
        code = c.call("decompile", addr=ea)["code"]
        assert "second->e += second->d" in code and f"({first} *)second" in code, code
        assert not any(
            "split_register_local" in x["evidence"]
            for x in c.scan(addrs=ea, kinds="type_conflict")["findings"]
        )


def test_virtual_array(build, tmp_path):
    dll = assemble(
        tmp_path,
        """.code
useSlot proc frame
  sub rsp,28h
  .allocstack 28h
  .endprolog
  mov rax,[rcx+8]
  mov rcx,[rax]
  mov rax,[rcx]
  call qword ptr [rax+10h]
  add eax,1
  add rsp,28h
  ret
useSlot endp
""",
        "useSlot",
    )
    with database(dll, create=True) as (c, path):
        a = c.exports = exports(c)
        c.declare(
            "struct Plugin;",
            "struct BaseTable { void *open; void *close; };",
            "struct Plugin { BaseTable *vtbl; };",
            "struct DerivedTable { BaseTable base; int (__fastcall *init)(Plugin *obj,int arg); };",
            "struct Container { void *pad; Plugin **current; };",
        )
        c.types(useSlot="int __fastcall useSlot(Container *self,int arg)")
        ea = a["useSlot"]
        site = hex(int(ea, 0) + 14)
        c.edit(
            "set_type", edits=dict(kind="callsite", addr=site, ty="int (__fastcall *)(Plugin *obj, int arg)")
        )
        assert "**(_QWORD **)self->current" in c.code("useSlot")
        rejected = c.call("resolve_virtual_call", site=site, table="BaseTable", preview=False)
        assert not rejected["applied"] and "No unambiguous" in rejected["reason"], rejected
        assert "**(_QWORD **)self->current" in c.code("useSlot")
        kw = dict(site=site, table="DerivedTable")
        assert c.call("resolve_virtual_call", **kw)["slot"] == "init"
        r = c.call("resolve_virtual_call", **kw, preview=False)
        assert r["applied"], r
        c.call("idb_save")
    with database(path) as (c, _):
        code = c.call("decompile", addr=ea)["code"]
        assert "(*self->current)->vtbl" in code and "->init(*self->current, arg)" in code, code


@pytest.fixture
def call_dll(build, tmp_path):
    return assemble(
        tmp_path,
        """.code
wide proc
  mov eax,ecx
  add eax,r8d
  ret
wide endp
callPair proc frame
  sub rsp,48h
  .allocstack 48h
  .endprolog
  mov dword ptr [rsp+38h],8
  mov dword ptr [rsp+30h],7
  mov dword ptr [rsp+28h],6
  mov dword ptr [rsp+20h],5
  mov r9d,4
  mov r8d,3
  mov edx,2
  mov ecx,1
  call wide
  mov dword ptr [rsp+38h],18
  mov dword ptr [rsp+30h],17
  mov dword ptr [rsp+28h],16
  mov dword ptr [rsp+20h],15
  lea rdx,[rsp+20h]
  mov r9d,14
  mov r8d,13
  mov ecx,11
  call wide
  add rsp,48h
  ret
callPair endp
callStack proc frame
  sub rsp,38h
  .allocstack 38h
  .endprolog
  mov rax,rcx
  mov dword ptr [rsp+20h],edx
  mov dword ptr [rsp+28h],r8d
  mov r9d,4
  mov r8d,3
  mov edx,2
  lea rcx,[rsp+20h]
  lea rdx,[rsp+28h]
  call rax
  add rsp,38h
  ret
callStack endp
""",
        "wide callPair callStack",
    )


def prepare_calls(c):
    a = c.exports = exports(c)
    c.declare(
        "typedef int (__fastcall *LongOp)(int,int,int,int,__int64,__int64);",
        "typedef int (__fastcall *ShortOp)(int,int,int);",
    )
    c.types(
        wide="int __fastcall wide(int,int,int,int,int,int,int,int)",
        callStack="int __fastcall callStack(LongOp op, int cancel,int verify)",
    )

    def sites(n):
        return c.python(
            f"print(' '.join(hex(i) for i in idautils.FuncItems({a[n]}) if idc.print_insn_mnem(i)=='call'))"
        ).split()

    s0, s1 = sites("callPair")
    (s2,) = sites("callStack")
    return a, s0, s1, s2


def test_different_arity(call_dll):
    with database(call_dll, create=True) as (c, path):
        a, s0, s1, _ = prepare_calls(c)
        assert "15, 16, 17, 18" in c.code("callPair")
        args = dict(
            addrs=a["callPair"], by_value={"11": "ShortOp"}, callee=a["wide"], sites=[s1], force_abi=True
        )
        preview = c.call("apply_call_types", **args)
        assert preview.get("confirmed") and preview["results"][0]["argument_count"] == 3, preview
        assert "15, 16, 17, 18" in c.code("callPair")
        out = c.call("apply_call_types", **args, preview=False)
        assert out["applied"] and out["confirmed"], out
        c.call("idb_save")
    with database(path) as (c, _):
        counts = c.python(f"""import ida_hexrays as h
cf=h.decompile({a["callPair"]},None,h.DECOMP_NO_CACHE)
cf.get_pseudocode()
print([(i.ea,len(i.cexpr.a)) for i in cf.treeitems if i.op==h.cot_call])""")
        assert counts == str([(int(s0, 0), 8), (int(s1, 0), 3)]), counts
        code = c.call("decompile", addr=a["callPair"])["code"]
        assert " = 18;" in code and " = 15;" in code, code


def test_narrow_stack(call_dll):
    with database(call_dll, create=True) as (c, path):
        a, _, _, site = prepare_calls(c)
        addr = a["callStack"]
        c.edit("set_type", edits=dict(addr=site, kind="callsite", ty="LongOp"))
        rows = c.call("list_locals", addr=addr)["locals"]
        c.edit(
            "set_type",
            edits=[
                dict(kind="local", addr=addr, local_id=x["local_id"], ty="int")
                for x in rows
                if x.get("stack_offset") in (32, 40) and x["width"] == 8
            ],
        )
        code = c.code("callStack")
        assert code.count("*(__int64 *)&") == 2, code
        kw = dict(addrs=addr, sites=[site], repair_stack=True, replace_override=True, force_abi=True)
        r = c.call("apply_call_types", preview=False, **kw)
        assert r["applied"] and r["confirmed"] and r["evidence"][0]["corrected_arguments"] == [4, 5], r
        c.call("idb_save")
    with database(path) as (c, _):
        code = c.call("decompile", addr=addr)["code"]
        assert (
            "cancel, verify)" in " ".join(code.split())
            and "OVERLAPPED" not in code
            and "*(__int64 *)&" not in code
        ), code
        assert not c.scan(addrs=addr, kinds="uninitialized_local")["findings"]
        assert c.call("repair_status", addrs=addr)["rows"][0]["active"] == 1


def test_missing_identity_refresh(build, tmp_path, monkeypatch):
    from ida_auto_mcp.registry import InstanceRegistry
    from ida_auto_mcp.router import InstanceRouter
    from ida_auto_mcp import health
    from ida_auto_mcp.tools import database as db

    with database(build("decomp_extended"), create=True) as (c, path):
        active = InstanceRegistry().get_instance(c.instance)
        pid, port = active["pid"], active["port"]
        # Simulate GUI process enumeration only. Both metadata reads hit this private IDALib listener.
        monkeypatch.setattr(health, "_find_ida_listening_ports", lambda: [(pid, port)])
        registry = InstanceRegistry(str(tmp_path / "missing.json"))
        iid = registry.register(
            pid=pid, port=port, idb_path=str(path), binary_name="unknown", input_fingerprint=None
        )
        router = InstanceRouter(registry)

        def read():
            return router.route_request(
                "tools/call", dict(name="server_health", arguments=dict(instance_id=iid))
            )

        assert read()["reason"] == "registration_missing_identity"
        for owner in (None, pid):
            incomplete = db._ready(registry, path, owner)
            assert not incomplete["ok"] and incomplete["pid"] == pid
            assert incomplete["reason"] == "registration_missing_identity"
            assert "before saving" in incomplete["error"]
        out = db.dispatch(router, "instance_register", dict(pid=pid, port=port))
        assert out["refreshed"] and out["instance_id"] == iid, out
        assert registry.get_instance(iid)["input_fingerprint"] == active["input_fingerprint"]
        assert db._ready(registry, path, pid)["ok"]
        assert read()["structuredContent"]["idb_path"] == str(path)


def test_script_deadline(build):
    with sample(build, fixture="scenarios") as c:
        addresses = [int(c.exports[f"action_{i}"], 0) for i in range(60)]
        ctx = c.call("py_context", action="create")["context_id"]
        code = f"""import ida_hexrays as h
done=[]
for ea in {addresses}:
    cf=h.decompile(ea,None,h.DECOMP_NO_CACHE)
    cf.get_pseudocode()
    assert len(cf.treeitems)>0
    sum(range(3000000))
    done.append(ea)
print(done=={addresses})"""
        kw = dict(context_id=ctx, code=code, checkpoint="timed", batch_size=100)
        partial = c.call("py_eval", **kw, timeout_sec=1)
        assert not partial["complete"] and 0 < partial["next_index"] < 60, partial
        final = c.call("py_eval", **kw, timeout_sec=60)
        assert final["complete"] and final["stdout"].strip() == "True", final


def test_group_constants(build):
    with sample(build, fixture="scenarios") as c:
        a = c.exports
        c.types(tagValue="int __cdecl tagValue(int value)")
        r = c.call("call_arguments", addr=a["tagValue"], arg_index=0)
        assert len(r["groups"]["7"]) == 2 and len(r["groups"]["12"]) == 1, r
        assert {x["site"] for x in r["calls"]} == set(r["groups"]["7"] + r["groups"]["12"])


def test_segment_metadata(build):
    with sample(build) as c:
        start = "0x50000000"
        assert c.call(
            "segments",
            action="create",
            start=start,
            end="0x50001000",
            segment_class="DATA",
            name="data1",
            permissions="rw",
            preview=False,
        )["ok"]
        assert c.call(
            "segments",
            action="edit",
            start=start,
            name="code1",
            segment_class="CODE",
            permissions="rx",
            preview=False,
        )["ok"]
        row = next(x for x in c.call("segments")["segments"] if x["start"] == start)
        assert (row["segment_class"], row["permissions"], row["name"]) == ("CODE", "rx", "code1"), row


def test_rename_file(build, tmp_path, monkeypatch):
    import json

    monkeypatch.setenv("IDA_AUTO_MCP_SCRIPT_DIR", str(tmp_path))
    with sample(build) as c:
        rows = [dict(addr=c.exports[n], name="collision") for n in ["forward", "bump", "chain"]]
        (tmp_path / "rename.json").write_text(json.dumps({"func": rows}), encoding="utf-8")
        r = c.call("rename", input_file="rename.json", suffix_conflicts=True)
        assert [x["name"] for x in r["func"]] == ["collision", "collision_2", "collision_3"], r
        for row in r["func"]:
            assert c.python(f"print(ida_name.get_name({row['addr']}))") == row["name"]


def test_select_string_and_depth(build):
    with sample(build, fixture="scenarios") as c:
        a = c.exports
        r = c.call("select_functions", roots=[a["layer3"]], depth=2, string="original-case-marker")
        assert set(r["addrs"]) == {a[n] for n in ("layer3", "layer2", "layer1", "label")}, r


def test_compact_file(build, tmp_path):
    import re

    with sample(build) as c:
        c.types(read_index="int __cdecl read_index(unsigned x)")
        full = c.code("read_index")
        dest = tmp_path / "compact"
        out = c.call(
            "decompile_to_file",
            addrs=[c.exports["read_index"]],
            output_dir=str(dest),
            allow_outside_cwd=True,
            compact=True,
        )
        assert out["success"] == 1, out
        compact = next(dest.glob("*.c")).read_text(encoding="utf-8")
        assert "observe(" in compact and "return " in compact, compact
        assert re.search(r"int v\d+;", full) and not re.search(r"int v\d+;", compact), (full, compact)


def test_local_copy(build):
    with sample(build, fixture="scenarios") as c:
        c.types(
            argument_copy="int __cdecl argument_copy(int base)", touch_size="void __cdecl touch_size(int *)"
        )
        r = c.call("auto_rename_locals", addrs=c.exports["argument_copy"], preview=False, timeout_sec=600)
        assert "baseCopy" in c.code("argument_copy"), r


def test_open_and_reuse(build, tmp_path, monkeypatch):
    """Replace only the UI launcher with a private headless process and registration."""
    from contextlib import ExitStack
    from types import SimpleNamespace
    from pathlib import Path
    from ida_auto_mcp.registry import InstanceRegistry
    from ida_auto_mcp.router import InstanceRouter
    from ida_auto_mcp.tools import database as db

    target = tmp_path / "reopen.i64"
    with database(build("decomp_callsite"), create=True) as (c, _):
        version = c.python("print(idaapi.get_kernel_version())")
        assert c.call("idb_save", path=str(target))["ok"]
        report = c.call("idb_verify", path=str(target), version=version)
        assert report["compared"] and report["ok"] and report["functions"] > 0
    registry = InstanceRegistry(str(tmp_path / "private.json"))
    router = InstanceRouter(registry)
    launches = []
    with ExitStack() as stack:

        def launch(argv, **opts):
            assert Path(argv[0]).name == "ida.exe" and argv[1] == str(target)
            assert Path(opts["env"]["IDADIR"]) == Path(argv[0]).parent
            worker, path = stack.enter_context(database(target, managed=False))
            info = InstanceRegistry().get_instance(worker.instance)
            assert worker.python("print(idaapi.get_kernel_version())") == version
            iid = registry.register(
                pid=info["pid"],
                port=info["port"],
                idb_path=str(path),
                host="127.0.0.1",
                binary_name=info["binary_name"],
                input_fingerprint=info["input_fingerprint"],
                type="gui",
            )
            launches.append(iid)
            return SimpleNamespace(pid=info["pid"], poll=lambda: None)

        monkeypatch.setattr(db, "subprocess", SimpleNamespace(Popen=launch, DEVNULL=-3))
        monkeypatch.setattr(db, "_pending", {})
        args = dict(path=str(target), version=version, timeout=5)
        first = db.dispatch(router, "gui_open", args)
        assert first["ok"] and not first["reused"], first
        second = db.dispatch(router, "gui_open", args)
        assert second["ok"] and second["reused"] and second["pid"] == first["pid"], second
        assert launches == [second["instance_id"]] == [first["instance_id"]]
