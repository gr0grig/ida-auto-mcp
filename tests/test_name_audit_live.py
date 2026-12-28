"""Logged whole-database name checks, reproduced on disposable IDBs."""

import json

from test_decomp_scan_gui import build as build, live_session, pytestmark as pytestmark
from test_recovery_performance import workload


FUNCTION_QUERY = """import ida_funcs,ida_nalt,ida_ida,idc,json,re
assert ida_nalt.retrieve_input_file_sha256().hex()==SHA and ida_ida.inf_is_64bit()==IS64
N=ida_funcs.get_func_qty()
q=[N,0,0,0,0,0,0]
for j in range(N):
 f=ida_funcs.getn_func(j)
 n=idc.get_name(f.start_ea).lower()
 lib=bool(f.flags&ida_funcs.FUNC_LIB)
 sub=bool(re.search(r'(?:^|_)sub_[0-9a-f]+',n))
 unk='unknown_libname_' in n
 q[1]+=int(n.startswith('sub_'))
 q[2]+=int(sub and not n.startswith('sub_'))
 q[3]+=int(unk)
 q[4]+=int(sub or unk)
 q[5]+=int(lib)
 q[6]+=int(lib and (sub or unk))
print(json.dumps(q))"""


def test_name_audit(build, tmp_path):
    with live_session(workload(build, tmp_path)) as c:
        sha = c.call("server_health", identity_only=True)["input_fingerprint"]["digest"]
        guard = dict(expected_sha256=sha, expected_bits=32)
        def totals():
            code = FUNCTION_QUERY.replace("SHA", repr(sha)).replace("IS64", "False")
            values = json.loads(c.python(code))
            result = c.call("name_audit", **guard)
            keys = "total sub_prefix sub_embedded unknown_libname unfinished library library_unfinished"
            assert result == dict(zip(keys.split(), values))
            return result
        before = totals()
        ea = c.exports["sample0"]
        c.edit("set_func_flags", addrs=ea, library=True, preview=False)
        names = ["Legacy_sub_401abc", "unknown_libname_210", "Prefix_SUB_FF_tail"]
        for i, name in enumerate(names):
            c.python(f"assert ida_name.set_name({c.exports[f'sample{i}']}, {name!r}, ida_name.SN_NOWARN)")
        after = totals()
        assert after["unfinished"] == before["unfinished"] + 3
        assert after["library_unfinished"] == before["library_unfinished"] + 1
        found = []
        while True:
            page = c.call("name_audit", limit=1, offset=len(found), **guard)
            found.extend(page["rows"])
            if page["next_offset"] is None:
                break
            assert page["next_offset"] == len(found)
        assert len(found) == after["unfinished"] and set(names) <= {r[1] for r in found}
        assert [ea, names[0], True] in found
        c.declare("struct Struct_1A { int field_0; int validCount; int unk_8; };",
                  "union ActualData { unsigned int code; float placeholder; };")
        report = c.call("name_audit", scope="types", limit=500, **guard)
        assert report["generic"] and report["suspect_fields"] >= 3
        by_name = {r[1]: dict(zip(report["columns"], r)) for r in report["rows"]}
        assert by_name["Struct_1A"]["suspects"] == [[0, "field_0"], [64, "unk_8"]]
        assert by_name["ActualData"]["union"] and by_name["ActualData"]["suspects"] == [[0, "placeholder"]]
        for invalid in [dict(expected_sha256="0"*64), dict(expected_bits=64), dict(scope="invalid"),
                        dict(offset=1), dict(limit=501)]:
            reply = c.server.server.registry.methods["tools/call"](
                name="name_audit", arguments=dict(instance_id=c.instance, **invalid))
            assert reply["isError"] or reply.get("structuredContent", {}).get("error")
