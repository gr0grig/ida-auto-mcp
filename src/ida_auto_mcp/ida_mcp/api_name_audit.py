"""Read-only inventory of unfinished IDB names. No decompilation or review changes."""

import re
from typing import Annotated

import ida_funcs
import ida_ida
import ida_name
import ida_typeinf

from ..identity import read_input_digest
from .rpc import tool
from .sync import IDAError, idasync, scan_loop


_SUB = re.compile(r"(?:^|_)sub_[0-9a-f]+")
_GENERIC_TYPE = re.compile(
    r"(?:struct|union|record|object|layout|unk(?:nown)?|type|block|blob|buffer|data|anonymous|class)"
    r"_?(?:0x)?[0-9a-f]+", re.I)
_GENERIC_FIELD = re.compile(
    r"(?:(?:field|unk(?:nown)?|byte|word|dword|qword|oword|xmmword|gap|pad(?:ding)?|reserved|"
    r"block|slot|raw|offset|ptr|value|tail|prefix|part|member|var|buf|buffer|flag|filler|dummy|"
    r"unused|undefined)_?(?:0x)?[0-9a-f]+|(?:unresolved|unidentified|unnamed|unknown|undetermined|"
    r"untyped|placeholder|unk|field)_?(?:0x)?[0-9a-f]*)", re.I)


def _functions(check, offset, limit):
    total = ida_funcs.get_func_qty()
    prefix = embedded = unknown = unfinished = library = lib_bad = 0
    rows = []
    for i in range(total):
        check()
        f = ida_funcs.getn_func(i)
        if f is None:
            raise IDAError(f"Function index {i} disappeared. Wait for analysis and retry.")
        ea = f.start_ea
        name = ida_name.get_name(ea)
        folded = name.lower()
        lib = bool(f.flags & ida_funcs.FUNC_LIB)
        library += lib
        starts = folded.startswith("sub_")
        sub = bool(_SUB.search(folded))
        unk = "unknown_libname_" in folded
        prefix += starts
        embedded += sub and not starts
        unknown += unk
        if sub or unk:
            if offset <= unfinished < offset + limit:
                rows.append([hex(ea), name, lib])
            unfinished += 1
            lib_bad += lib
    return dict(total=total, sub_prefix=prefix, sub_embedded=embedded, unknown_libname=unknown,
                unfinished=unfinished, library=library, library_unfinished=lib_bad), rows


def _types(check, offset, limit):
    total = fields = anonymous = forward = unfinished = generic = suspect = 0
    rows = []
    for ordinal in range(1, ida_typeinf.get_ordinal_limit(None)):
        check()
        t = ida_typeinf.tinfo_t()
        if not t.get_numbered_type(None, ordinal) or not (t.is_udt() or t.is_forward_decl()):
            continue
        members = ida_typeinf.udt_type_data_t()
        ok = t.get_udt_details(members)
        name = ida_typeinf.get_numbered_type_name(None, ordinal) or ""
        anon = not name or "::$" in name or name.startswith("$")
        placeholder = bool(_GENERIC_TYPE.fullmatch(name))
        matches = []
        for member in members:
            check()
            label = member.name
            if label and _GENERIC_FIELD.fullmatch(label):
                matches.append([member.offset, label])
        total += bool(ok)
        forward += not ok
        fields += len(members)
        anonymous += bool(ok and anon)
        generic += bool(ok and placeholder)
        suspect += len(matches)
        if not ok or anon or placeholder or matches:
            if offset <= unfinished < offset + limit:
                rows.append([ordinal, name, t.get_size() if ok else -1, anon, placeholder,
                             len(members), matches, bool(t.is_union()), bool(t.is_forward_decl())])
            unfinished += 1
    return dict(total=total, fields=fields, anonymous=anonymous, generic=generic,
                unresolved=forward, suspect_fields=suspect, unfinished=unfinished), rows


@tool
@idasync
def name_audit(
    scope: Annotated[str, "functions or types (numbered records and forward declarations)"] = "functions",
    limit: Annotated[int, "0 for totals only, 1..500 for matching rows"] = 0,
    offset: Annotated[int, "Matching rows to skip. Use next_offset with the same scope."] = 0,
    expected_sha256: Annotated[str, "Optional SHA-256 recorded by the IDB loader"] = "",
    expected_bits: Annotated[int, "Optional input bitness (16, 32, 64), 0 disables this guard"] = 0,
    timeout_sec: Annotated[int, "IDA execution budget in seconds (1..900)"] = 120,
) -> dict:
    """Count sub_<hex> names including embedded markers, unknown_libname_* and library overlap,
    or find generic record names and placeholder fields. Fast read-only triage without decompilation.
    Counts include all matches. Type rows report [bit_offset,name] for suspect members.
    Verify candidates with decomp_scan. Naming alone cannot establish recovery completeness."""
    if scope not in ("functions", "types"):
        raise IDAError("scope must be functions or types")
    if not 0 <= limit <= 500 or offset < 0 or (offset and not limit):
        raise IDAError("Use limit=0 for totals, or limit=1..500 and offset>=0")
    if expected_sha256 and read_input_digest("sha256") != expected_sha256.lower():
        raise IDAError("Input SHA-256 unavailable or mismatched")
    bits = 64 if ida_ida.inf_is_64bit() else 32 if ida_ida.inf_is_32bit_exactly() else 16
    if expected_bits and expected_bits != bits:
        raise IDAError(f"Input bitness mismatch, got {bits}")
    functions = scope == "functions"
    totals, rows = scan_loop(_functions if functions else _types, offset, limit)
    if not limit:
        return totals
    columns = (["ea", "name", "library"] if functions else
               ["ordinal", "name", "size", "anonymous", "generic", "fields", "suspects", "union", "forward"])
    end = offset + len(rows)
    return dict(totals, columns=columns, rows=rows,
                next_offset=end if end < totals["unfinished"] else None)
