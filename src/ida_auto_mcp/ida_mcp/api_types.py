from typing import Annotated
import struct
import hashlib
import re
import ida_pro

import ida_typeinf
import ida_hexrays
import ida_nalt
import ida_bytes
import ida_frame
import ida_idp
import ida_ua
import ida_auto
import ida_funcs
import ida_ida
import idaapi
import idautils
import idc

from . import compat

from .rpc import tool
from .sync import guard_records
from .sync import (IDAError, idasync, CancelledError, IDASyncError, operation_progress,
                   check_type_budget, begin_protected_types)
from .utils import (
    normalize_list_input,
    normalize_dict_list,
    parse_address,
    decompile_checked,
    pseudocode_line_address,
    local_id,
    get_type_by_name,
    StructureMember,
    StructureDefinition,
    StructRead,
    static_object_type,
    TypeEdit,
    read_bytes_bss_safe,
    read_int_bss_safe,
)


# ============================================================================
# Type Declaration
# ============================================================================


def _invalidate_type_users():
    if ida_hexrays.init_hexrays_plugin():
        ida_hexrays.clear_cached_cfuncs()


def _verify_layout(spec):
    tif = get_type_by_name(spec["name"])
    size = tif.get_size()
    issues = []
    actual = {}
    if "size" in spec and size != spec["size"]:
        issues.append(f"Expected {spec['size']} bytes, got {size}")
    for name, expected in spec.get("offsets", {}).items():
        index, member = compat.tinfo_get_udm(tif, name)
        bit = member.offset if index >= 0 else None
        actual[name] = bit
        if bit != expected * 8:
            issues.append(f"{name}: expected byte {expected}, got bit {bit}" if bit is not None else f"Missing {name}")
    return {"size": size, "bit_offsets": actual, "mismatches": issues}


def _alias_hints(text):
    """Offer explicit tag spellings from the active TIL, never edit declarations silently."""
    rows = []
    for word in list(dict.fromkeys(re.findall(r"\b[A-Za-z_]\w*\b", text)))[:1024]:
        typ = ida_typeinf.tinfo_t()
        if not typ.get_named_type(None,word) or not typ.is_udt():
            continue
        tag = typ.get_final_type_name()
        if tag and tag != word and re.fullmatch(r"[a-zA-Z_]\w*",tag):
            kind = "union" if typ.is_union() else "struct"
            rows.append(dict(alias=word, explicit_tag=f"{kind} {tag}", reason="Check typedef/tag resolution"))
            if len(rows) == 20:
                break
    return rows


def _parser_diagnostics(text):
    """Replay a failed C block only in a scratch TIL. Dependencies may be missing there."""
    from .api_workflow import _header_blocks
    scratch = ida_typeinf.new_til("ida_auto_diagnostics", "Transient parser diagnostics")
    if not scratch:
        return []
    rows = []
    try:
        for line, declaration in _header_blocks(text):
            if ida_typeinf.parse_decls(scratch, declaration, None, ida_typeinf.HTI_DCL):
                rows.append(dict(line=line, declaration=declaration[:256]))
                if len(rows) >= 20:
                    break
    finally:
        ida_typeinf.free_til(scratch)
    return rows


_QUALIFIED = re.compile(
    r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|\x60[^\x60]*\x60|'
    r"'(?:\\.|[^'\\])*'|(?P<name>\b[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*\b"
    r"(?:<(?:[^<>{};]|<[^<>{};]*>)*>)?)", re.S)


_PARAM_END = re.compile(r"(?:\s|/\*(?:[^*]|\*(?!/))*\*/|//[^\n]*(?:\n|$))*[,)]")


def _quote_qualified(text):
    """Use IDA quoted identifiers without changing comments or literals."""
    def quote(m):
        name = m["name"]
        if name and ("::" in name or "<" in name or
                     (name == "this" and _PARAM_END.match(text, m.end()))):
            return chr(96) + name + chr(96)
        return m[0]
    return _QUALIFIED.sub(quote, text)


def _declaration_hint(text):
    words = [m for m in _QUALIFIED.finditer(text) if m["name"]]
    for m in words:
        if ("::" in m[0] or "<" in m[0]) and not re.match(r"\s*[{;]", text[m.end():]):
            if not ida_typeinf.tinfo_t().get_named_type(None, m[0]):
                return (f" Unresolved referenced type {m[0]} at line {text.count(chr(10), 0, m.start())+1}, "
                        f"column {m.start()-text.rfind(chr(10), 0, m.start())}.")
    if not hasattr(ida_typeinf, "HTI_QUOTED_NAMES") and any(
            m[0] == "this" and _PARAM_END.match(text, m.end()) for m in words):
        return " Parameter name 'this' is reserved. Use 'self' or omit it."
    for m in words:
        if "<" in m[0]:
            return f" Check template type {m[0]} and its exact spelling in Local Types."
    return ""


def _skip_existing_forwards(text):
    lines = []
    skipped = []
    for line in text.splitlines(keepends=True):
        m = re.fullmatch(r"\s*(?:struct|union|class)\s+(\w+(?:::\w+)+)\s*;\s*", line)
        if m and ida_typeinf.tinfo_t().get_named_type(None, m[1]):
            skipped.append(m[1])
            line = "\n"
        lines.append(line)
    return "".join(lines), skipped


@tool
@idasync
@guard_records
def declare_type(
    decls: Annotated[list[str] | str, "C type declarations"],
    language: Annotated[str, "Declaration language: c (default) or c++"] = "c",
    expected_layouts: Annotated[dict | list[dict] | None, "One check per input block: name, optional size and offsets {field: byte}. Use {} to skip. A failed parse or layout check rolls back that block."] = None,
    replace_cppobj: Annotated[bool, "Allow redeclaring an existing __cppobj with a named vtable. May reset its slots."] = False,
    preserve_vtables: Annotated[bool,"Guard a __cppobj redeclaration by saving, restoring and verifying associated named tables under an undo point"] = False,
    timeout_sec: Annotated[int, "IDA execution budget in seconds (1..900). Set explicitly for large jobs."] = 120,
    atomic: Annotated[bool, "One undo point for the batch. Verify final layouts together and roll back all blocks on any failure. Incompatible with preserve_vtables for __cppobj."] = False,
) -> list[dict]:
    """Declare C or C++ types (structs, unions, enums, typedefs) into the IDB.

    Qualified record names and references such as A::B::C use IDA quoted identifiers when supported.
    quoted_this_lines reports escaped identifiers. callback_names lists verified callback parameter names by record and count.
    This includes nested records, qualified callback pointers, arrays and grouped fields. The name pass runs for C declarations and quoted IDA C++ declarations. Macro-generated declarations,
    includes and unrecognized directives skip the secondary name pass. Verify those names separately.
    Pass one C declaration block as a string, or a list of blocks for a batch.
    Commas in parameter lists, enums and C++ base declarations are preserved.
    Select language='c++' for C++ syntax such as an ellipsis-only callback.
    This requires a registered IDA C++ parser. The default uses IDA's C parser.
    Multiline C failures include suspect lines from a temporary type library.
    Dependencies from this IDB can appear unresolved during the diagnostic replay.
    Completing a forward declaration refreshes its layout in subsequent decompilations.
    Apply a declared type to an address with set_type."""
    decls = normalize_list_input([decls] if isinstance(decls, str) else decls)
    from .api_formats import _undoable
    checks = [expected_layouts] if isinstance(expected_layouts, dict) else expected_layouts
    if checks is not None and len(checks) != len(decls):
        raise IDAError("Provide one layout check per input block")
    results = []
    if atomic and decls:
        if preserve_vtables and any("__cppobj" in decl for decl in decls):
            raise IDAError("Atomic batches cannot nest preserve_vtables transactions")

        def apply_all():
            results.extend(_parse_declarations(decls, language, checks, replace_cppobj, preserve_vtables))
            if len(results) != len(decls):
                raise IDAError("Unexpected number of declaration results")
            for i, row in enumerate(results):
                row["block"] = i
                if not row.get("ok"):
                    raise IDAError(f"Declaration block {i} failed")

        state = _undoable({}, apply_all)
        if state["applied"]:
            return results
        failed = []
        for i, decl in enumerate(decls):
            row = results[i] if i < len(results) else {}
            error = row.get("error") or state["reason"]
            if state["rolled_back"]:
                error = error.replace(" Earlier declarations may have been installed.", "")
            failed.append(dict(row, decl=decl, block=i, ok=False, error=error,
                               rolled_back=state["rolled_back"]))
        return failed

    for i, decl in enumerate(decls):
        check = checks[i] if checks else None
        row = dict(decl=decl, block=i)
        def apply():
            result, = _parse_declarations([decl], language, check, replace_cppobj, preserve_vtables)
            row.update(result, block=i)
            if not row.get("ok"):
                raise IDAError(row.get("error", "Declaration failed"))
        if preserve_vtables and "__cppobj" in decl:
            # preserve_class already owns the transaction.
            result, = _parse_declarations([decl], language, check, replace_cppobj, preserve_vtables)
            row.update(result, block=i)
        else:
            state = _undoable({}, apply)
            if not state["applied"]:
                error = state["reason"].replace("parse block 0 ", f"parse block {i} ")
                if state["rolled_back"]:
                    error = error.replace(" Earlier declarations may have been installed.", "")
                row.update(ok=False, error=error, rolled_back=state["rolled_back"])
        results.append(row)
    return results


def _parse_declarations(decls, language, expected_layouts, replace_cppobj, preserve_vtables):
    results = []
    parsed = False
    checks = [expected_layouts] if isinstance(expected_layouts, dict) else expected_layouts
    if checks is not None and len(checks) != len(decls):
        raise IDAError("Provide one layout check per input block")
    for decl in decls:
        try:
            if preserve_vtables and "__cppobj" in decl:
                if replace_cppobj:
                    raise IDAError("Choose either preserve_vtables or replace_cppobj")
                from .api_coverage import preserve_class
                results.append(preserve_class(decl, language, checks[len(results)] if checks else None))
                continue
            if not replace_cppobj and "__cppobj" in decl:
                for name in re.findall(r"\b(?:struct|class)\s+__cppobj\s+([\w$]+)(?=\s*[:{])", decl):
                    if (ida_typeinf.tinfo_t().get_named_type(name) and
                            any(ida_typeinf.tinfo_t().get_named_type(name + suffix)
                                for suffix in ("_vtbl", "_vftable", "_vtable", "_vtbl_t"))):
                        raise IDAError(f"Protected {name} and its existing vtable. Use preserve_vtables or explicitly pass replace_cppobj.")
            source, skipped = _skip_existing_forwards(decl)
            quoted = _quote_qualified(source)
            if skipped and not source.strip():
                results.append(dict(decl=decl, ok=True, skipped_forwards=skipped))
                continue
            if language in ("c", "c++") and quoted != decl and hasattr(ida_typeinf, "HTI_QUOTED_NAMES"):
                errors = ida_typeinf.parse_decls(None, quoted, None,
                    ida_typeinf.HTI_DCL | ida_typeinf.HTI_QUOTED_NAMES |
                    (ida_typeinf.HTI_CPP if language == "c++" else 0))
            elif language == "c++":
                import ida_srclang

                errors = compat.SDK.declare_cpp_callback(decl)
                if errors is None:
                    errors = ida_srclang.parse_decls_for_srclang(
                        ida_srclang.SRCLANG_CPP, ida_typeinf.get_idati(), decl, False
                    )
                if errors == -1:
                    results.append({"decl": decl, "error": "No IDA C++ parser is registered"})
                    continue
            elif language == "c":
                errors = compat.SDK.declare_template_record(source)
                if errors is None and ida_ida.inf_is_16bit() and ida_ida.inf_get_procname() == "metapc":
                    errors = compat.SDK.declare_segmented_callback(decl)
                if errors is None:
                    errors = ida_typeinf.parse_decls(None, source, None, ida_typeinf.HTI_DCL)
            else:
                results.append({"decl": decl, "error": "language must be 'c' or 'c++'"})
                continue
            # A parser can install an earlier definition from a block even if
            # it reports an error later in the same block.
            parsed = True
            if errors:
                results.append(
                    {"decl": decl, "ok": False, "error_count": errors, "block": len(results),
                     "error": f"Failed to parse block {len(results)} (error count: {errors}). Earlier declarations may have been installed."}
                )
                results[-1]["error"] += _declaration_hint(decl)
                if language == "c":
                    try:
                        results[-1]["suspect_declarations"] = _parser_diagnostics(decl)
                        results[-1]["typedef_hints"] = _alias_hints(decl)
                    except (IDASyncError, CancelledError):
                        raise
                    except Exception as exc:
                        results[-1]["diagnostic_error"] = str(exc)
            else:
                results.append({"decl": decl, "ok": True})
            if quoted != source and hasattr(ida_typeinf, "HTI_QUOTED_NAMES"):
                lines = [decl.count("\n", 0, m.start()) + 1 for m in _QUALIFIED.finditer(decl)
                         if m["name"] == "this" and _PARAM_END.match(decl, m.end())]
                if lines:
                    results[-1]["quoted_this_lines"] = lines
            if not errors and "*" in source and (language == "c" or
                    (quoted != decl and hasattr(ida_typeinf, "HTI_QUOTED_NAMES"))):
                from .callback_names import preserve_names
                try:
                    callbacks = preserve_names(source, _quote_qualified, results[-1])
                    if callbacks:
                        results[-1]["callback_names"] = callbacks
                except (CancelledError, IDASyncError):
                    raise
                except Exception as exc:
                    results[-1].update(ok=False, error=str(exc))
            if skipped:
                results[-1]["skipped_forwards"] = skipped
        except (CancelledError, IDASyncError):
            raise
        except Exception as e:
            results.append({"decl": decl, "ok": False, "error": str(e)})

    if parsed:
        _invalidate_type_users()
    for i, check in enumerate(checks or []):
        row = results[i]
        if check and (row.get("ok") or row.get("error_count")):
            row.update(block=i, parsed=bool(row.get("ok")))
            try:
                row["layout"] = layout = _verify_layout(check)
                if layout["mismatches"]:
                    row.update(ok=False, error=" ".join(filter(None, [row.get("error"), ". ".join(layout["mismatches"])])))
            except (IDASyncError, CancelledError):
                raise
            except Exception as exc:
                row.update(ok=False, error=str(exc))
    return results


# ============================================================================
# Structure Operations
# ============================================================================


def _read_bitfield(addr, bit_offset, width, unsigned):
    """Read only the bytes spanned by a bitfield. A zero-width member aligns the next field."""
    if not width:
        return None
    first_bit = bit_offset % 8
    byte_count = (first_bit + width + 7) // 8
    big_endian = ida_ida.inf_is_be()
    data = read_bytes_bss_safe(addr, byte_count)
    word = int.from_bytes(data, "big" if big_endian else "little")
    shift = byte_count * 8 - first_bit - width if big_endian else first_bit
    value = (word >> shift) & ((1 << width) - 1)
    signed = value
    if not unsigned and value & (1 << (width - 1)):
        signed -= 1 << width
    return f"0x{value:0{(width + 3) // 4}X} ({signed})"


@tool
@idasync
def read_struct(queries: list[StructRead] | StructRead) -> list[dict]:
    """Reads struct type definition and parses actual memory values at the
    given address as instances of that struct type.

    If struct name is not provided, attempts to auto-detect from address.
    Auto-detection uses the record at that address, including nested records and
    elements of typed arrays spanning separate IDA data items.

    Bitfields include bit_offset and bit_size. Their values use the declared
    width and signedness. A zero-width alignment field has a null value.
    Pointer values use the field's declared storage width and target byte order,
    including mixed-width and segmented pointers. The hex value is the stored representation. Failed member reads include an error and retain their value placeholder. Records with read failures report unreadable_members.
    """

    queries = normalize_dict_list(queries)

    results = []
    for query in queries:
        addr_str = query.get("addr", "")
        struct_name = query.get("struct", "")

        try:
            # Parse address - this is required
            if not addr_str:
                results.append(
                    {
                        "addr": None,
                        "struct": struct_name,
                        "members": None,
                        "error": "Address is required for reading struct fields",
                    }
                )
                continue

            try:
                addr = parse_address(addr_str)
            except Exception:
                results.append(
                    {
                        "addr": addr_str,
                        "struct": struct_name,
                        "members": None,
                        "error": f"Failed to resolve address: {addr_str}",
                    }
                )
                continue

            if struct_name:
                tif = ida_typeinf.tinfo_t()
                if not tif.get_named_type(None, struct_name):
                    tag, _, name = struct_name.strip().partition(" ")
                    if (tag not in ("struct", "union", "class")
                            or not tif.get_named_type(None, name.strip())
                            or not tif.is_udt()
                            or tif.is_union() != (tag == "union")):
                        raise ValueError(f"Struct '{struct_name}' not found")
            else:
                tif = ida_typeinf.tinfo_t()
                if not ida_nalt.get_tinfo(tif, addr) or not tif.is_udt():
                    tif = static_object_type(addr)
                while tif is not None and tif.is_array():
                    tif = tif.get_array_element()
                if tif is None or not tif.is_udt():
                    results.append({"addr": addr_str, "struct": None, "members": None,
                                    "error": "No struct specified and could not auto-detect from address"})
                    continue
                struct_name = tif.get_type_name() or tif.dstr()

            udt_data = ida_typeinf.udt_type_data_t()
            if not tif.get_udt_details(udt_data):
                results.append(
                    {
                        "addr": addr_str,
                        "struct": struct_name,
                        "members": None,
                        "error": "Failed to get struct details",
                    }
                )
                continue

            members = []
            unreadable = 0
            for member in udt_data:
                bit_offset = member.begin()
                offset = bit_offset // 8
                member_type = member.type._print()
                member_name = member.name
                member_size = member.type.get_size()

                # Read memory value at member address
                member_addr = addr + offset
                is_bitfield = member.type.is_bitfield()
                read_error = None
                try:
                    if is_bitfield:
                        details = ida_typeinf.bitfield_type_data_t()
                        if not member.type.get_bitfield_details(details):
                            raise ValueError("Missing bitfield type information")
                        value_str = _read_bitfield(member_addr, bit_offset, member.size, details.is_unsigned)
                    elif member.type.is_ptr():
                        if member_size <= 0 or member_size == ida_typeinf.BADSIZE:
                            raise ValueError("Missing pointer storage size")
                        raw = read_bytes_bss_safe(member_addr, member_size)
                        value = int.from_bytes(raw, "big" if ida_ida.inf_is_be() else "little")
                        value_str = f"0x{value:0{member_size * 2}X}"
                    elif member.type.is_floating() and member_size in (4, 8):
                        raw = read_int_bss_safe(member_addr, member_size)
                        value = struct.unpack('<f' if member_size == 4 else '<d',
                                              raw.to_bytes(member_size, 'little'))[0]
                        value_str = repr(value)
                    elif member_size in (1, 2, 4, 8) and (member.type.is_integral() or member.type.is_enum()):
                        value = read_int_bss_safe(member_addr, member_size)
                        signed = value
                        if member.type.is_signed() and value & (1 << (member_size * 8 - 1)):
                            signed -= 1 << (member_size * 8)
                        value_str = f"0x{value:0{member_size * 2}X} ({signed})"
                    else:
                        bytes_data = [
                            f"{byte:02X}"
                            for byte in read_bytes_bss_safe(member_addr, min(member_size, 16))
                        ]
                        value_str = f"[{' '.join(bytes_data)}{'...' if member_size > 16 else ''}]"
                except Exception as exc:
                    value_str = "<failed to read>"
                    read_error = str(exc) or type(exc).__name__
                    unreadable += 1

                member_info = {
                    "offset": f"0x{offset:08X}",
                    "type": member_type,
                    "name": member_name,
                    "size": member_size,
                    "value": value_str,
                }

                if read_error is not None:
                    member_info["error"] = read_error
                if is_bitfield:
                    member_info.update(bit_offset=bit_offset, bit_size=member.size)
                members.append(member_info)

            record = {"addr": addr_str, "struct": struct_name, "members": members}
            if unreadable:
                record["unreadable_members"] = unreadable
            results.append(record)
        except Exception as e:
            results.append(
                {
                    "addr": addr_str,
                    "struct": struct_name,
                    "members": None,
                    "error": str(e),
                }
            )

    return results


@tool
@idasync
def search_structs(
    filter: Annotated[
        str, "Case-insensitive substring to search for in structure names"
    ],
) -> list[dict]:
    """Find structures whose name contains a substring (case-insensitive).

    Returns name, size and field count. Use read_struct to see the fields or to
    overlay the struct on an address."""
    results = []
    limit = compat.get_ordinal_limit()

    for ordinal in range(1, limit):
        tif = ida_typeinf.tinfo_t()
        if tif.get_numbered_type(None, ordinal):
            type_name: str = tif.get_type_name()
            if type_name and filter.lower() in type_name.lower():
                if tif.is_udt():
                    udt_data = ida_typeinf.udt_type_data_t()
                    cardinality = 0
                    if tif.get_udt_details(udt_data):
                        cardinality = udt_data.size()

                    results.append(
                        {
                            "name": type_name,
                            "size": tif.get_size(),
                            "cardinality": cardinality,
                            "is_union": (
                                udt_data.is_union
                                if tif.get_udt_details(udt_data)
                                else False
                            ),
                            "ordinal": ordinal,
                        }
                    )

    return results


# ============================================================================
# Type Inference & Application
# ============================================================================


def _local_row(ea, var):
    row = {"local_id": local_id(ea, var), "name": var.name, "type": str(var.type()),
           "width": var.width, "location": ida_hexrays.print_vdloc(var.location, var.width),
           "argument": var.is_arg_var, "user_type": var.has_user_type}
    if var.is_reg1():
        row["register"] = ida_hexrays.get_mreg_name(var.get_reg1(), var.width)
    if var.is_stk_var():
        row["stack_offset"] = var.get_stkoff()
    row["definition"] = hex(var.defea)
    if var.is_split_var():
        row["split_at"] = hex(var.defea)
    return row


@tool
@idasync
def list_locals(
    addr: Annotated[str, "Function address"],
    offset: Annotated[int, "First variable index"] = 0,
    count: Annotated[int, "Maximum variables per page"] = 100,
    timeout_sec: Annotated[int, "IDA execution budget in seconds (1..900)"] = 120,
    local_ids: Annotated[list[str] | None, {"minItems": 1, "maxItems": 100}, "Resolve distinct local IDs in request order across the whole function. Keep offset and count at defaults. Check missing and ambiguous IDs before editing."] = None,
    names_only: Annotated[bool, "Return only local_id, name and visible for fast name verification. With local_ids omit offset and count."] = False,
    verify_names: Annotated[dict[str, str] | None, "Map 1..100 local IDs to expected user names instead of local_ids or paging. Count visible saved matches by storage. Return only mismatches, missing and ambiguous IDs."] = None,
    compact: Annotated[bool, "Return columns and rows instead of locals. Null cells denote absent fields. Supports paging, names_only and local_ids. Incompatible with verify_names."] = False,
) -> dict:
    """List locals and arguments from a fresh Hex-Rays decompilation.

    Omit offset and count with local_ids (1..100). Use names_only for compact readback.

    Pass local_id to set_type, split_stack_local or a local rename. A split lifetime includes split_at.
    name_source is user (saved override or explicit prototype), default (automatic placeholder)
    or derived (e.g. frame or callee hint). name_storage identifies a saved lvar or prototype.
    Use argument to distinguish parameters from locals even when their names look like aN.
    """
    if type(compact) is not bool or (compact and verify_names is not None):
        raise IDAError("compact requires a boolean and cannot be combined with verify_names")
    if verify_names is not None:
        if (not isinstance(verify_names, dict) or not 1 <= len(verify_names) <= 100
                or local_ids is not None or names_only or offset != 0 or count != 100
                or any(not isinstance(v, str) or not v.strip() for v in verify_names.values())):
            raise IDAError("Use verify_names alone with 1..100 local IDs and nonempty names")
        local_ids = list(verify_names)
    if offset < 0 or count < 1:
        return {"error": "Expected nonnegative offset and positive count"}
    if local_ids is not None:
        if offset != 0 or count != 100:
            raise IDAError("Use local_ids without pagination")
        if (not isinstance(local_ids, list) or not 1 <= len(local_ids) <= 100
                or any(not isinstance(k, str) or not k.strip() for k in local_ids)
                or len(local_ids) != len(set(local_ids))):
            raise IDAError("Expected 1..100 distinct nonempty local IDs")
    cf = decompile_checked(parse_address(addr), fresh=True)
    cf.get_pseudocode()
    from .local_names import name_info
    vars_ = cf.get_lvars()
    end = min(len(vars_), offset + count)
    positions = range(offset, end)
    diagnostics = {}
    if local_ids is not None:
        matches = {k: [] for k in local_ids}
        for i, var in enumerate(vars_):
            key = local_id(cf.entry_ea, var)
            if key in matches:
                matches[key].append(i)
        resolved = {indices[0]: k for k, indices in matches.items() if len(indices) == 1}
        positions = list(resolved)
        diagnostics = dict(missing=[k for k, indices in matches.items() if not indices],
                           ambiguous=[k for k, indices in matches.items() if len(indices) > 1])
        end = len(vars_)
    origins = None if names_only else name_info(cf, positions=positions)
    rows = []
    pending = set()
    for index, i in enumerate(positions):
        var = vars_[i]
        if not var.is_arg_var:
            pending.add(i)
        if verify_names is not None:
            rows.append(dict(local_id=resolved[i], name=var.name, **origins[index]))
        elif names_only:
            key = resolved[i] if local_ids is not None else local_id(cf.entry_ea, var)
            rows.append(dict(local_id=key, name=var.name))
        else:
            rows.append(dict(_local_row(cf.entry_ea, var), **origins[index], position=i))
    # Arguments are always visible. Stop walking a large ctree once all
    # requested non-arguments have a use, including on an ID-only lookup.
    if pending:
        for item in cf.treeitems:
            if item.op == ida_hexrays.cot_var:
                pending.discard(item.cexpr.v.idx)
                if not pending:
                    break
    for i, row in zip(positions, rows):
        row["visible"] = i not in pending
    if verify_names is not None:
        storage, mismatches = {}, []
        for row in rows:
            kind = row.get("name_storage")
            if (row["visible"] and kind in ("lvar", "prototype") and row["name_source"] == "user"
                    and row["name"] == verify_names[row["local_id"]]):
                storage[kind] = storage.get(kind, 0) + 1
            else:
                mismatches.append(row)
        return dict(addr=hex(cf.entry_ea), total=len(verify_names), verified=sum(storage.values()),
                    storage=storage, mismatches=mismatches, **diagnostics)
    result = dict(addr=hex(cf.entry_ea), total=len(vars_),
                  next_offset=end if end < len(vars_) else None, **diagnostics)
    if compact:
        columns = list(dict.fromkeys(key for row in rows for key in row))
        return dict(result, columns=columns, rows=[[row.get(k) for k in columns] for row in rows])
    return dict(result, locals=rows)


def _stack_use_page(cf, location, offset, limit, summarize=False, *, detailed=False):
    """Report the ctree's binding at each occurrence and its native control-flow context."""
    from bisect import bisect_right
    import ida_gdl

    h = ida_hexrays
    variables = {i: (local_id(cf.entry_ea, v), v.name) for i, v in enumerate(cf.get_lvars())
                 if location is None or v.location.compare(location) == 0}
    flow = ida_gdl.FlowChart(ida_funcs.get_func(cf.entry_ea), flags=ida_gdl.FC_PREDS)
    blocks = sorted(flow, key=lambda b: b.start_ea)
    starts = [b.start_ea for b in blocks]
    successors = {b.start_ea: [s.start_ea for s in b.succs()] for b in blocks}
    context = {}
    rows = []
    total = 0

    lifetimes = {}

    def block_context(ea):
        index = bisect_right(starts, ea) - 1
        if index < 0 or ea >= blocks[index].end_ea:
            return None
        block = blocks[index]
        start = block.start_ea
        if start not in context:
            pending = list(successors[start])
            visited = set()
            while pending and start not in visited:
                node = pending.pop()
                if node not in visited:
                    visited.add(node)
                    pending.extend(successors.get(node, ()))
            context[start] = {"start": hex(start), "predecessors": [hex(p.start_ea) for p in block.preds()],
                              "in_cycle": start in visited}
        return hex(start)

    class Uses(h.ctree_visitor_t):
        def visit_expr(self, e):
            nonlocal total
            if e.op != h.cot_var or e.v.idx not in variables:
                return 0
            total += 1
            if not summarize and not offset < total <= offset + limit:
                return 0
            parents = [p for p in reversed(self.parents) if p is not None]
            owner = next((p for p in parents if p.is_expr()), None)
            addr = next((p.ea for p in [e, *parents] if p.ea != idaapi.BADADDR), None)
            local, name = variables[e.v.idx]
            role = "read"
            if owner:
                op = owner.cexpr
                if op.op == h.cot_ref:
                    role = "address"
                elif h.is_assignment(op.op) and op.x.index == e.index:
                    role = "write" if op.op == h.cot_asg else "read_write"
                elif op.op in (h.cot_preinc, h.cot_predec, h.cot_postinc, h.cot_postdec):
                    role = "read_write"
            if summarize:
                stats = lifetimes.setdefault(local, {"counts": {}})
                stats["counts"][role] = stats["counts"].get(role, 0) + 1
                if addr is not None:
                    stats["first"] = hex(min(addr, int(stats.get("first", hex(addr)), 16)))
                    stats["last"] = hex(max(addr, int(stats.get("last", hex(addr)), 16)))
                if not offset < total <= offset + limit:
                    return 0
            row = {"local_id": local, "name": name, "access": role, "ea": hex(addr) if addr is not None else None,
                   "expression": compat.pseudocode_text((owner.cexpr if owner else e).print1(cf))}
            if detailed:
                child=e
                for p in parents:
                    if not p.is_expr():
                        break
                    parent=p.cexpr
                    if parent.op==h.cot_call:
                        from .api_decomp_scan import _function_details
                        slot=next((i for i,a in enumerate(parent.a) if a.index==child.index),None)
                        if slot is not None:
                            row.update(call=compat.pseudocode_text(parent.print1(cf)),argument_index=slot)
                            details=_function_details(parent.a.functype)
                            if details and slot<len(details):
                                row["parameter"]=details[slot].name
                        break
                    if h.is_assignment(parent.op):
                        row["assignment"]=compat.pseudocode_text(parent.print1(cf))
                    if parent.op in (h.cot_memptr,h.cot_memref):
                        row["field_expression"]=compat.pseudocode_text(parent.print1(cf))
                    child=parent
            if addr is not None:
                row["block"] = block_context(addr)
            rows.append(row)
            return 0

    Uses(h.CV_PARENTS).apply_to(cf.body, None)
    return {"uses": rows, "blocks": list(context.values()), "total": total,
            **({"lifetimes": lifetimes} if summarize else {}),
            "next_offset": offset + limit if offset + limit < total else None}


def _assigned_stack_local(cf, site):
    """Match a whole stack slot, including its single offset-zero wrapper field."""
    matches = []
    variables = cf.get_lvars()
    for item in cf.treeitems:
        if item.ea != site or item.op != ida_hexrays.cot_asg:
            continue
        write = item.cexpr
        lhs = write.x
        while lhs.op == ida_hexrays.cot_memref and lhs.m == 0:
            lhs = lhs.x
        if lhs.op == ida_hexrays.cot_var:
            var = variables[lhs.v.idx]
            if var.is_stk_var() and var.width == write.x.type.get_size():
                matches.append((var, compat.pseudocode_text(write.print1(cf))))
    if len(matches) != 1:
        raise IDAError("Expected one full-width assignment to a stack local at this instruction")
    return matches[0]


@tool
@idasync
def split_stack_local(
    addr: Annotated[str, "Function address"],
    local: Annotated[str, "Exact local_id from list_locals for the reused stack slot"],
    at: Annotated[str, "Instruction address starting the new lifetime, or the call instruction for out_argument"],
    preview: Annotated[bool, "Return the verified result and restore the original settings"] = False,
    use_offset: Annotated[int, "First ctree occurrence on each preview page"] = 0,
    use_limit: Annotated[int, "Occurrences per page with local identity and control flow (1..200)"] = 40,
    boundary: Annotated[str, "assignment, constructor, out_argument, first_store or argument_home"] = "assignment",
    new_type: Annotated[str,"Second type for argument_home or constructor. Required for first_store (aggregate) and out_argument (writable pointee)."] = "",
    timeout_sec: Annotated[int, "IDA execution budget in seconds (1..900)"] = 120,
    original_at: Annotated[str, "Optional full-width assignment anchoring the original lifetime"] = "",
) -> dict:
    """Split a reused stack local at an assignment in fresh Hex-Rays pseudocode.

    Returns the original and new local IDs and the assignment before and after the
    split. Use the IDs with set_type or rename. A repeated split is idempotent.
    Use first_store with new_type for a field-wise lifetime or exact aggregate copy beginning at byte zero. Two adjacent independent stores may write the tail first if they cover the entire slot in one basic block and both bind to the new local on readback. Check the returned original ID because a previously unedited definition can move. Use argument_home for stack arguments and verified Win64 register home spills, or constructor for a first-argument by-reference call. Preview counts a direct return of the local as a read.
    Use out_argument at a reviewed call that initializes the entire slot via &local. Pass new_type matching the writable parameter pointee. Check argument_index (zero-based) in preview.
    When a single split fails, preview with original_at pointing to the other
    assignment of the same unedited local. Use the returned IDs for both lifetimes.
    An unconfirmed split and a preview restore all prior local settings.
    """
    if original_at and boundary != "assignment":
        raise IDAError("original_at requires the assignment boundary")
    if boundary in ("constructor", "argument_home", "first_store", "out_argument"):
        from .api_workflow import _split_storage

        return _split_storage(addr, local, at, preview, boundary, new_type)
    if new_type:
        raise IDAError("Use new_type with constructor, out_argument, argument_home or first_store")
    if boundary != "assignment":
        raise IDAError("Expected assignment, constructor, out_argument, argument_home or first_store")
    if use_offset < 0 or not 1 <= use_limit <= 200:
        raise IDAError("Expected use_offset >= 0 and use_limit in 1..200")
    cf = decompile_checked(parse_address(addr), fresh=True)
    cf.get_pseudocode()
    ea, site = cf.entry_ea, parse_address(at)
    func = ida_funcs.get_func(ea)
    if not func or not compat.function_contains(func, site) or not ida_bytes.is_code(ida_bytes.get_flags(site)):
        raise IDAError("Expected an instruction head in the selected function")
    locations = {local_id(ea, v): v for v in cf.get_lvars()}
    var = locations.get(local)
    if var is None or not var.is_stk_var():
        raise IDAError("Select a current stack local_id from list_locals")
    assigned, before = _assigned_stack_local(cf, site)
    if assigned.location.compare(var.location) != 0:
        raise IDAError("The assignment writes a different stack local")
    anchor = None
    if original_at:
        anchor = parse_address(original_at)
        if anchor == site or not compat.function_contains(func, anchor) or not ida_bytes.is_code(ida_bytes.get_flags(anchor)):
            raise IDAError("original_at must be a distinct instruction head in this function")
        first, _ = _assigned_stack_local(cf, anchor)
        if local_id(ea, first) != local:
            raise IDAError("original_at must write the selected stack local")
    usage = {"uses_before": _stack_use_page(cf, var.location, use_offset, use_limit)} if preview else {}
    if assigned.is_split_var() and assigned.defea == site:
        if anchor is not None and (not var.is_split_var() or var.defea != anchor):
            raise IDAError("The new lifetime already exists without the requested original_at")
        if preview:
            usage["uses_after"] = usage["uses_before"]
        return {"ok": True, "already_split": True, "at": hex(site),
                "original": _local_row(ea, var), "new": _local_row(ea, assigned),
                "assignment": before, **usage}
    if local_id(ea, assigned) != local or var.defea == site:
        raise IDAError("The assignment must start a new lifetime of the selected local")

    previous = ida_hexrays.lvar_uservec_t()
    ida_hexrays.restore_user_lvar_settings(previous, ea)
    entry = ida_hexrays.lvar_saved_info_t()
    if anchor is not None and (var.is_arg_var or var.is_split_var() or var.has_user_name or var.has_user_type
                               or any(v.ll.location.compare(var.location) == 0 and v.ll.defea == var.defea
                                      for v in previous.lvvec)):
        raise IDAError("original_at requires an unedited stack local")
    entry.ll = ida_hexrays.lvar_locator_t(var.location, site)
    entry.set_split_lvar()
    keep = False
    try:
        if anchor is not None:
            start = ida_hexrays.lvar_saved_info_t()
            start.ll = ida_hexrays.lvar_locator_t(var.location, anchor)
            start.set_split_lvar()
            if not ida_hexrays.modify_user_lvar_info(ea, ida_hexrays.MLI_SET_FLAGS, start):
                raise IDAError("Hex-Rays rejected the original lifetime")
        if not ida_hexrays.modify_user_lvar_info(ea, ida_hexrays.MLI_SET_FLAGS, entry):
            raise IDAError("Hex-Rays rejected the split")
        ida_hexrays.mark_cfunc_dirty(ea)
        fresh = decompile_checked(ea, fresh=True)
        fresh.get_pseudocode()
        new, after = _assigned_stack_local(fresh, site)
        original = next((v for v in fresh.get_lvars() if local_id(ea, v) == local), None)
        if anchor is not None:
            original, _ = _assigned_stack_local(fresh, anchor)
            prior = {key for key, v in locations.items() if v.location.compare(var.location) == 0}
            current = {local_id(ea, v) for v in fresh.get_lvars() if v.location.compare(var.location) == 0}
            expected = (prior - {local}) | {local_id(ea, original), local_id(ea, new)}
            if (not original.is_split_var() or original.defea != anchor or original.location.compare(var.location)
                    or len(current) != len(prior) + 1 or current != expected):
                raise IDAError("Fresh pseudocode did not confirm both requested stack lifetimes")
        if (original is None or not new.is_split_var() or new.defea != site
                or new.location.compare(entry.ll.location) != 0 or local_id(ea, new) in locations):
            raise IDAError("Fresh pseudocode did not confirm two distinct stack lifetimes")
        result = {"ok": True, "preview": preview, "at": hex(site), "before": before,
                  "assignment": after, "original": _local_row(ea, original), "new": _local_row(ea, new)}
        if preview:
            result.update(usage, uses_after=_stack_use_page(fresh, new.location, use_offset, use_limit))
        keep = not preview
        return result
    finally:
        if not keep:
            ida_hexrays.save_user_lvar_settings(ea, previous)
            ida_hexrays.mark_cfunc_dirty(ea)


def _is_local_edit(edit):
    selectors = {"variable", "local_id", "position", "register", "stack_offset", "definition"}
    return edit.get("kind") == "local" or (not edit.get("kind") and bool(selectors.intersection(edit))
                                          and not {"signature", "field"}.intersection(edit))


def _independent_locals(ea, cf):
    """Exclude aliases, split bindings and parameters, including unselected neighbours."""
    slots, independent = [], {}
    for v in cf.get_lvars():
        if not (v.is_stk_var() or v.is_reg1()) or v.width <= 0:
            return {}
        stack = v.is_stk_var()
        start = v.get_stkoff() if stack else v.get_reg1()
        slots.append((stack, start, start + v.width, v))
    slots.sort(key=lambda slot: slot[:2])
    furthest = {}
    for i, (stack, start, end, v) in enumerate(slots):
        prev = furthest.get(stack, start)
        furthest[stack] = max(prev, end)
        if prev > start or v.is_arg_var or v.is_split_var():
            continue
        if i + 1 == len(slots) or slots[i + 1][:2] >= (stack, end):
            independent[local_id(ea, v)] = v
    return independent


def _register_batch_slots(ea, cf, keys):
    """Bind reused registers and independent stack slots against one stable map."""
    slots, bindings = {}, {}
    independent = None
    has_register = False
    for v in cf.get_lvars():
        if not (v.is_stk_var() or v.is_reg1()) or v.width <= 0:
            return {}, None
        key = local_id(ea, v)
        if key in bindings:
            return {}, None
        selected = key in keys
        if selected:
            if v.is_arg_var or v.is_split_var() or v.defea == idaapi.BADADDR:
                return {}, None
            if v.is_stk_var():
                # Recompute after the edit too. Never accept overlapping stack lifetimes.
                if independent is None:
                    independent = _independent_locals(ea, cf)
                if key not in independent:
                    return {}, None
            else:
                has_register = True
            slots[key] = v
        bindings[key] = (v.width, v.name, v.is_arg_var, v.is_split_var(),
                         None if selected or not v.has_user_type else str(v.type()), bool(v.has_user_name))
    return (slots, bindings) if has_register else ({}, None)


def _overlap_ids(ea, cf):
    return {local_id(ea, v) for v in cf.get_lvars() if v.is_overlapped_var}


def _verify_overlaps(ea, cf, previous):
    added = _overlap_ids(ea, cf) - previous
    if added:
        raise ValueError(f"Local type edit introduced overlapping locals at {min(added)}")


def _local_plan(edits):
    """Bind eligible edits against one fresh cfunc per function. No IDB writes here."""
    if len(edits) < 2 or not all(map(_is_local_edit, edits)) or any("stack_tail_gap" in e for e in edits):
        return None
    try:
        groups = {}
        for i, edit in enumerate(edits):
            ea = idaapi.get_func(parse_address(edit["addr"])).start_ea
            groups.setdefault(ea, []).append(i)
        if len(groups) > 1 and (len(groups) == len(edits) or not all(e.get("local_id") for e in edits)):
            return None
        plans = []
        for ea, indices in groups.items():
            plan = _plan_function_locals(ea, [edits[i] for i in indices])
            if plan is None:
                return None
            plans.append((indices, plan))
        return plans
    except (CancelledError, IDASyncError):
        raise
    except (ValueError, KeyError, TypeError, AttributeError, RuntimeError, IDAError):
        return None


def _saved_local_index(previous):
    # Keep the owning user vector alive in the caller. A definition can
    # cover several storage locations, so compare full locators in its bucket.
    by_definition = {}
    for entry in previous.lvvec:
        locator = entry.ll
        by_definition.setdefault(locator.defea, []).append(locator)
    return by_definition


def _plan_function_locals(ea, edits):
    check_type_budget(ea)
    cf = decompile_checked(ea, fresh=True)
    cf.get_pseudocode()
    slots = _independent_locals(ea, cf)
    bindings = None
    keys = {e.get("local_id") for e in edits}
    if all(keys) and len(keys) == len(edits) and not keys.issubset(slots):
        slots, bindings = _register_batch_slots(ea, cf, keys)
        if slots.keys() != keys:
            return None
        # Retyping can change generated names. Without a caller type guard
        # only batch explicitly named registers, verified again after saving.
        for edit in edits:
            if "expected_type" not in edit:
                var = slots[edit["local_id"]]
                if not var.has_user_name or not var.name:
                    return None
    previous = ida_hexrays.lvar_uservec_t()
    ida_hexrays.restore_user_lvar_settings(previous, ea)
    by_definition = _saved_local_index(previous)
    plan = {}
    for edit in edits:
        check_type_budget()
        var = _resolve_local(ea, cf, edit, slots)
        key = local_id(ea, var)
        if key not in slots or key in plan:
            return None
        tif = _requested_local_type(edit, var)
        if tif.get_size() != var.width:
            return None
        saved = ida_hexrays.lvar_saved_info_t()
        saved.ll = ida_hexrays.lvar_locator_t(var.location, var.defea)
        saved.type = tif
        prior = by_definition.get(var.defea, ())
        if len(prior) > 1 and sum(loc.compare(saved.ll) == 0 for loc in prior) > 1:
            return None
        plan[key] = (var.name, saved)
    return ea, plan, bindings, _overlap_ids(ea, cf)


def _binding_change_reason(before, after):
    """Report one deterministic mismatch without duplicating whole maps in each row."""
    if after is None:
        return "ambiguous or unsupported location"
    for key, old in before.items():
        new = after.get(key)
        if new is None:
            return f"missing {key}"
        if old != new:
            fields = ("width", "name", "argument", "split", "explicit type", "explicit name")
            changes = [field for field, a, b in zip(fields, old, new) if a != b]
            detail = ", ".join(changes)
            if changes in (["name"], ["name", "explicit name"]):
                detail += f" {old[1][:48]!r} -> {new[1][:48]!r}"
            if changes == ["name"] and len(old) == 6 and not old[5]:
                detail += ". Generated name drift. Verify this local ID and assign an explicit name before retrying"
            return f"{key} changed {detail}"
    added = next((key for key in after if key not in before), None)
    return f"added {added}" if added is not None else "selected slots changed"


def _apply_local_plan(edits, batch, rows):
    # Preserve request order for progress, failure indexes and timeout reporting.
    writes = [None] * len(edits)
    for indices, (ea, plan, _, _) in batch:
        for i, (_, saved) in zip(indices, plan.values()):
            writes[i] = (ea, saved)
    for i, (ea, saved) in enumerate(writes):
        operation_progress(ea, phase="edit", edit_index=i, edits_total=len(edits))
        check_type_budget()
        rows.append(dict(edit=edits[i], ok=False, local_batch=True))
        if not ida_hexrays.modify_user_lvar_info(ea, ida_hexrays.MLI_TYPE, saved):
            rows[i]["error"] = f"Could not save local type at edit {i}"
            raise ValueError(rows[i]["error"])
    for indices, function_plan in batch:
        _verify_function_locals(indices, function_plan, rows)


def _verify_function_locals(indices, function_plan, rows):
    ea, plan, bindings, overlaps = function_plan
    ida_hexrays.mark_cfunc_dirty(ea)
    check_type_budget(ea)
    fresh = decompile_checked(ea, fresh=True)
    fresh.get_pseudocode()
    _verify_overlaps(ea, fresh, overlaps)
    if bindings is None:
        slots = _independent_locals(ea, fresh)
    else:
        slots, current = _register_batch_slots(ea, fresh, plan)
        if current != bindings or slots.keys() != plan.keys():
            reason = _binding_change_reason(bindings, current)
            raise ValueError(f"Register bindings changed during batch ({reason}). Refresh list_locals")
    for i, (key, (name, saved)) in zip(indices, plan.items()):
        check_type_budget()
        v = slots.get(key)
        if (v is None or v.defea != saved.ll.defea or v.location.compare(saved.ll.location) != 0
                or v.width != saved.type.get_size() or not v.has_user_type or not v.type().equals_to(saved.type)):
            rows[i]["error"] = f"Fresh pseudocode did not confirm {saved.type} for {name} ({key})"
            raise ValueError(rows[i]["error"])
        rows[i].update(ok=True, error=None, local_id=key, type=str(v.type()), name_before=name, name_after=v.name)


class _LocalTypeMismatch(ValueError):
    def __init__(self, ea, var, stage, *, stale_name=False):
        super().__init__("Current local name differs from variable. Verify the binding before retrying"
                         if stale_name else "Current local type differs from expected_type. Refresh list_locals")
        self.details = dict(local_id=local_id(ea, var), observed_type=str(var.type()), observed_at=stage)
        if stale_name:
            self.details["observed_name"] = var.name


def _resolve_local(ea, cf, edit, slots=None, *, stage="apply"):
    key = edit.get("local_id")
    name = edit.get("variable")
    selectors = {k:edit[k] for k in ("register","stack_offset","position","definition") if k in edit}
    matches = []
    candidates = cf.get_lvars() if slots is None or not key or selectors else ([slots[key]] if key in slots else [])
    for pos,v in enumerate(candidates):
        if not (key or name or selectors) or (key and local_id(ea,v)!=key) or (name and v.name!=name):
            continue
        if selectors:
            current=dict(_local_row(ea,v),position=pos)
            if any(current.get(k)!=value for k,value in selectors.items()):
                continue
        matches.append(v)
    if len(matches) != 1:
        # A preceding frame edit can renumber generated names. Diagnose only
        # an unambiguous ID, never retry the write with fewer selectors.
        if not matches and key and name and not selectors:
            by_id = [v for v in candidates if local_id(ea, v) == key]
            if len(by_id) == 1 and by_id[0].name != name:
                raise _LocalTypeMismatch(ea, by_id[0], stage, stale_name=True)
        raise ValueError("Expected one current local; refresh list_locals and select its local_id")
    if "expected_type" in edit and str(matches[0].type()) != edit["expected_type"]:
        raise _LocalTypeMismatch(ea, matches[0], stage)
    return matches[0]


def _requested_local_type(edit, var):
    tif = ida_typeinf.tinfo_t()
    if not tif.get_named_type(None, edit["ty"]):
        array = re.fullmatch(r"([\w:]+)\s*\[([1-9]\d*)\]", edit["ty"])
        element = ida_typeinf.tinfo_t()
        if array and element.get_named_type(None, array[1]):
            if not tif.create_array(element, int(array[2])):
                raise ValueError("Cannot create requested local array type")
        else:
            tif = compat.SDK.type_info(edit["ty"])
    if not var.accepts_type(tif):
        raise ValueError("Hex-Rays cannot apply the requested type to this local")
    return tif


def _set_local_type(ea, edit, *, guard_frame=False, protected=False, baseline=None, verified=None):
    # Only the immediately preceding successful edit in this call can supply
    # its fresh post-write tree. Consume it before resolving any selectors.
    cf = verified.pop(ea, None) if verified is not None else None
    if verified is not None:
        verified.clear()
    if cf is None:
        cf = decompile_checked(ea, fresh=True)
        cf.get_pseudocode()
    if baseline is None:
        var = _resolve_local(ea, cf, edit)
        tif = _requested_local_type(edit, var)
    else:
        # The original expected_type was checked before the first local write.
        # Only accept inference of the exact requested type at the same slot.
        var = _resolve_local(ea, cf, {"local_id": edit["local_id"]})
        tif = _requested_local_type(edit, var)
        locator, width = baseline
        if (var.defea != locator.defea or var.location.compare(locator.location) != 0
                or var.width != width or var.is_arg_var or var.is_split_var()):
            raise ValueError("Local binding changed during type edits. Refresh list_locals")
        if str(var.type()) != edit["expected_type"] and not (
                width == tif.get_size() and var.type().equals_to(tif) and str(var.type()) == str(tif)):
            raise _LocalTypeMismatch(ea, var, "apply")
    if guard_frame and var.is_stk_var():
        from .api_formats import _undoable
        result = {}

        def checked():
            result.update(_apply_local_type(ea, edit, cf, var, tif, resize_allowed=True))

        state = _undoable({}, checked)
        if not state["applied"]:
            return dict(edit=edit, ok=False, error=state["reason"], rolled_back=state["rolled_back"])
        return dict(result, undo_token=state["undo_token"])
    return _apply_local_type(ea, edit, cf, var, tif, resize_allowed=protected, verified=verified)


def _apply_local_type(ea, edit, cf, var, tif, *, resize_allowed, verified=None):
    overlaps = _overlap_ids(ea, cf)
    name_before = var.name
    register_width = var.width if var.is_reg1() or var.is_reg2() else None
    saved = ida_hexrays.lvar_saved_info_t()
    saved.ll = ida_hexrays.lvar_locator_t(var.location, var.defea)
    saved.type = tif
    single_slot = (var.is_stk_var() and not var.is_arg_var and not var.is_split_var()
                   and sum(v.location.compare(var.location) == 0 for v in cf.get_lvars()) == 1)
    resize = None
    padding = None
    frame_widths = None
    if resize_allowed and single_slot and 0 < tif.get_size() < var.width:
        func = ida_funcs.get_func(ea)
        off = var.get_stkoff() - cf.get_stkoff_delta()
        frame = ida_typeinf.tinfo_t()
        if 0 <= off and off + var.width <= func.frsize and ida_frame.get_func_frame(frame, func):
            frame_widths = {m.size for m in frame.iter_udt() if m.offset == off * 8}
        if (frame_widths and var.width * 8 in frame_widths
                and not any(v.is_stk_var() and v.get_stkoff() != var.get_stkoff()
                            and v.get_stkoff() < var.get_stkoff() + var.width
                            and v.get_stkoff() + v.width > var.get_stkoff() for v in cf.get_lvars())):
            resize = off
            next_member = min((m.offset // 8 for m in frame.iter_udt() if m.offset > off * 8),
                              default=func.frsize)
            # Do not reserve space occupied by another live binding.
            fence = min([next_member, func.frsize] + [
                v.get_stkoff() - cf.get_stkoff_delta() for v in cf.get_lvars()
                if v.is_stk_var() and v.get_stkoff() > var.get_stkoff()])
    narrow_bytes = "stack_tail_gap" in edit

    def byte_array(typ):
        return (typ.is_array() and typ.get_array_element().is_integral()
                and typ.get_array_element().get_size() == 1)

    if narrow_bytes:
        gap_size = edit["stack_tail_gap"]
        if type(gap_size) is not int or gap_size <= 0:
            raise ValueError("stack_tail_gap requires a positive integer byte count")
        if edit.get("expected_type") != str(var.type()) or not byte_array(tif) or not byte_array(var.type()):
            raise ValueError("stack_tail_gap requires expected_type and two byte array types")
        if var.width - tif.get_size() != gap_size:
            raise ValueError(f"stack_tail_gap={gap_size} does not match the size change "
                             f"from {var.width} to {tif.get_size()} bytes")
        if frame_widths is not None and var.width * 8 not in frame_widths:
            def describe_width(bits):
                if bits % 8:
                    return f"{bits} bits"
                return "1 byte" if bits == 8 else f"{bits // 8} bytes"

            observed = ", ".join(map(describe_width, sorted(frame_widths))) or "no member"
            raise ValueError(f"stack_tail_gap requires a matching frame member at {off:#x}. "
                             f"Hex-Rays local spans {var.width} bytes. Frame reports {observed}")
        if (resize is None or resize + var.width > fence
                or not any(m.offset == resize * 8 and byte_array(m.type) and m.size == var.width * 8
                           for m in frame.iter_udt())):
            raise ValueError("stack_tail_gap requires an isolated stack byte array with no overlapping locals")
        for site in idautils.FuncItems(ea):
            flags = ida_bytes.get_flags(site)
            ins = ida_ua.insn_t()
            if not ida_ua.decode_insn(ins, site):
                raise ValueError(f"Cannot inspect frame references at {site:#x}")
            for op in ins.ops:
                if op.type == ida_ua.o_void:
                    break
                if op.type != ida_ua.o_displ or not ida_bytes.is_stkvar(flags, op.n):
                    continue
                pos = ida_frame.calc_stkvar_struc_offset(func, ins, op.n)
                span = max(1, ida_ua.get_dtype_size(op.dtype))
                if pos < resize + var.width and pos + span > resize + tif.get_size():
                    # An indexed displacement can point just before a neighboring
                    # array. Show the encoded base, never infer a runtime bound.
                    end = resize + var.width
                    neighbor = next((m.name for m in frame.iter_udt()
                                     if m.offset == end * 8 and not m.is_gap()), None)
                    relative = f" ({neighbor[:80]}-{end - pos:#x})" if neighbor else ""
                    aliases = {v.name for v in cf.get_lvars() if v.is_stk_var() and v.name
                               and v.get_stkoff() - cf.get_stkoff_delta() == end}
                    if len(aliases) == 1 and neighbor not in aliases:
                        relative += f" (pseudocode: {aliases.pop()[:80]}-{end - pos:#x})"
                    operand = (idc.print_operand(site, op.n) or "")[:160]
                    raise ValueError(
                        f"Frame reference at {site:#x} overlaps the requested gap "
                        f"[{resize + tif.get_size():#x}, {end:#x}). "
                        f"Frame offset {pos:#x}{relative} before indexing, "
                        f"operand {op.n}: {operand}. Verify any index against the adjacent locals."
                    )
    previous = ida_hexrays.lvar_uservec_t()
    ida_hexrays.restore_user_lvar_settings(previous, ea)
    try:
        if not ida_hexrays.modify_user_lvar_info(ea, ida_hexrays.MLI_TYPE, saved):
            raise ValueError("Could not save local type")
        if sum(s.ll.compare(saved.ll) == 0 for s in previous.lvvec) > 1:
            updated = ida_hexrays.lvar_uservec_t()
            ida_hexrays.restore_user_lvar_settings(updated, ea)
            for entry in updated.lvvec:
                if entry.ll.compare(saved.ll) == 0 and not entry.type.empty():
                    entry.type = tif
            ida_hexrays.save_user_lvar_settings(ea, updated)
        ida_hexrays.mark_cfunc_dirty(ea)
        fresh = decompile_checked(ea, fresh=True)
        fresh.get_pseudocode()
        candidates = [v for v in fresh.get_lvars() if v.location.compare(saved.ll.location) == 0]
        current = [v for v in candidates if v.defea == saved.ll.defea]
        if (not current and single_slot and len(candidates) == 1 and not candidates[0].is_arg_var
                and not candidates[0].is_split_var()):
            current = candidates
        physical = None
        if resize is not None and ida_frame.get_func_frame(frame, func):
            physical = next((ida_typeinf.tinfo_t(m.type) for m in frame.iter_udt()
                             if m.offset == resize * 8), None)
        if (physical and len(candidates) == len(current) == 1
                and physical.get_size() > tif.get_size()
                and ((narrow_bytes and byte_array(physical) and physical.get_size() == var.width)
                     or (not tif.is_array() and physical.is_array() and physical.get_array_element().equals_to(tif))
                     or (physical.get_size() == var.width and physical.is_integral() and tif.is_integral()))
                and resize + physical.get_size() <= fence):
            # IDA can infer an array across an alignment hole even after a
            # scalar override. Represent only the inferred tail as a genuine
            # gap, never as another named local or an overlapping member.
            start = resize + tif.get_size()
            length = physical.get_size() - tif.get_size()
            if not ida_frame.set_frame_member_type(func, resize, tif, None, ida_typeinf.ETF_NO_ARRAY):
                raise ValueError(f"Cannot narrow frame member at {resize:#x}")
            if not ida_frame.get_func_frame(frame, func):
                raise ValueError("Cannot read narrowed frame")
            gap = ida_typeinf.udm_t()
            gap.offset, gap.size = start * 8, length * 8
            gap.name = f"gap_{start:X}"
            gap.type = compat.SDK.type_info(f"_BYTE[{length}]")
            gap.tafld_bits = ida_typeinf.TAFLD_GAP
            if frame.add_udm(gap, ida_typeinf.ETF_NO_ARRAY) != ida_typeinf.TERR_OK:
                raise ValueError(f"Could not mark alignment gap at {start:#x}")
            padding = dict(offset=start, size=length)
            ida_hexrays.mark_cfunc_dirty(ea)
            fresh = decompile_checked(ea, fresh=True)
            fresh.get_pseudocode()
            candidates = [v for v in fresh.get_lvars() if v.location.compare(saved.ll.location) == 0]
            current = candidates if len(candidates) == 1 and not candidates[0].is_arg_var else []
        if narrow_bytes and (not padding or padding["size"] != gap_size):
            raise ValueError("The exact requested stack gap could not be verified")
        # Hex-Rays can move the definition to the first partial store.
        # Keep the original binding and confirm both stores form one record.
        if (resize_allowed and single_slot and len(current) == 1
                and current[0].defea != saved.ll.defea and not current[0].has_user_type
                and current[0].width == tif.get_size() and tif.is_udt()):
            saved.ll = ida_hexrays.lvar_locator_t(current[0].location, current[0].defea)
            if not ida_hexrays.modify_user_lvar_info(ea, ida_hexrays.MLI_TYPE, saved):
                raise ValueError("Could not save the type at the updated stack location")
            ida_hexrays.mark_cfunc_dirty(ea)
            fresh = decompile_checked(ea, fresh=True)
            fresh.get_pseudocode()
            candidates = [v for v in fresh.get_lvars() if v.location.compare(saved.ll.location) == 0]
            current = candidates if len(candidates) == 1 and not candidates[0].is_arg_var else []
        _verify_overlaps(ea, fresh, overlaps)
        if len(current) != 1 or not current[0].has_user_type or not current[0].type().equals_to(tif):
            observed = ", ".join(
                f"{v.name}: {v.type()} ({v.type().get_size()} bytes, user type={bool(v.has_user_type)})"
                f" at {local_id(ea, v)}" for v in candidates
            ) or "no local at the saved location"
            raise ValueError(f"Fresh pseudocode did not confirm the requested local type for {name_before}. "
                             f"Requested {tif} ({tif.get_size()} bytes). Observed {observed}.")
        if resize is not None:
            if not ida_frame.get_func_frame(frame, func):
                raise ValueError(f"Cannot verify frame member at {resize:#x}")
            member = next((m for m in frame.iter_udt() if m.offset == resize * 8), None)
            if member is None or member.size != tif.get_size() * 8 or not member.type.equals_to(tif):
                reason = f"Frame member at {resize:#x} did not retain {tif} ({tif.get_size()} bytes)."
                if member is not None:
                    reason += f" Observed {member.type} ({member.size // 8} bytes)."
                    if (not narrow_bytes and byte_array(tif) and byte_array(var.type())
                            and byte_array(member.type) and member.size == var.width * 8
                            and resize + var.width <= fence):
                        reason += (f" Only if indexed accesses and calls leave the tail unused, try preview=true"
                                   f" with expected_type={str(var.type())!r} and stack_tail_gap={var.width - tif.get_size()}.")
                raise ValueError(reason)
            if padding and not any(m.offset == start * 8 and m.size == length * 8 and m.is_gap()
                                   for m in frame.iter_udt()):
                raise ValueError(f"Frame gap at {start:#x} was lost")
        key, name, actual_type = local_id(ea, current[0]), current[0].name, str(current[0].type())
        width_change = {}
        if register_width is not None and current[0].width != register_width:
            width_change = {"register_width_before": register_width, "register_width_after": current[0].width}
        observed = {}
        reusable = verified is not None and not current[0].is_arg_var
        sync = _sync_arguments(fresh, current, observed=observed)
        if reusable and not sync:
            verified[ea] = fresh
        return {"edit": edit, **({"frame_gap": padding} if padding else {}), "ok": True, "error": None, "type": actual_type,
                "local_id": key, "name_before": name_before,
                "name_after": observed.get(key, name), **width_change, **sync}
    except BaseException:
        ida_hexrays.save_user_lvar_settings(ea, previous)
        ida_hexrays.mark_cfunc_dirty(ea)
        raise


def _shared_call_site(func, jump):
    if (ida_ida.inf_get_procname() != "metapc" or jump.get_canon_mnem() != "jmp"
            or jump.ops[0].type != ida_ua.o_near):
        return None
    pc = jump.ops[0].addr
    insn = ida_ua.insn_t()
    while compat.function_contains(func, pc) and ida_bytes.is_code(ida_bytes.get_flags(pc)):
        size = ida_ua.decode_insn(insn, pc)
        if not size:
            return None
        if ida_idp.is_call_insn(insn):
            if insn.ops[0].type not in (ida_ua.o_near, ida_ua.o_mem):
                return None
            target = insn.ops[0].addr
            cf = decompile_checked(func.start_ea, fresh=True)
            cf.get_pseudocode()
            sites = {item.ea for item in cf.treeitems
                     if item.ea in (jump.ea, pc) and item.op == ida_hexrays.cot_call
                     and item.cexpr.x.op == ida_hexrays.cot_obj and item.cexpr.x.obj_ea == target}
            return pc if sites == {jump.ea, pc} else None
        if ida_idp.is_basic_block_end(insn, True):
            return None
        pc += size
    return None


def _callsite_edit(edit):
    if edit.get("clear") and edit.get("ty"):
        raise ValueError("Pass clear=true without ty")
    if not edit.get("clear") and not edit.get("ty"):
        raise ValueError("kind=callsite requires ty with a function pointer typedef or declaration. "
                         "Use signature for function entry edits.")
    ea = parse_address(edit["addr"])
    func = ida_funcs.get_func(ea)
    insn = ida_ua.insn_t()
    if not (func and ida_bytes.is_code(ida_bytes.get_flags(ea))
            and ida_ua.decode_insn(insn, ea) and insn.ops[1].type == ida_ua.o_void):
        raise ValueError("Expected a single-operand call or indirect tail jump")
    if not ida_idp.is_call_insn(insn) and not (
        ida_idp.is_indirect_jump_insn(insn) and insn.get_canon_feature() & ida_idp.CF_STOP
        and not ida_nalt.get_switch_info(ea)
    ):
        site = _shared_call_site(func, insn)
        if site is not None:
            raise ValueError(f"Pseudocode call at {ea:#x} is rendered on a jump. "
                             f"Use the shared machine call at {site:#x}; its type applies to both paths.")
        raise ValueError("Expected a call or unconditional indirect tail jump")
    pointer = None if edit.get("clear") else get_type_by_name(edit["ty"])
    if pointer is not None and not pointer.is_funcptr():
        raise ValueError("Expected a function pointer type for the call operand")
    old = ida_typeinf.tinfo_t()
    previous = old if ida_nalt.get_op_tinfo(old, ea, 0) else None
    stack_delta = None
    if (ida_ida.inf_get_procname() == "metapc" and ida_ida.inf_is_32bit_exactly()
            and ida_idp.is_call_insn(insn)):
        # IDA records the change at the end of the instruction. A tail jump
        # has no returning call here and its successor can be unrelated code.
        stack_delta = ida_frame.get_sp_delta(func, ea + insn.size)
    return ea, func.start_ea, pointer, previous, stack_delta


def _discarded_scalar_return(cf, call, requested):
    # Hex-Rays can type a standalone call as void after discarding its result.
    # Compare the complete function signature again with only that field erased.
    effective = call.a.functype
    if not effective.get_rettype().is_void() or requested.is_user_cc():
        return False
    ret = requested.get_rettype()
    if not (ret.is_integral() or ret.is_enum() or ret.is_ptr()):
        return False
    parent = cf.body.find_parent_of(call)
    if parent is None or parent.op != ida_hexrays.cit_expr:
        return False
    details = ida_typeinf.func_type_data_t()
    if not requested.get_func_details(details):
        return False
    details.rettype = ida_typeinf.tinfo_t(ida_typeinf.BTF_VOID)
    discarded = ida_typeinf.tinfo_t()
    return discarded.create_func(details) and discarded.equals_to(effective)


def _callsite_count_mismatch(requested, count, verify_fixed):
    if not requested.is_vararg_cc():
        return verify_fixed and count != requested.get_nargs()
    params = ida_typeinf.func_type_data_t()
    return not requested.get_func_details(params) or count < compat.variadic_minimum(params)


def _calls_by_site(cf, selected):
    """Keep every rendering of each requested instruction, including duplicate branches."""
    by_site = {}
    for item in cf.treeitems:
        if item.op == ida_hexrays.cot_call and item.ea in selected:
            by_site.setdefault(item.ea, []).append(item.cexpr)
    return by_site


def _set_callsite_group(edits):
    if not edits or any(e.get("kind") != "callsite" for e in edits):
        raise ValueError("An atomic call-site group requires only kind=callsite edits")
    specs, issues, first = [], {}, {}
    for index, edit in enumerate(edits):
        try:
            spec = _callsite_edit(edit)
        except (ValueError, IDAError) as exc:
            issues[index] = str(exc)
            continue
        ea = spec[0]
        if ea in first:
            issues[first[ea]] = issues[index] = f"Duplicate call site in group at {ea:#x}"
        first[ea] = index
        specs.append(spec)
    if issues:
        return [dict(edit=edit, addr=edit.get("addr"), ok=False, applied=False,
                     status="invalid" if i in issues else "skipped",
                     **({"error": issues[i]} if i in issues else {"blocked_by": sorted(issues)}))
                for i, edit in enumerate(edits)]
    previews = {bool(e.get("preview")) for e in edits}
    if len(previews) != 1:
        raise ValueError("Set the same preview value on every call-site edit")
    changed = []
    verified = False
    results = []
    try:
        for ea, entry, pointer, previous, _ in specs:
            # Even a failed SDK call may have modified its operand.
            changed.append((ea, entry, previous))
            if pointer is None:
                if previous is not None:
                    ida_nalt.del_op_tinfo(ea, 0)
            elif not ida_nalt.set_op_tinfo(ea, 0, pointer):
                raise ValueError(f"IDA rejected the operand type at {ea:#x}")
        trees = {}
        for edit, (ea, entry, pointer, _, stack_delta) in zip(edits, specs):
            if entry not in trees:
                ida_hexrays.mark_cfunc_dirty(entry)
                cf = decompile_checked(entry, fresh=True)
                cf.get_pseudocode()
                trees[entry] = cf, _calls_by_site(cf, first)
            cf, by_site = trees[entry]
            calls = by_site.get(ea, ())
            # A direct callee expression can retain the shared entry prototype.
            # The argument list carries the signature used at this call site.
            stored = ida_typeinf.tinfo_t()
            saved = ida_nalt.get_op_tinfo(stored, ea, 0)
            if pointer is None:
                if saved:
                    raise ValueError(f"Operand override still present at {ea:#x}")
                results.append(dict(edit=edit, ok=True, addr=hex(ea), applied=not edit.get("preview"),
                                    cleared=True, effective=[str(c.a.functype) for c in calls]))
                continue
            requested = pointer.get_pointed_object()
            # One machine instruction may be rendered in several equivalent
            # branches. Check every effective signature before collapsing them.
            if (len(calls) > 1 and not edit.get("verify_narrow")
                    and all(c.a.functype.equals_to(requested) for c in calls)
                    and len({(c.dstr(), c.a.size(), str(c.type)) for c in calls}) == 1):
                calls = calls[:1]
            exact = len(calls) == 1 and calls[0].a.functype.equals_to(requested)
            discarded = len(calls) == 1 and not exact and _discarded_scalar_return(cf, calls[0], requested)
            wrong_count = len(calls) == 1 and _callsite_count_mismatch(
                requested, calls[0].a.size(), bool(edit.get("verify_arity"))
            )
            if not saved or not stored.equals_to(pointer) or not (exact or discarded) or wrong_count:
                details = [f"Requested {requested}"]
                if wrong_count:
                    details.append(f"Unexpected argument count {calls[0].a.size()}")
                if not saved or not stored.equals_to(pointer):
                    details.append(f"Stored {stored}" if saved else "No stored operand type")
                if len(calls) == 1:
                    details.append(f"Effective {calls[0].a.functype}")
                else:
                    details.append(f"Found {len(calls)} matching ctree calls")
                raise ValueError(
                    f"Fresh pseudocode did not confirm the requested call operand type at {ea:#x}. "
                    + ". ".join(details)
                )
            results.append({"edit": edit, "ok": True, "addr": hex(ea), "type": str(pointer),
                            "applied": not edit.get("preview"), "argument_count": calls[0].a.size(),
                            "expression": calls[0].dstr()})
            if edit.get("verify_narrow"):
                from .recovery_extended import call_analysis
                wide = {r["index"] for r in call_analysis(cf,calls[0]).get("stack_slots",[])}
                for i in edit["verify_narrow"]:
                    if i>=len(calls[0].a) or i in wide or calls[0].a[i].type.get_size()!=requested.get_nth_arg(i).get_size():
                        raise ValueError(f"Wide stack read remains at {ea:#x} argument {i}")
            for index, argument in enumerate(calls[0].a):
                if index >= requested.get_nargs():
                    break
                parameter = requested.get_nth_arg(index)
                if parameter.equals_to(argument.type):
                    continue
                if parameter.is_enum():
                    key = "enum_argument_mismatches"
                elif parameter.is_ptr():
                    key = "pointer_argument_mismatches"
                else:
                    continue
                results[-1].setdefault(key, []).append({
                    "index": index, "parameter_type": str(parameter), "expression_type": str(argument.type)
                })
            result_type = requested.get_rettype()
            if discarded:
                results[-1]["discarded_return_type"] = str(result_type)
            elif result_type.is_ptr() and not result_type.equals_to(calls[0].type):
                # A verified operand prototype need not change the type of the
                # expression consumed by the caller, even on a fresh ctree.
                results[-1]["pointer_return_mismatch"] = {
                    "prototype_type": str(result_type), "expression_type": str(calls[0].type)
                }
            if edit.get("preview") and stack_delta is not None:
                results[-1]["ida_sp_delta"] = stack_delta
        verified = not previews.pop()
        return results
    except Exception as exc:
        results = []
        failed_ea = ea
        for edit, (ea, _, _, _, stack_delta) in zip(edits, specs):
            row = {"edit": edit, "addr": hex(ea), "ok": False, "applied": False}
            if ea == failed_ea:
                row.update(status="failed", error=str(exc))
            else:
                row.update(status="aborted", blocked_by=[first[failed_ea]],
                           error=f"Group rejected at {failed_ea:#x}. See row {first[failed_ea]}")
            if stack_delta is not None:
                row["ida_sp_delta"] = stack_delta
            results.append(row)
        return results
    finally:
        if not verified:
            rollback_errors = {}
            for ea, entry, previous in reversed(changed):
                try:
                    if previous is None:
                        ida_nalt.del_op_tinfo(ea, 0)
                    else:
                        ida_nalt.set_op_tinfo(ea, 0, previous)
                    ida_hexrays.mark_cfunc_dirty(entry)
                    actual = ida_typeinf.tinfo_t()
                    present = bool(ida_nalt.get_op_tinfo(actual, ea, 0))
                    if present != (previous is not None) or (present and not actual.equals_to(previous)):
                        rollback_errors[ea] = "Previous operand type was not restored"
                except Exception as exc:
                    rollback_errors[ea] = str(exc)
            if rollback_errors:
                for index, row in enumerate(results):
                    site = specs[index][0]
                    if "error" in row:
                        row["original_error"] = row["error"]
                    row.update(ok=False, status="rollback_failed", applied=None if site in rollback_errors else False,
                               rollback_verified=False, error="Incomplete call-site rollback. Recheck affected operands.",
                               rollback_errors={hex(k): v for k, v in rollback_errors.items()})


def _union_accesses(cf, ea, related=None):
    hints = {ea: related} if related is not None else None
    return _union_groups(cf, [ea], hints)[ea]


def _union_groups(cf, addresses, hints):
    lines = cf.get_pseudocode()
    groups = {addr: [] for addr in addresses}
    anchors = {}
    member_indices = []

    class InstructionMembers(ida_hexrays.ctree_visitor_t):
        def visit_expr(self, expr):
            if expr.op in (ida_hexrays.cot_memptr, ida_hexrays.cot_memref):
                owner_ea = expr.ea
                if owner_ea == idaapi.BADADDR:
                    # A global union store can put the address on the assignment.
                    for parent in reversed(self.parents):
                        if parent is not None and parent.ea != idaapi.BADADDR:
                            owner_ea = parent.ea
                            break
                if owner_ea == idaapi.BADADDR:
                    return 0
                if owner_ea in groups:
                    member_indices.append((owner_ea, expr.index))
                if hints is not None:
                    base = expr.x.type
                    if expr.op == ida_hexrays.cot_memptr:
                        base = base.get_pointed_object()
                    if base.is_union():
                        for parent in reversed(self.parents):
                            if parent is not None and parent.op == ida_hexrays.cot_call:
                                if parent.ea in hints and parent.ea != owner_ea:
                                    hints[parent.ea].add(owner_ea)
                                break
                        if owner_ea not in groups or len(groups) > 1:
                            coords = cf.find_item_coords(cf.treeitems[expr.index])
                            if coords and 0 <= coords[1] < len(lines):
                                row = coords[1]
                                if row not in anchors:
                                    anchors[row] = pseudocode_line_address(cf, lines[row].line)
                                anchor = anchors[row]
                                if anchor in hints and anchor != owner_ea:
                                    hints[anchor].add(owner_ea)
            return 0

    InstructionMembers(ida_hexrays.CV_PARENTS).apply_to(cf.body, None)
    for ea, index in member_indices:
        item = cf.treeitems[index]
        expr = item.cexpr
        node = expr
        indices = []
        ancestors = []
        union = None
        while node.op in (ida_hexrays.cot_memptr, ida_hexrays.cot_memref):
            base = node.x.type
            if node.op == ida_hexrays.cot_memptr:
                base = base.get_pointed_object()
            if base.is_union():
                indices.append(node.m)
                if union is None:
                    if node.index != item.index:
                        break
                    union = base
            ancestors.append(node.index)
            node = node.x
        if union is None:
            continue
        coords = cf.find_item_coords(item)
        if not coords or not 0 <= coords[1] < len(lines):
            continue
        row = coords[1]
        members = list(union.iter_udt())
        if not 0 <= expr.m < len(members):
            continue
        line = compat.pseudocode_text(lines[row].line)
        key = (str(union), expr.x.dstr(), tuple(reversed(indices[1:])))
        signature = repr((cf.entry_ea, ea, item.index, key, expr.m, line,
                          [(m.name, str(m.type)) for m in members]))
        token = hashlib.sha256(signature.encode("utf-8")).hexdigest()[:24]
        public = {"expression_id": token, "expression": expr.dstr(), "line": line,
                  "line_number": row + 1, "union": str(union), "selected": expr.m,
                  "members": [{"index": j, "name": m.name, "type": str(m.type)}
                              for j, m in enumerate(members)]}
        groups[ea].append((public, key, indices[::-1], ancestors))
    return groups


def _union_store_proofs(cf, sites):
    """Capture direct constant stores by stack identity before the cfunc is dirtied."""
    if not sites or ida_ida.inf_is_be():
        return {}
    h = ida_hexrays
    stores = {}
    locals_ = cf.get_lvars()
    for item in cf.treeitems:
        if item.op != h.cit_block:
            continue
        for pos, stmt in enumerate(item.cinsn.cblock):
            if stmt.op != h.cit_expr:
                continue
            expr = stmt.cexpr
            if expr.op != h.cot_asg or expr.ea not in sites:
                continue
            lhs, rhs = expr.x, expr.y
            width = lhs.type.get_size()
            if width not in (4, 8) or lhs.type.is_bitfield():
                continue
            if rhs.op == h.cot_cast and rhs.type.get_size() == width:
                rhs = rhs.x
            if rhs.op != h.cot_num or rhs.type.get_size() > width:
                continue
            value = rhs.numval()
            if not 0 <= value < 1 << (8 * width):
                continue
            if rhs.type.get_size() < width and value >= 1 << (rhs.type.get_size() * 8 - 1):
                continue
            offset = 0
            while lhs.op == h.cot_memref:
                base = lhs.x
                if not base.type.is_union():
                    offset += lhs.m
                elif base.op == h.cot_var:
                    var = locals_[base.v.idx]
                    if var.is_stk_var():
                        stores.setdefault(expr.ea, []).append((
                            lhs.index, local_id(cf.entry_ea, var), offset, width, value, item.index, pos))
                lhs = base
    return stores


def _verified_union_split(before, after, matches, index):
    # Hex-Rays can render a single qword initialization as two dword assignments.
    # Require exact coverage on the same local, adjacent in one block, without
    # any extra accesses or changes to the constant's little-endian bytes.
    if len(before) != 1 or len(after) != 2 or len(matches) != 2:
        return False
    original = before[0]
    lo, hi = after
    return (original[3] == 8 and lo[3] == hi[3] == 4
            and original[1] == lo[1] == hi[1]
            and original[2] == lo[2] == hi[2] - 4
            and lo[5] == hi[5] and lo[6] + 1 == hi[6]
            and original[4] == lo[4] | (hi[4] << 32)
            and {m[3][0] for m in matches} == {lo[0], hi[0]}
            and all(m[0]["selected"] == index for m in matches))


def _apply_union_batch(cf, edits):
    """Validate all tokens on one snapshot and verify all choices after a single save."""
    if not isinstance(edits, list) or not 1 <= len(edits) <= 100:
        raise IDAError("Expected 1..100 union edits")
    entry = cf.entry_ea
    requested = {}
    for edit in edits:
        if not isinstance(edit, dict) or set(edit) not in (
            {"addr", "expression_id", "member_index"}, {"addr", "expression_ids", "member_index"}
        ):
            raise IDAError("Each union edit requires addr, expression_id or expression_ids, and member_index")
        site = parse_address(edit["addr"])
        func = ida_funcs.get_func(site)
        if not func or func.start_ea != entry or site in requested:
            raise IDAError("Use distinct instruction addresses in the same function")
        if type(edit["member_index"]) is not int:
            raise IDAError("Expected an integer member_index")
        requested[site] = edit
    groups = _union_groups(cf, requested, None)
    changes, checks, previous = {}, {}, {}
    for site, edit in requested.items():
        group = groups[site]
        ids = edit.get("expression_ids", [edit.get("expression_id")])
        if (not isinstance(ids, list) or not ids or not all(isinstance(s, str) for s in ids)
                or len(set(ids)) != len(ids)):
            raise IDAError("Expected a nonempty list of distinct expression_ids")
        selected = [a for a in group if a[0]["expression_id"] in ids]
        if len(selected) != len(ids):
            raise IDAError(f"Stale or unknown expression_id at {site:#x}")
        info, key, path, ancestors = selected[0]
        index = edit["member_index"]
        if not 0 <= index < len(info["members"]):
            raise IDAError(f"Invalid member_index at {site:#x}")
        same = [a for a in group if a[1] == key]
        if len(ids) > 1:
            if len(same) != len(ids) or any(a[1] != key for a in selected):
                raise IDAError("Multiple IDs must cover every occurrence of the same union expression")
            occurrence = None
        else:
            occurrence = [a[0]["expression_id"] for a in same].index(ids[0])
        neighbors = [(k, row["selected"]) for row, k, _, chain in group
                     if (k != key if occurrence is None else ancestors[0] not in chain and chain[0] not in ancestors)]
        checks[site] = key, occurrence, neighbors, index, len(ids)
        if any(a[0]["selected"] != index for a in selected):
            choice = ida_pro.intvec_t()
            for step in path[:-1] + [index]:
                choice.push_back(step)
            changes[site] = choice
            prior = ida_pro.intvec_t()
            previous[site] = prior if cf.get_user_union_selection(site, prior) else None
    if not changes:
        return {"changed": 0, "verified": len(checks)}
    proofs = _union_store_proofs(cf, changes)
    verified = False
    try:
        for site, choice in changes.items():
            cf.set_user_union_selection(site, choice)
        cf.save_user_unions()
        ida_hexrays.mark_cfunc_dirty(entry)
        fresh = decompile_checked(entry, fresh=True)
        after = _union_groups(fresh, requested, None)
        fresh_stores = None
        for site, (key, occurrence, neighbors, index, count) in checks.items():
            matches = [a for a in after[site] if a[1] == key]
            if occurrence is None:
                remaining = [(k, row["selected"]) for row, k, _, _ in after[site] if k != key]
                if (len(matches) != count or remaining != neighbors
                        or any(a[0]["selected"] != index for a in matches)):
                    raise IDAError(f"Repeated union accesses did not verify at {site:#x}")
                continue
            if (not neighbors and len(matches) == len(after[site]) == 2 and site in proofs
                    and proofs[site][0][0] in {a[3][0] for a in groups[site] if a[1] == key}):
                if fresh_stores is None:
                    fresh_stores = _union_store_proofs(fresh, changes)
                if _verified_union_split(proofs[site], fresh_stores.get(site, ()), matches, index):
                    continue
            if occurrence >= len(matches):
                raise IDAError(f"Union expression disappeared at {site:#x}")
            actual, _, _, chain = matches[occurrence]
            remaining = [(k, row["selected"]) for row, k, _, other in after[site]
                         if chain[0] not in other and other[0] not in chain]
            if actual["selected"] != index or remaining != neighbors:
                raise IDAError(f"Union selection could not be isolated at {site:#x}")
        verified = True
        return {"changed": len(changes), "verified": len(checks)}
    finally:
        if not verified:
            for site, prior in previous.items():
                if prior is not None:
                    cf.set_user_union_selection(site, prior)
                else:
                    unions = cf.user_unions
                    it = ida_hexrays.user_unions_find(unions, site)
                    if it != ida_hexrays.user_unions_end(unions):
                        ida_hexrays.user_unions_erase(unions, it)
            cf.save_user_unions()
            ida_hexrays.mark_cfunc_dirty(entry)


def _compact_union_sites(sites):
    """Share identical member layouts, including across duplicate requested sites."""
    tables, by_layout, results = [], {}, []
    for site in sites:
        expressions = []
        for info in site["expressions"]:
            members = info["members"]
            key = tuple((m["index"], m["name"], m["type"]) for m in members)
            if key not in by_layout:
                by_layout[key] = len(tables)
                tables.append([[name, ty] for _, name, ty in key])
            row = info.copy()
            del row["members"]
            row["member_table"] = by_layout[key]
            expressions.append(row)
        results.append(dict(site, expressions=expressions))
    return {"sites": results, "member_tables": tables}


@tool
@idasync
def union_selection(
    addr: Annotated[str, "Exact instruction address of a union member expression"],
    expression_id: Annotated[str, "Current expression ID from inspection; required to apply"] = "",
    member_index: Annotated[int, "Member index from inspection; omit to list expressions"] = -1,
    inspect_addrs: Annotated[list[str] | None, {"minItems": 1, "maxItems": 100}, "Inspect 1..100 additional addresses in this function. Returns sites including addr in input order. Read only."] = None,
    timeout_sec: Annotated[int, "IDA execution budget in seconds (1..900)"] = 120,
    edits: Annotated[list[dict] | None, {"minItems": 1, "maxItems": 100}, "Atomic batch of {addr, expression_id, member_index} at distinct sites in this function. Use expression_ids instead for all occurrences of the same expression at a site. Use current inspection IDs. Returns changed and verified counts."] = None,
    compact: Annotated[bool, "Only with inspect_addrs. Each expression references member_tables[member_table], a list of [name, type] pairs indexed by member_index."] = False,
) -> dict:
    """Inspect union accesses or select members at distinct instructions in one function.
    For a member without its own address, use its nearest addressed ancestor.
    Inspection and verification use fresh pseudocode so recent field type changes are visible.
    At a call or pseudocode line address, related_addrs lists other instructions owning union expressions.
    Inspect each exact address before editing. Returns the verified pseudocode line. Conflicting address-wide choices are rolled back."""
    if compact and (inspect_addrs is None or edits is not None or expression_id or member_index != -1):
        raise IDAError("compact requires read-only inspect_addrs")
    ea = parse_address(addr)
    cf = decompile_checked(ea, fresh=True)
    entry = cf.entry_ea
    if edits is not None:
        if inspect_addrs is not None or expression_id or member_index != -1:
            raise IDAError("Use edits alone with addr identifying the containing function")
        return _apply_union_batch(cf, edits)
    if inspect_addrs is not None:
        if expression_id or member_index != -1 or not 1 <= len(inspect_addrs) <= 100:
            raise IDAError("inspect_addrs requires 1..100 addresses and cannot edit")
        sites = [ea, *map(parse_address, inspect_addrs)]
        for site in sites[1:]:
            func = ida_funcs.get_func(site)
            if not func or func.start_ea != entry:
                raise IDAError("All inspection addresses must belong to the same function")
        hints = {site: set() for site in sites}
        groups = _union_groups(cf, sites, hints)
        results = []
        for site in sites:
            result = dict(addr=hex(site), expressions=[a[0] for a in groups[site]])
            if hints[site]:
                result["related_addrs"] = [hex(a) for a in sorted(hints[site])]
            results.append(result)
        return _compact_union_sites(results) if compact else {"sites": results}
    if member_index == -1 and not expression_id:
        related = set()
        accesses = _union_accesses(cf, ea, related)
        result = {"addr": hex(ea), "expressions": [a[0] for a in accesses]}
        if related:
            result["related_addrs"] = [hex(addr) for addr in sorted(related)]
        return result
    accesses = _union_accesses(cf, ea)
    selected = [a for a in accesses if a[0]["expression_id"] == expression_id]
    if len(selected) != 1:
        return {"error": "Select a current expression_id from this instruction"}
    info, key, path, ancestors = selected[0]
    if not 0 <= member_index < len(info["members"]):
        return {"error": "Invalid member_index"}
    if info["selected"] == member_index:
        return {"changed": False, "line": info["line"]}
    neighbors = [(k, row["selected"]) for row, k, _, chain in accesses
                 if ancestors[0] not in chain and chain[0] not in ancestors]
    occurrence = [a[0]["expression_id"] for a in accesses if a[1] == key].index(expression_id)
    proof = _union_store_proofs(cf, {ea}).get(ea, ())
    previous = ida_pro.intvec_t()
    had_selection = cf.get_user_union_selection(ea, previous)
    choice = ida_pro.intvec_t()
    for index in path[:-1] + [member_index]:
        choice.push_back(index)
    verified = False
    try:
        cf.set_user_union_selection(ea, choice)
        cf.save_user_unions()
        ida_hexrays.mark_cfunc_dirty(entry)
        fresh = decompile_checked(entry, fresh=True)
        current = _union_accesses(fresh, ea)
        matching = [a for a in current if a[1] == key]
        if (not neighbors and len(matching) == len(current) == 2 and proof and proof[0][0] == ancestors[0]
                and _verified_union_split(proof, _union_store_proofs(fresh, {ea}).get(ea, ()), matching, member_index)):
            verified = True
            return {"changed": True, "line": matching[0][0]["line"], "line_number": matching[0][0]["line_number"],
                    "member": matching[0][0]["members"][member_index], "lines": [m[0]["line"] for m in matching]}
        if occurrence < len(matching):
            actual, _, _, chain = matching[occurrence]
            remaining = [(k, row["selected"]) for row, k, _, other in current
                         if chain[0] not in other and other[0] not in chain]
            if actual["selected"] == member_index and remaining == neighbors:
                verified = True
                return {"changed": True, "line": actual["line"], "line_number": actual["line_number"],
                        "member": actual["members"][member_index]}
    finally:
        if not verified:
            if had_selection:
                cf.set_user_union_selection(ea, previous)
            else:
                unions = cf.user_unions
                it = ida_hexrays.user_unions_find(unions, ea)
                end = ida_hexrays.user_unions_end(unions)
                if it != end:
                    ida_hexrays.user_unions_erase(unions, it)
            cf.save_user_unions()
            ida_hexrays.mark_cfunc_dirty(entry)
    return {"error": "Hex-Rays could not isolate the requested selection"}


def _member_layout(tif):
    return {m.name: (m.offset, m.size, str(m.type)) for m in tif.iter_udt()}


def _set_stack_type(edit):
    """Frame members have their own names and offsets, distinct from Hex-Rays locals."""
    result = dict(edit=edit, ok=False, applied=False)
    name = edit.get("name")
    if not isinstance(name, str) or not name:
        return dict(result, error="kind=stack requires name from stack_frame. Use kind=local for variable or stack_offset")
    if not edit.get("addr") or not edit.get("ty"):
        return dict(result, error="kind=stack requires addr, name and ty")
    if {"variable", "local_id", "position", "register", "stack_offset", "definition"}.intersection(edit):
        return dict(result, error="Do not mix frame member name with kind=local selectors")
    addr = parse_address(edit["addr"])
    func = None
    if (hasattr(ida_funcs, "get_func_entry_info") and hasattr(ida_frame, "get_func_frame_ea")
            and hasattr(ida_frame, "set_frame_member_type_ea")):
        info = ida_funcs.func_entry_info_t()
        if not ida_funcs.get_func_entry_info(info, addr):
            return dict(result, error="No function found")
        entry, locals_size = info.start_ea, info.get_frsize()
    else:
        func = idaapi.get_func(addr)
        if not func:
            return dict(result, error="No function found")
        entry, locals_size = func.start_ea, func.frsize

    def read_frame(frame):
        if hasattr(ida_frame, "get_func_frame_ea"):
            return ida_frame.get_func_frame_ea(frame, entry)
        return ida_frame.get_func_frame(frame, func)

    frame = ida_typeinf.tinfo_t()
    if not read_frame(frame):
        return dict(result, error="No frame")
    idx, member = compat.tinfo_get_udm(frame, name)
    if idx < 0 or not member:
        return dict(result, error=f"{name} not found in stack_frame")
    if ida_frame.is_special_frame_member(frame.get_udm_tid(idx)) or member.is_gap():
        return dict(result, error="Protected frame member")
    offset = member.offset // 8
    width = member.size // 8
    result.update(current_type=str(member.type), current_size=width, frame_offset=offset)
    if "expected_type" in edit and edit["expected_type"] != result["current_type"]:
        return dict(result, error="Stale expected_type. Refresh stack_frame")
    if "expected_size" in edit and edit["expected_size"] != width:
        return dict(result, error="Stale expected_size. Refresh stack_frame")
    tif = get_type_by_name(edit["ty"])
    size = tif.get_size()
    if tif.is_func() or not 0 < size < 0x40000000:
        return dict(result, error="Expected a fixed-size frame member type")
    result.update(requested_type=str(tif), requested_size=size, resize=size != width)
    if size > width:
        # A local declaration may be wider than its physical frame member.
        # Limit the physical edit to unoccupied bytes in the same frame area.
        end = frame.get_size()
        if offset < locals_size:
            end = min(end, locals_size)
        for other in frame.iter_udt():
            if other.offset > member.offset and not other.is_gap():
                end = min(end, other.offset // 8)
        result.update(frame_limit=end, available_size=end - offset)
        if offset + size > end:
            return dict(result, error=f"Requested {size} bytes cross the frame boundary "
                        f"at {end:#x}. Only {end - offset} bytes available at {offset:#x}.")
    if edit.get("preview"):
        return dict(result, ok=True, preview=True)
    if hasattr(ida_frame, "set_frame_member_type_ea"):
        applied = ida_frame.set_frame_member_type_ea(entry, offset, tif)
    else:
        applied = ida_frame.set_frame_member_type(func, offset, tif)
    if not applied:
        return dict(result, error="Failed to set type")
    result["applied"] = True
    result["verified"] = False
    current = ida_typeinf.tinfo_t()
    if not read_frame(current):
        return dict(result, error="Frame changed but readback failed. Refresh stack_frame.")
    idx, observed = compat.tinfo_get_udm(current, name)
    if idx < 0 or not observed or observed.offset != offset * 8:
        return dict(result, error="Frame member changed identity. Refresh stack_frame.")
    result.update(stored_type=str(observed.type), stored_size=observed.size // 8)
    if observed.size != size * 8 or not observed.type.equals_to(tif):
        return dict(result, error="Stored frame type or size differs from the request. Refresh stack_frame.")
    return dict(result, ok=True, verified=True, error=None)


def _callback_field_type(declaration, parsed):
    """The IDA pointer parser can silently drop parameter names. Recover them via a function."""
    if not parsed.is_funcptr() or any(ch in declaration.rstrip().removesuffix(";") for ch in ";{}#"):
        return parsed
    match = re.fullmatch(
        r"\s*([^()]+?)\s*\(\s*(__[A-Za-z0-9_]+)?\s*\*\s*\)\s*(\(.*\))\s*;?\s*",
        declaration, re.S)
    if not match:
        return parsed
    ret, cc, args = match.groups()
    source = f"{ret} {cc or ''} mcp_callback_field{args};"
    _, direct = compat.SDK.named_function(source)
    if direct is None:
        return parsed
    prototype = ida_typeinf.func_type_data_t()
    details = ida_typeinf.func_type_data_t()
    if not (direct.get_func_details(prototype) and parsed.get_pointed_object().get_func_details(details)
            and len(prototype) == len(details)):
        return parsed
    changed = False
    for target, original in zip(details, prototype):
        if original.name and not target.name:
            target.name = original.name
            changed = True
    if not changed:
        return parsed
    function, pointer = ida_typeinf.tinfo_t(), ida_typeinf.tinfo_t()
    if not (function.create_func(details) and pointer.create_ptr(function) and pointer.equals_to(parsed)):
        raise ValueError("Cannot preserve callback argument names without changing the type")
    return pointer


def _set_field_type(edit):
    if not all(edit.get(key) for key in ("struct", "field", "ty")):
        return dict(edit=edit, ok=False, applied=False, error="kind=field requires struct, field, ty and expected_type")
    owner = ida_typeinf.tinfo_t()
    name = edit["struct"]
    field = edit["field"]
    if not owner.get_named_type(None, name) or not owner.is_udt():
        raise ValueError(f"Unknown structure or union: {name}")
    index, member = compat.tinfo_get_udm(owner, field)
    if index < 0:
        raise ValueError(f"Unknown field: {field}")
    if "expected_type" not in edit:
        return dict(edit=edit, ok=False, applied=False, current_type=str(member.type),
                    error=f"kind=field requires expected_type. Current type is {member.type}")
    if str(member.type) != edit["expected_type"]:
        return dict(edit=edit, ok=False, applied=False, current_type=str(member.type),
                    error=f"Expected type is stale; current type is {member.type}")
    new_type = ida_typeinf.tinfo_t()
    if not new_type.get_named_type(None, edit["ty"]):
        new_type = compat.SDK.type_info(edit["ty"])
        new_type = _callback_field_type(edit["ty"], new_type)
    old_bits = member.size
    new_bits = new_type.get_size() * 8
    before = _member_layout(owner)
    details = ida_typeinf.udt_type_data_t()
    trial = ida_typeinf.tinfo_t()
    if not owner.get_udt_details(details) or not trial.create_udt(details, owner.get_realtype()):
        raise ValueError("Could not detach the layout for preview")
    if trial.get_size() != owner.get_size() or _member_layout(trial) != before:
        raise ValueError("Cannot reproduce the original layout for preview")
    flags = ida_typeinf.ETF_NO_ARRAY
    if old_bits == new_bits:
        flags |= ida_typeinf.ETF_NO_LAYOUT
    rc = trial.set_udm_type(index, new_type, flags)
    if rc != ida_typeinf.TERR_OK:
        return {"edit": edit, "ok": False, "applied": False, "old_bits": old_bits,
                "requested_bits": new_bits, "error": f"IDA rejected this member layout ({rc})"}
    keep_size = edit.get("keep_size", True)
    if type(keep_size) is not bool:
        raise ValueError("keep_size must be boolean")
    fixed = False
    if keep_size and trial.get_size() < owner.get_size() and owner.is_struct():
        fixed = (hasattr(trial, "set_struct_size") and
                 (trial.is_fixed_struct() or trial.set_fixed_struct() == ida_typeinf.TERR_OK) and
                 trial.set_struct_size(owner.get_size()) == ida_typeinf.TERR_OK)
    after = _member_layout(trial)
    if new_type.is_funcptr() and after.get(field, (None, None, None))[2] != str(new_type):
        raise ValueError("IDA did not retain the requested callback declaration in preview")
    if before.keys() != after.keys():
        raise ValueError("Field edit would remove or add other members")
    resized = owner.get_size() != trial.get_size() or any(
        before[k][:2] != after[k][:2] for k in before)
    changes = {k: {"before": before[k], "after": after[k]} for k in before if before[k] != after[k]}
    result = {"edit": edit, "applied": False, "changes": changes,
              "old_bytes": owner.get_size(), "new_bytes": trial.get_size()}
    if keep_size and (result["old_bytes"] != result["new_bytes"] or
                      any(after[k][0] != before[k][0] for k in before)):
        return dict(result, ok=False, error="Record size or offsets would change. Inspect preview before setting keep_size=false and allow_resize=true.")
    if edit.get("preview"):
        return dict(result, ok=True)
    if resized and not edit.get("allow_resize"):
        return dict(result, ok=False, error="Layout would change; inspect preview and set allow_resize")
    if fixed:
        # Publish the detached layout in one write, never expose a short stride.
        rc = trial.set_named_type(None, name, ida_typeinf.NTF_REPLACE)
        result["fixed_size"] = True
    else:
        rc = owner.set_udm_type(index, new_type, flags)
    if rc != ida_typeinf.TERR_OK:
        raise ValueError(f"Could not apply field type: {rc}")
    _invalidate_type_users()
    actual = ida_typeinf.tinfo_t()
    verified = (actual.get_named_type(None, name) and actual.get_size() == trial.get_size()
                and _member_layout(actual) == after)
    return dict(result, applied=True, ok=verified,
                error=None if verified else "Saved layout differs from preview; inspect the current type")


def _apply_global_tinfo(ea, tif):
    """Keep the original data items when their outbound references carry program evidence."""
    reference_slot = None
    if tif.is_udt() or tif.is_array():
        size = tif.get_size()
        seg = idaapi.getseg(ea)
        if not seg or not 0 < size <= seg.end_ea - ea:
            raise ValueError("The proposed aggregate has no fixed size within this segment")
        for slot in idautils.Heads(ea, ea + size):
            if any(idaapi.getseg(target) for target in idautils.DataRefsFrom(slot)):
                # apply_tinfo may replace all original items with a single struct.
                # IDA then drops offset references, including those from slot zero.
                reference_slot = slot
                break
    if reference_slot is None:
        applied = ida_typeinf.apply_tinfo(ea, tif, ida_typeinf.TINFO_DEFINITE)
    else:
        applied = ida_nalt.set_tinfo(ea, tif)
    if applied:
        # A cached reader may use a former interior item or an alias without
        # a direct xref to the new global. Rebuild such ctrees on next use.
        _invalidate_type_users()
    return applied, reference_slot


def _global_resize_preview(ea, tif, offset, *, compact_refs=False):
    """Describe the metadata in the old and proposed extents without applying a type."""

    size = tif.get_size()
    physical = ida_bytes.get_item_size(ea)
    seg = idaapi.getseg(ea)
    if not 0 < size <= seg.end_ea - ea:
        raise ValueError("The proposed type has no fixed size within this segment")
    declared = ida_typeinf.tinfo_t()
    has_type = ida_nalt.get_tinfo(declared, ea)
    extent = max(size, physical)
    if not 0 <= offset < extent:
        raise ValueError("Preview offset must be within the affected range")
    stop = min(offset + 1024, extent)
    items = []
    for pos in range(ea + offset, ea + stop):
        flags = ida_bytes.get_flags(pos)
        head = ida_bytes.get_item_head(pos)
        label = idc.get_name(pos)
        if pos == head:
            comments = [s for repeat in (False, True) if (s := ida_bytes.get_cmt(pos, repeat))]
        elif ida_bytes.has_cmt(flags):
            # get_cmt(tail) returns the head text. The original comments at
            # this offset survive a merge and reappear if the item is split.
            import ida_netnode
            node = ida_netnode.netnode(ida_nalt.ea2node(pos))
            comments = [s for index in (ida_nalt.NSUP_CMT, ida_nalt.NSUP_REPCMT)
                        if (s := node.supstr(index))]
        else:
            comments = []
        if compact_refs:
            incoming = [[hex(x.frm), x.type] for x in idautils.XrefsTo(pos)]
            outgoing = [[hex(x.to), x.type] for x in idautils.XrefsFrom(pos)]
        else:
            incoming = [{"from": hex(x.frm), "type": x.type} for x in idautils.XrefsTo(pos)]
            outgoing = [{"to": hex(x.to), "type": x.type} for x in idautils.XrefsFrom(pos)]
        if not (ida_bytes.is_head(flags) or label or comments or incoming or outgoing):
            continue
        row = {"addr": hex(pos), "item_head": hex(head), "item_size": ida_bytes.get_item_size(head)}
        if pos == head and ida_bytes.is_strlit(flags):
            kind = ida_nalt.get_str_type(pos)
            if ida_nalt.get_str_type_code(kind) in (
                    ida_nalt.STRTYPE_C, ida_nalt.STRTYPE_C_16, ida_nalt.STRTYPE_C_32):
                width = ida_nalt.get_strtype_bpu(kind)
                length = row["item_size"]
                if width in (1, 2, 4) and length >= width and length % width == 0:
                    # Do not let a NUL in the next object extend this array.
                    tail = ida_bytes.get_bytes(pos + length - width, width)
                    row["string_layout"] = dict(unit_bytes=width, units=length // width,
                                                ends_in_nul=tail == bytes(width) if tail and len(tail) == width else None)
        if label:
            row["name"] = label
        if comments:
            row["comments"] = comments
        if incoming:
            row["incoming_pairs" if compact_refs else "incoming"] = incoming
        if outgoing:
            row["outgoing_pairs" if compact_refs else "outgoing"] = outgoing
        if ea < pos < ea + size:
            row["proposed_item_head"] = hex(ea)
            if outgoing and pos == head:
                row["outgoing_owner_after_merge"] = hex(ea)
        items.append(row)
    return {"ok": True, "applied": False, "addr": hex(ea), "physical_size": physical,
            "declared_size": declared.get_size() if has_type else None, "requested_size": size,
            "current_type": str(declared) if has_type else "", "requested_type": str(tif),
            "items": items, "next_offset": stop if stop < extent else None}


def same_signature(current, wanted):
    if not current.equals_to(wanted):
        return False
    old, new = ida_typeinf.func_type_data_t(), ida_typeinf.func_type_data_t()
    return (current.get_func_details(old) and wanted.get_func_details(new)
            and [(a.name,str(a.type)) for a in old] == [(a.name,str(a.type)) for a in new])


def _sync_arguments(cf, variables, *, names_only=False, requested=None, observed=None):
    """Update explicitly bound arguments in one verified prototype write."""
    from .recovery_evidence import located
    ea = cf.entry_ea
    targets = {local_id(ea, v): v for v in variables if v.is_arg_var}
    if not targets:
        return {}
    fallback = dict(prototype_synced=False, prototype_hint="Review this function edit and submit it to set_type to sync.",
                    prototype_edit=dict(kind="function", addr=hex(ea), signature=str(cf.type),
                                        preserve_locals=True, verify_locals=True))
    stored = ida_typeinf.tinfo_t()
    original = located(stored) if ida_nalt.get_tinfo(stored, ea) else None
    effective = located(cf.type)
    if original is None or effective is None or not len(original) == len(cf.argidx) == len(effective):
        return fallback
    args = located(stored)
    bound = [cf.get_lvars()[i] for i in cf.argidx]
    positions = [local_id(ea, v) for v in bound]
    # Reapplying even one parameter name can discard other explicit lvar
    # types. Snapshot before invalidating the cfunc, never promote guesses.
    from .local_names import name_info
    overrides = ida_hexrays.lvar_uservec_t()
    ida_hexrays.restore_user_lvar_settings(overrides, ea)
    origins = name_info(cf, overrides)
    expected = {}
    # A mixed batch must also retain the renamed non-arguments after
    # applying the prototype and regenerating the entire function.
    renamed = dict(requested or {})
    for idx, arg, key, var in zip(cf.argidx, args, positions, bound):
        # IDA drops argument lvar overrides when applying a prototype,
        # including unrelated parameters. Do not copy inferred frame hints.
        origin = origins[idx]
        if origin.get("name_storage") == "lvar":
            if origin.get("stored_names") or positions.count(key) != 1 or arg.flags & ida_typeinf.FAI_HIDDEN:
                return fallback
            if (arg.name and arg.name != var.name and not re.fullmatch(r"a[0-9]+", arg.name)
                    and not (key in targets and names_only)):
                return fallback
            renamed[key] = arg.name = var.name
        if var.has_user_type or (key in targets and not names_only):
            if positions.count(key) != 1 or arg.flags & ida_typeinf.FAI_HIDDEN:
                return fallback
            expected[key] = ida_typeinf.tinfo_t(var.type())
            arg.type = expected[key]
    for key, var in targets.items():
        if positions.count(key) != 1:
            return fallback
        arg = args[positions.index(key)]
        if arg.flags & ida_typeinf.FAI_HIDDEN:
            return fallback
        if names_only:
            renamed[key] = arg.name = (requested or {}).get(key, var.name)
    names = [a.name for a in args if a.name]
    wanted = ida_typeinf.tinfo_t()
    if len(set(names)) != len(names) or not wanted.create_func(args):
        return fallback
    if same_signature(stored, wanted):
        return dict(prototype_synced=True)
    layout = located(wanted)
    if (stored.is_vararg_cc() or layout is None or len(layout) != len(original)
            or any(x.argloc.compare(y.argloc) or y.argloc.compare(z.argloc)
                   for x, y, z in zip(original, layout, effective))):
        return fallback
    actual = ida_typeinf.tinfo_t()
    committed = False
    prior = ida_typeinf.TINFO_DEFINITE if ida_nalt.is_userti(ea) else ida_typeinf.TINFO_GUESSED
    # Reapplying a prototype propagates parameter names to data in callers.
    # A name-only edit with identical types needs no caller reanalysis.
    metadata_only = names_only and all(a.type.equals_to(b.type) for a, b in zip(original, layout))

    def store_signature(signature, flags):
        if not metadata_only:
            return ida_typeinf.apply_tinfo(ea, signature, flags)
        if not ida_nalt.set_tinfo(ea, signature):
            return False
        if ida_nalt.is_userti(ea) != (flags == ida_typeinf.TINFO_DEFINITE):
            (ida_nalt.set_userti if flags == ida_typeinf.TINFO_DEFINITE else ida_nalt.clr_userti)(ea)
        return ida_nalt.is_userti(ea) == (flags == ida_typeinf.TINFO_DEFINITE)

    try:
        if not store_signature(wanted, prior if names_only else ida_typeinf.TINFO_DEFINITE):
            return fallback
        # A guessed prototype may be regenerated on the next decompilation.
        # Keep the user's explicit bindings independent of its lifetime.
        if names_only and prior == ida_typeinf.TINFO_GUESSED:
            ida_hexrays.save_user_lvar_settings(ea, overrides)
        ida_hexrays.mark_cfunc_dirty(ea)
        fresh = decompile_checked(ea, fresh=True)
        fresh.get_pseudocode()
        found = {}
        for v in fresh.get_lvars():
            key = local_id(ea, v)
            if v.is_arg_var or key in renamed:
                if key in found or (key in positions) != bool(v.is_arg_var):
                    return fallback
                found[key] = v
        if (not ida_nalt.get_tinfo(actual, ea) or not same_signature(actual, wanted)
                or any(k not in found or (name and found[k].name != name) for k, name in renamed.items())
                or any(k not in found or not found[k].type().equals_to(t) for k, t in expected.items())):
            return fallback
        if observed is not None:
            observed.update((k, v.name) for k, v in found.items())
        committed = True
        return dict(prototype_synced=True, prototype_updated=True)
    finally:
        if not committed:
            definite = prior == ida_typeinf.TINFO_DEFINITE
            if not (ida_nalt.get_tinfo(actual, ea) and same_signature(actual, stored)
                    and ida_nalt.is_userti(ea) == definite):
                if not (store_signature(stored, prior)
                        and ida_nalt.get_tinfo(actual, ea) and same_signature(actual, stored)
                        and ida_nalt.is_userti(ea) == definite):
                    raise IDAError("Argument readback and prototype restoration failed")
            ida_hexrays.save_user_lvar_settings(ea, overrides)
            ida_hexrays.mark_cfunc_dirty(ea)


def _carry_argument_names(ea, wanted, lost, saved):
    old, new = ida_typeinf.func_type_data_t(), ida_typeinf.func_type_data_t()
    check_type_budget(ea)
    cf = decompile_checked(ea, fresh=True)
    cf.get_pseudocode()
    if not (cf.type.get_func_details(old) and wanted.get_func_details(new) and len(old) == len(cf.argidx)):
        raise ValueError("Cannot verify current argument bindings")
    from .local_names import name_info
    origins = name_info(cf, saved)
    used = {a.name for a in new if a.name}
    carried = []
    def meaningful(name):
        return bool(name and not re.fullmatch(r"a[0-9]+", name))

    compatible = (len(old) == len(new)
                  and compat.SDK.calling_convention(old) == compat.SDK.calling_convention(new))
    for i, idx in enumerate(cf.argidx):
        var = cf.get_lvars()[idx]
        origin = origins[idx]
        if origin.get("stored_names"):
            raise ValueError(f"Ambiguous stored name for argument {i}. Inspect list_locals before editing.")
        if origin["name_source"] != "user":
            continue
        name = var.name
        if not meaningful(name):
            continue
        proposed = new[i].name if i < len(new) else ""
        if name == proposed:
            continue
        if (not compatible or meaningful(proposed) or name in used
                or (old[i].flags | new[i].flags) & ida_typeinf.FAI_HIDDEN
                or any((old[j].flags ^ new[j].flags) & ida_typeinf.FAI_HIDDEN
                       or old[j].type.get_size() != new[j].type.get_size() for j in range(i))
                or old[i].argloc.compare(new[i].argloc) != 0):
            lost.append(dict(index=i, before=name, after=proposed))
            continue
        new[i].name = name
        used.add(name)
        carried.append(dict(index=i, name=name))
    # A saved override can silently mask an intentional prototype change.
    if saved.lvvec:
        # The effective cfunc can already contain a more specific local
        # pointer type. Compare the edit with the actual stored prototype.
        stored = ida_typeinf.tinfo_t()
        declared = ida_typeinf.func_type_data_t()
        comparable = (compatible and ida_nalt.get_tinfo(stored, ea)
                      and stored.get_func_details(declared) and len(declared) == len(new)
                      and compat.SDK.calling_convention(declared) == compat.SDK.calling_convention(new))
        for i, idx in enumerate(cf.argidx):
            var = cf.get_lvars()[idx]
            locator = ida_hexrays.lvar_locator_t(var.location, var.defea)
            for entry in saved.lvvec:
                if entry.ll.compare(locator):
                    continue
                unchanged = (comparable and declared[i].type.equals_to(new[i].type)
                             and declared[i].flags == new[i].flags
                             and not declared[i].argloc.compare(new[i].argloc))
                if (not compatible or old[i].argloc.compare(new[i].argloc)
                        or (entry.name and entry.name != new[i].name)
                        or (not entry.type.empty() and not entry.type.equals_to(new[i].type)
                            and not (unchanged and entry.type.equals_to(var.type())))):
                    raise ValueError(f"Prototype conflicts with saved argument {i} at {ea:#x}")
    if carried and not wanted.create_func(new):
        raise ValueError("Failed to preserve prototype argument names")
    return carried


def _saved_prototype_locals(ea):
    settings = ida_hexrays.lvar_uservec_t()
    ida_hexrays.restore_user_lvar_settings(settings, ea)
    return settings


def _check_prototype_locals(ea, saved, *, restore=False):
    """apply_tinfo may remove entire entries or clear only the type."""
    def matches():
        actual = _saved_prototype_locals(ea)
        return (len(actual.lvvec) == len(saved.lvvec)
                and all(a.ll.compare(b.ll) == 0 and a.name == b.name and a.cmt == b.cmt
                        and a.type.equals_to(b.type) and a.flags == b.flags
                        for a, b in zip(actual.lvvec, saved.lvvec)))

    if matches():
        return False
    if restore:
        ida_hexrays.save_user_lvar_settings(ea, saved)
        ida_hexrays.mark_cfunc_dirty(ea)
        if matches():
            return True
    raise ValueError(f"Saved Hex-Rays local settings changed at {ea:#x}")


def _capture_local_names(entries, protected=None, phase="capture"):
    from .local_names import name_info
    snapshots = {}
    for index, entry in enumerate(entries):
        check_type_budget(entry, "caller" if index else "function")
        operation_progress(entry, phase=phase, function_index=index, functions_total=len(entries))
        try:
            cf = decompile_checked(entry, fresh=True)
            cf.get_pseudocode()
            rows = {}
            origins = name_info(cf) if protected is not None else None
            for i, var in enumerate(cf.get_lvars()):
                key = local_id(entry, var)
                rows.setdefault(key, []).append([var.name, str(var.type())])
                if protected is not None and not var.is_arg_var and origins[i]["name_source"] == "user":
                    protected.setdefault(entry, {}).setdefault(key, []).append((var.name, var.width, str(var.type())))
            snapshots[entry] = rows
        except (CancelledError, IDASyncError):
            raise
        except Exception as exc:
            snapshots[entry] = str(exc)
    return snapshots


def _restore_protected(protected, target):
    from .api_modify import _rename_local
    from .local_names import name_info
    results = []
    for number, (entry, saved) in enumerate(protected.items()):
        check_type_budget()
        operation_progress(entry, phase="preserve", function_index=number, functions_total=len(protected))
        cf = None
        for key, names in saved.items():
            row = dict(addr=hex(entry), local_id=key, expected=names[0][0])
            results.append(row)
            try:
                # One fresh tree per function until a restoration actually
                # changes the bindings. Large callers may have hundreds of names.
                if cf is None:
                    check_type_budget(entry, "function" if entry == target else "caller")
                    fresh = decompile_checked(entry, fresh=True)
                    fresh.get_pseudocode()
                    variables = fresh.get_lvars()
                    by_key = {}
                    for i, var in enumerate(variables):
                        by_key.setdefault(local_id(entry, var), []).append(i)
                    registers = [v for v in variables if v.is_arg_var and v.is_reg1()] if entry == target else []
                    cf = fresh
                indices = by_key.get(key, [])
                matches = [variables[i] for i in indices]
                promoted = [v for v in registers
                            if (v.name, v.width, str(v.type())) == names[0]
                            and local_id(entry, v).rsplit(":", 1)[1] == key.rsplit(":", 1)[1]]
                if len(names) == len(promoted) == 1 and not any(not v.is_arg_var for v in matches):
                    row.update(status="retained", promoted_to_argument=True)
                elif len(names) != 1 or len(matches) != 1 or matches[0].is_arg_var or matches[0].width != names[0][1]:
                    row["status"] = "missing_or_changed"
                elif matches[0].name == names[0][0]:
                    row["status"] = "retained"
                elif name_info(cf)[indices[0]].get("name_storage"):
                    row.update(status="conflict", observed=matches[0].name)
                else:
                    cf = None
                    _rename_local(entry, key, names[0][0], clear_stale=True)
                    row["status"] = "restored"
            except (CancelledError, IDASyncError):
                raise
            except Exception as exc:
                row.update(status="failed", error=str(exc))
    return results


def _compare_local_names(before):
    after = _capture_local_names(before, phase="compare")
    result = []
    for entry, rows in before.items():
        current = after[entry]
        if isinstance(rows, str) or isinstance(current, str):
            result.append({"addr": hex(entry), "error": rows if isinstance(rows, str) else current})
        else:
            changed = [dict(local_id=key, before=rows.get(key), after=current.get(key))
                       for key in sorted(rows.keys() | current.keys()) if rows.get(key) != current.get(key)]
            for item in changed:
                if any(not name for side in ("before", "after") for name, _ in item[side] or ()):
                    item["explanation"] = ("Unnamed Hex-Rays temporary. The definition may be a synthetic address. "
                                           "Register storage IDs are microregister numbers, not argument indices.")
            result.append({"addr": hex(entry), "changes": changed[:100], "changes_total": len(changed)})
    return result


@tool
@idasync
@guard_records
def set_type(edits: list[TypeEdit] | TypeEdit,
             atomic_calls: Annotated[bool, "Apply all call-site types before verifying any caller; roll back the entire group on failure"] = False,
             timeout_sec: Annotated[int, "IDA execution budget in seconds (1..900). Set explicitly for large jobs."] = 120,
             compact_refs: Annotated[bool, "Only with kind=global and preview=true on every edit. Returns incoming_pairs and outgoing_pairs as [hex address, reference type] rows."] = False) -> list[dict]:
    """Apply function, global, local, stack or named field types. Field edits require expected_type. Select each local once per batch, even when using different selectors.

    For callback fields, include parameter names in the function pointer type and inspect changes in preview.
    Use kind=stack with addr, name from stack_frame and ty. preview=true reports current and requested frame member types without writing. Growth checks the next frame boundary. Apply verifies stored type and size.
    Use kind=local for Hex-Rays selectors. Changed register widths return register_width_before and register_width_after in bytes, including previews. Check these and name_after for unintended changes. Stale expected_type failures include local_id, observed_type and observed_at (preflight or apply). A unique local_id with a stale variable name and no other location selectors also returns observed_name and rejects the edit. These are diagnostic snapshots, possibly before rollback or later edits. Optional stack_tail_gap requires expected_type and the exact unused trailing byte count when narrowing a stack byte array. Verify indexed accesses and calls before using it. Preview first. Function-only previews check proposed declarations, selected caller baselines and preservation conflicts without applying types. They do not predict post-edit decompilation.
    For globals expected_size checks the proposed type in bytes. Optional expected_type checks the current stored type exactly (empty string for no stored type). Preview returns current_type, requested_type and, for supplied guards, type_matches and size_matches without writing. Either mismatch blocks application.
    Global results distinguish declaration_verified and layout_matches. Unexplained physical size mismatches return ok=false even when the declaration is saved. Global edits require a data item start or an undefined data address. They
    reject external function entries. Applying a global type invalidates this database's cached pseudocode so subsequent decompilations use the new declaration. Aggregate declarations preserve physical items with outgoing references to mapped addresses. preserved_reference_at identifies the first such item. Multidimensional arrays retain their declared dimensions. Results include the address and name.
    When both addr and name are supplied, both must resolve to the same global.
    A function signature can also annotate a named, unbacked address in a code
    or external segment when the implementation lives in a different module.
    Function edits accept anonymous prototypes and qualified constructor and destructor declarations.
    With preserve_locals, placeholder or omitted argument names retain existing names at matching locations.
    If the router deadline expires inside native code, pending=true and applied=null indicate an unknown
    result. Check operation_status.recent_type_operations with the operation_id before retrying.
    Check rolled_back_by for the zero-based failing edit. On a protected timeout inspect timeout_at, status and rolled_back. Large decompilations require a time reserve before starting. Native calls and rollback can delay the reply. Local argument edits report prototype_synced
    and may return a suggested prototype_edit to review before submitting to set_type.
    Eligible same-width locals share a verified undo_token. Across functions supply local_id for every edit with at least two edits in one function. Use preview=true on every local edit for a rollback preview.
    Stack local edits require undo support. Check rolled_back on failure and use the returned
    local_id after success because the first definition can move when combining partial stores.
    To clear an override use kind=callsite and clear=true without ty. For kind=callsite, pass the exact direct or indirect call address (including a terminal indirect jump represented as a call by Hex-Rays) and a function pointer
    type in ty. For a pseudocode call rendered on a direct jump, a confirmed shared machine call address is reported in the error. The result includes the verified expression and argument count. For enum and pointer parameters, enum_argument_mismatches and pointer_argument_mismatches list the zero-based index, verified parameter type and rendered expression type when they differ. pointer_return_mismatch reports prototype_type and expression_type if the verified pointer return differs from the call expression. discarded_return_type identifies a stored scalar return that Hex-Rays displays as void at a standalone call. On 32-bit x86, previews and failures during application or verification report ida_sp_delta for each call instruction, in bytes as recorded by IDA before the edit."""

    def parse_addr_type(s: str) -> dict:
        # Support "addr:typename" format (auto-detects kind)
        if ":" in s:
            parts = s.split(":", 1)
            return {"addr": parts[0].strip(), "ty": parts[1].strip()}
        # Just typename without address (invalid)
        return {"ty": s.strip()}

    edits = normalize_dict_list(edits, parse_addr_type)
    if type(compact_refs) is not bool or (compact_refs and (
            atomic_calls or not edits or any(e.get("kind") != "global" or e.get("preview") is not True
                                             or e.get("clear") or e.get("preserve_locals") for e in edits))):
        raise IDAError("compact_refs requires global previews only")
    if any("stack_tail_gap" in e and not _is_local_edit(e) for e in edits):
        return [dict(edit=e, ok=False, applied=False, error="stack_tail_gap requires local edits") for e in edits]
    if any(type(e.get("preview", False)) is not bool for e in edits):
        return [dict(edit=e, ok=False, applied=False, error="preview must be boolean") for e in edits]
    preview_functions = [bool(e.get("preview") and (e.get("kind") == "function" or
                         (not e.get("kind") and "signature" in e))) for e in edits]
    if any(preview_functions):
        if atomic_calls or not all(preview_functions):
            return [dict(edit=e, ok=False, applied=False, error="Submit function previews separately")
                    for e in edits]
        return [dict(row, applied=False, preview=True, preview_mode="preflight")
                for row in _edit_types(edits)]
    if atomic_calls:
        try:
            return _set_callsite_group(edits)
        except Exception as exc:
            return [{"edit": edit, "ok": False, "applied": False, "error": str(exc)} for edit in edits]
    preview_locals = any(_is_local_edit(e) and e.get("preview") for e in edits)
    if preview_locals and not all(_is_local_edit(e) and e.get("preview") for e in edits):
        return [dict(edit=e, ok=False, applied=False, error="Submit local previews separately") for e in edits]
    batch = _local_plan(edits)
    if batch or preview_locals or any(edit.get("preserve_locals") for edit in edits):
        from .api_formats import _undoable
        rows = []

        timed_out = None
        cancelled = False
        begin_protected_types()

        def checkpoint(action=None):
            nonlocal timed_out, cancelled
            try:
                if action:
                    action()
                check_type_budget()
            except CancelledError as exc:
                # The sync layer delivers cancellation after retaining the
                # transaction outcome, even when the response is discarded.
                cancelled = True
                raise IDAError(str(exc)) from exc
            except IDASyncError as exc:
                if "timed out" not in str(exc):
                    raise
                timed_out = min(len(rows), len(edits) - 1)
                raise IDAError(str(exc)) from exc

        def checked():
            if batch:
                checkpoint(lambda: _apply_local_plan(edits, batch, rows))
            else:
                checkpoint(lambda: _edit_types(edits, in_transaction=True, results=rows))
            for index, row in enumerate(rows):
                if not row.get("ok"):
                    raise IDAError(f"Protected batch failed at item {index}: {row.get('error') or 'verification failed'}")

            if preview_locals:
                raise IDAError("Local preview complete")

        state = _undoable({}, checked, checkpoint=checkpoint)
        if preview_locals and state.get("reason") == "Local preview complete":
            if state.get("rolled_back"):
                return [dict(row, applied=False, preview=True, rolled_back=True) for row in rows]
            return [dict(edit=e, ok=False, applied=None, rolled_back=False,
                         error="Local preview rollback unconfirmed. Verify the database") for e in edits]
        if cancelled:
            return [dict(edit=e, ok=False, status="cancelled", cancelled=True,
                         rolled_back=state["rolled_back"], applied=False if state["rolled_back"] else None,
                         error=state["reason"]) for e in edits]
        if timed_out is not None:
            rows.extend(dict(edit=e) for e in edits[len(rows):])
            for i, row in enumerate(rows):
                row.pop("stored_signature", None)
                row.update(ok=False, timed_out=True, timeout_at=timed_out,
                           status="unattempted" if i > timed_out else "timeout" if i == timed_out else "attempted",
                           rolled_back=state["rolled_back"], error=state["reason"])
                if state["rolled_back"]:
                    row.update(applied=False, rolled_back_by=timed_out)
                elif i > timed_out:
                    row["applied"] = False
                else:
                    row.update(applied=None, partial=True)
            return rows
        if batch and not state["applied"]:
            rows.extend(dict(edit=e, ok=False, local_batch=True) for e in edits[len(rows):])
        if not rows and edits:
            rows = [dict(edit=e, ok=False, error=state.get("reason", "Missing verification result")) for e in edits]
        cause = next((i for i, r in enumerate(rows) if r.get("error") or (not batch and not r.get("ok"))), None)
        for row in rows:
            if not state["applied"]:
                row.pop("stored_signature", None)
                row.update(ok=False, rolled_back=state.get("rolled_back",False), error=row.get("error") or state["reason"])
                if state.get("rolled_back"):
                    row.update(applied=False, rolled_back_by=cause)
                else:
                    row.update(applied=None, partial=True)
            else:
                row["undo_token"] = state["undo_token"]
        return rows
    return _edit_types(edits, compact_refs=True) if compact_refs else _edit_types(edits)


def _bind_local_edits(edits, baselines):
    """Resolve selectors once before any type edit can merge or renumber slots."""
    groups, bound = {}, {}
    for i, edit in enumerate(edits):
        if _is_local_edit(edit):
            try:
                func = idaapi.get_func(parse_address(edit["addr"]))
                if not func:
                    raise ValueError("Function not found")
                groups.setdefault(func.start_ea, []).append(i)
            except (CancelledError, IDASyncError):
                raise
            except Exception as exc:
                bound[i] = str(exc)
    if len(edits) > 1:
        for ea, indices in groups.items():
            try:
                check_type_budget(ea)
                cf = decompile_checked(ea, fresh=True)
                cf.get_pseudocode()
            except (CancelledError, IDASyncError):
                raise
            except Exception as exc:
                bound.update(dict.fromkeys(indices, str(exc)))
                continue
            selected = {}
            for i in indices:
                try:
                    var = _resolve_local(ea, cf, edits[i], stage="preflight")
                    key = local_id(ea, var)
                    if key in selected:
                        raise ValueError(f"Local {key} already selected by edit {selected[key]}")
                    bound[i] = dict(local_id=key, ty=edits[i]["ty"])
                    if "stack_tail_gap" in edits[i]:
                        bound[i]["stack_tail_gap"] = edits[i]["stack_tail_gap"]
                    if "expected_type" in edits[i]:
                        bound[i]["expected_type"] = edits[i]["expected_type"]
                        if not var.is_arg_var and not var.is_split_var():
                            baselines[i] = (ida_hexrays.lvar_locator_t(var.location, var.defea), var.width)
                    selected[key] = i
                except (CancelledError, IDASyncError):
                    raise
                except _LocalTypeMismatch as exc:
                    bound[i] = dict(error=str(exc), **exc.details)
                except Exception as exc:
                    bound[i] = str(exc)
    return bound


def _edit_types(edits, *, in_transaction=False, results=None, compact_refs=False):
    if results is None:
        results = []
    baselines = {}
    bound = _bind_local_edits(edits, baselines)
    # The fresh post-write tree is valid for the immediate next local edit
    # even when the caller omitted expected_type. Baseline guards stay per edit.
    local_only = len(edits) > 1 and all(map(_is_local_edit, edits))
    updated_functions = set()
    local_cache = {} if local_only else None
    for i, edit in enumerate(edits):
        if local_cache is not None and (i == 0 or not results[-1].get("ok")):
            local_cache.clear()
        if in_transaction:
            check_type_budget()
            operation_progress(edit.get("addr"), phase="edit", edit_index=i, edits_total=len(edits),
                               function_index=0, functions_total=0)
        try:
            # Auto-detect kind if not provided
            kind = edit.get("kind")
            if not kind:
                if "signature" in edit:
                    kind = "function"
                elif "field" in edit:
                    kind = "field"
                elif {"variable","local_id","position","register","stack_offset","definition"}.intersection(edit):
                    kind = "local"
                elif "addr" in edit:
                    # Check if address points to a function
                    try:
                        addr = parse_address(edit["addr"])
                        func = idaapi.get_func(addr)
                        if func and "name" in edit and "ty" in edit:
                            kind = "stack"
                        else:
                            kind = "global"
                    except Exception:
                        kind = "global"
                else:
                    kind = "global"

            if kind == "field":
                results.append(_set_field_type(edit))
            elif kind == "callsite":
                results.extend(_set_callsite_group([edit]))
            elif kind == "function":
                if not isinstance(edit.get("signature"), str) or not edit["signature"].strip():
                    results.append(dict(edit=edit, ok=False, applied=False,
                                        error="kind=function requires a nonempty signature. "
                                              "Pass the complete prototype in signature, not ty."))
                    continue
                if not edit.get("addr"):
                    results.append(dict(edit=edit, ok=False, applied=False,
                                        error="kind=function requires addr for the function entry."))
                    continue
                ea = parse_address(edit["addr"])
                func = idaapi.get_func(ea)
                tif = compat.function_signature(edit["signature"])
                if not tif.is_func():
                    results.append(dict(edit=edit, ok=False, applied=False, error="Not a function type"))
                    continue

                if not func:
                    if edit.get("preview"):
                        raise ValueError("Function preview requires an existing function")
                    seg = idaapi.getseg(ea)
                    existing = ida_typeinf.tinfo_t()
                    if not (seg and seg.type in (idaapi.SEG_CODE, idaapi.SEG_XTRN)
                            and idc.get_name(ea) and not ida_bytes.is_loaded(ea)
                            and ida_bytes.is_unknown(ida_bytes.get_flags(ea))
                            and not (ida_nalt.get_tinfo(existing, ea) and not existing.is_func())):
                        results.append({"edit": edit, "error": "Function not found"})
                        continue
                    # apply_tinfo also tries to create an instruction at this address.
                    # Store the external declaration without creating bytes or a function.
                    if not ida_nalt.set_tinfo(ea, tif):
                        raise ValueError("IDA rejected the external function signature")
                    ida_nalt.set_userti(ea)
                    results.append({"edit": edit, "addr": hex(ea), "external": True, "ok": True})
                    continue

                caller_limit = edit.get("caller_limit", 100 if edit.get("preserve_locals") else 0)
                if type(caller_limit) is not int or not 0 <= caller_limit <= 500:
                    raise ValueError("Expected caller_limit in 0..500")
                entries = [func.start_ea]
                more_callers = False
                if caller_limit:
                    for ref in idautils.CodeRefsTo(func.start_ea, False):
                        caller = ida_funcs.get_func(ref)
                        if caller and caller.start_ea not in entries:
                            if len(entries) > caller_limit:
                                more_callers = True
                                break
                            entries.append(caller.start_ea)
                protected = {} if edit.get("preserve_locals") else None
                baseline = (_capture_local_names(entries, protected) if edit.get("verify_locals")
                            or protected is not None or caller_limit else None)
                if protected is not None and (more_callers or any(isinstance(v,str) for v in baseline.values())):
                    raise ValueError("Cannot verify every selected caller. Check decompilation and caller_limit.")
                lost = []
                saved_settings = _saved_prototype_locals(func.start_ea) if protected is not None else None
                carried = (_carry_argument_names(func.start_ea, tif, lost, saved_settings)
                           if saved_settings is not None else [])
                if lost and edit.get("allow_rename") is not True:
                    results.append(dict(edit=edit, ok=False, applied=False, lost_names=lost,
                                        error="Explicit argument rename requires allow_rename=true"))
                    continue
                if edit.get("preview"):
                    start = func.start_ea
                    name = idc.get_name(start) or ida_funcs.get_func_name(start)
                    proposed = ida_typeinf.print_tinfo("", 0, 0, ida_typeinf.PRTYPE_1LINE, tif, name, "")
                    if not proposed:
                        raise ValueError("Cannot render proposed signature")
                    errors = {hex(k): v for k, v in (baseline or {}).items() if isinstance(v, str)}
                    row = dict(edit=edit, ok=not errors, addr=hex(start),
                               current_signature=idc.get_type(start), proposed_signature=proposed,
                               preserved_arguments=carried, lost_names=lost,
                               callers_selected=len(entries) - 1, more_callers=more_callers)
                    if errors:
                        row.update(error="Cannot verify local baselines", baseline_errors=errors)
                    if saved_settings is not None:
                        row["saved_local_count"] = len(saved_settings.lvvec)
                    results.append(row)
                    continue
                previous = ida_typeinf.tinfo_t()
                old_args = ida_typeinf.func_type_data_t()
                new_args = ida_typeinf.func_type_data_t()
                removing_noret = (
                    ida_nalt.get_tinfo(previous, func.start_ea)
                    and previous.get_func_details(old_args) and old_args.is_noret()
                    and tif.get_func_details(new_args) and not new_args.is_noret()
                )
                check_type_budget()
                success = ida_typeinf.apply_tinfo(func.start_ea, tif, ida_typeinf.TINFO_DEFINITE)
                if saved_settings is not None and saved_settings.lvvec:
                    restored = _check_prototype_locals(func.start_ea, saved_settings, restore=True)
                if success and removing_noret:
                    current = ida_funcs.get_func(func.start_ea)
                    if current.flags & ida_funcs.FUNC_NORET:
                        current.flags &= ~ida_funcs.FUNC_NORET
                        if not ida_funcs.update_func(current):
                            raise ValueError("Prototype saved, but IDA retained the noreturn function flag")
                    ida_auto.reanalyze_callers(current.start_ea, False)
                    ida_hexrays.mark_cfunc_dirty(current.start_ea)
                row = {"edit": edit, "ok": success, "error": None if success else "Failed to apply type"}
                if success:
                    stored = ida_typeinf.tinfo_t()
                    actual_name = idc.get_name(func.start_ea) or ida_funcs.get_func_name(func.start_ea)
                    row.update(addr=hex(func.start_ea), name=actual_name)
                    row["stored_signature"] = (ida_typeinf.print_tinfo(
                        "", 0, 0, ida_typeinf.PRTYPE_1LINE, stored, actual_name, "")
                        if ida_nalt.get_tinfo(stored, func.start_ea) else None)
                    if not row["stored_signature"] or not stored.equals_to(tif):
                        row.update(ok=False, error="Applied function signature differs on readback")
                    if protected is not None:
                        row["preserved_locals"] = _restore_protected(protected, func.start_ea)
                        row["preserved_arguments"] = carried
                        row["lost_names"] = lost
                        blocked = next((v for v in row["preserved_locals"]
                                        if v["status"] not in ("retained", "restored")), None)
                        if blocked:
                            row.update(ok=False, error=f"Cannot preserve {blocked['expected']} at "
                                       f"{blocked['local_id']}: {blocked['status']}")
                        actual, expected = ida_typeinf.func_type_data_t(), ida_typeinf.func_type_data_t()
                        if (not stored.get_func_details(actual) or not tif.get_func_details(expected)
                                or len(actual) != len(expected)):
                            row.update(ok=False, error="Cannot verify stored arguments")
                        else:
                            for i, arg in enumerate(expected):
                                if arg.name and actual[i].name != arg.name:
                                    row.update(ok=False, error=f"Argument {i} readback failed: expected "
                                               f"{arg.name!r}, observed {actual[i].name!r}")
                                    break
                    if baseline:
                        row.update(local_comparison=_compare_local_names(baseline), more_callers=more_callers)
                    if saved_settings is not None and saved_settings.lvvec:
                        _check_prototype_locals(func.start_ea, saved_settings)
                        row["saved_locals"] = dict(verified=len(saved_settings.lvvec), restored=restored)
                results.append(row)

            elif kind == "global":
                name = edit.get("name")
                named_ea = idaapi.get_name_ea(idaapi.BADADDR, name) if name else idaapi.BADADDR
                ea = parse_address(edit["addr"]) if edit.get("addr") else named_ea
                if ea == idaapi.BADADDR or (name and named_ea == idaapi.BADADDR):
                    raise ValueError(f"Global not found: {name!r}")
                if named_ea != idaapi.BADADDR and named_ea != ea:
                    raise ValueError(f"Global {name!r} is at {named_ea:#x}, not {ea:#x}")
                if not idaapi.getseg(ea) or ida_bytes.is_code(ida_bytes.get_flags(ea)):
                    raise ValueError(f"Expected a mapped data address at {ea:#x}")
                head = ida_bytes.get_item_head(ea)
                if head != ea:
                    raise ValueError(f"{ea:#x} is inside the item starting at {head:#x}")
                current_type = ida_typeinf.tinfo_t()
                has_type = ida_nalt.get_tinfo(current_type, ea)
                if has_type and current_type.is_func():
                    raise ValueError(f"{ea:#x} has a function declaration; use kind=function")

                tif = get_type_by_name(edit["ty"])
                mismatch = "expected_size" in edit and edit["expected_size"] != tif.get_size()
                observed = str(current_type) if has_type else ""
                stale = "expected_type" in edit and edit["expected_type"] != observed
                from .data_guard import flexible_record
                layout = flexible_record(ea)
                blocked = layout and not (
                    tif.get_size() == layout["physical"] and tif.is_varstruct()
                    and hex(tif.get_tid()) == layout["physical_tid"]
                )
                if blocked:
                    reason = (f"Existing flexible structure {layout['type']} at {ea:#x} has a "
                              f"{layout['header_size']}-byte header and {layout['physical']}-byte extent. "
                              "A different declaration could detach its layout or remove the original name.")
                # Applying an array over a shorter string can succeed in
                # IDA while the string stays intact with an oversized type.
                # Physical reconstruction is a separate, undoable operation.
                if (not blocked and tif.is_array() and ida_bytes.is_strlit(ida_bytes.get_flags(ea))
                        and tif.get_size() > ida_bytes.get_item_size(ea)):
                    blocked = True
                    layout = {"type": "string", "physical": ida_bytes.get_item_size(ea)}
                    reason = (f"Array extends beyond the string at {ea:#x}. "
                              "Preview define_records with the same addr and ty before rebuilding the data items.")
                # A declaration can span individually defined records. A
                # same-size replacement may change the first element's TID
                # before IDA reports that it kept the old physical extent.
                if not blocked and has_type and current_type.is_array() and tif.is_array():
                    physical = ida_bytes.get_item_size(ea)
                    declared, requested = current_type.get_size(), tif.get_size()
                    # A one-pointer request can match the head exactly while
                    # silently removing the rest of the declared pointer table.
                    shrinking_pointers = (physical < declared and requested < declared
                                          and current_type.get_array_element().is_ptr())
                    if shrinking_pointers or (physical < min(declared, requested)
                                              and ida_bytes.is_struct(ida_bytes.get_flags(ea))):
                        blocked = True
                        layout = {"type": "split_array", "physical": physical,
                                  "declared": current_type.get_size(), "requested": tif.get_size()}
                        reason = (f"Array declaration at {ea:#x} spans {current_type.get_size()} bytes "
                                  f"but the first physical record occupies {physical} bytes. "
                                  "Changing the array can detach elements or replace their types. "
                                  "Preview define_records before rebuilding the layout.")
                if edit.get("preview"):
                    preview = _global_resize_preview(ea, tif, edit.get("offset", 0), compact_refs=compact_refs)
                    if "expected_size" in edit:
                        preview.update(expected_size=edit["expected_size"], size_matches=not mismatch)
                        if mismatch:
                            preview.update(can_apply=False, warning="expected_size must match the proposed type size")
                    if "expected_type" in edit:
                        preview["type_matches"] = edit["expected_type"] == preview["current_type"]
                        if not preview["type_matches"]:
                            preview.update(can_apply=False, warning=(preview.get("warning", "") +
                                           " Stale expected_type. Refresh the global preview.").strip())
                    if blocked:
                        preview.update(can_apply=False, original_layout=layout,
                                       warning=(preview.get("warning", "") + " " + reason).strip())
                    results.append(preview)
                    continue
                if stale:
                    results.append(dict(edit=edit, ok=False, applied=False, observed_type=observed,
                                        error="Stale expected_type. Refresh the global preview."))
                    continue
                if mismatch:
                    raise ValueError(f"Expected {edit['expected_size']} bytes but {tif} occupies {tif.get_size()}")
                if blocked:
                    results.append(dict(edit=edit, addr=hex(ea), ok=False, applied=False,
                                        original_layout=layout, error=reason))
                    continue
                old_name = idc.get_name(ea) if ida_bytes.has_user_name(ida_bytes.get_flags(ea)) else ""
                applied, reference_slot = _apply_global_tinfo(ea, tif)
                if old_name and idc.get_name(ea) != old_name:
                    from .api_modify import _set_symbol_name
                    _set_symbol_name(ea, old_name)
                saved_type = ida_typeinf.tinfo_t()
                has_type = ida_nalt.get_tinfo(saved_type, ea)
                physical = ida_bytes.get_item_size(ea)
                # apply_tinfo can create the correct data item but store a flat
                # array. Preserve the requested dimensions on that same item.
                if (applied and has_type and saved_type != tif and tif.is_array()
                        and tif.get_array_element().is_array() and saved_type.is_array()
                        and physical == tif.get_size() == saved_type.get_size()
                        and tif.get_final_element() == saved_type.get_final_element()):
                    ida_nalt.set_tinfo(ea, tif)
                    has_type = ida_nalt.get_tinfo(saved_type, ea)
                verified = applied and has_type and saved_type == tif
                # set_tinfo preserves references but does not mark the declaration
                # definite. Only promote an exact readback of an explicit edit.
                if verified and (reference_slot is not None or tif.is_array()):
                    if not ida_nalt.is_userti(ea):
                        ida_nalt.set_userti(ea)
                    verified = ida_nalt.is_userti(ea)
                size = saved_type.get_size() if has_type else None
                result = {
                    "edit": edit,
                    "addr": hex(ea),
                    "name": idc.get_name(ea),
                    "declared_size": size,
                    "stored_type": str(saved_type) if has_type else None,
                    "physical_size": physical,
                    "declaration_verified": verified,
                    "layout_matches": verified and size == physical,
                    "ok": verified,
                    "error": None if verified else "Could not verify the requested global type",
                }
                if old_name and result["name"] != old_name:
                    result.update(ok=False, name_changed={"from": old_name, "to": result["name"]},
                                  error="Could not restore the user-defined global name")
                if verified and reference_slot is not None:
                    result["preserved_reference_at"] = hex(reference_slot)
                    if size != physical:
                        result["warning"] = "The aggregate declaration spans existing data items. Their outgoing references retain their original source addresses."
                elif verified and size != physical:
                    result.update(ok=False, error="Declaration saved but physical item size differs")
                    result["warning"] = (
                        "The declaration was saved, but its size differs from the IDA data item. "
                        "Inspect the item and its references with preview=true."
                    )
                results.append(result)

            elif kind == "local":
                func = idaapi.get_func(parse_address(edit["addr"]))
                if not func:
                    results.append({"edit": edit, "error": "Function not found"})
                    continue

                resolved = bound.get(i, edit)
                if isinstance(resolved, str):
                    raise ValueError(resolved)
                if i in bound and "observed_at" in resolved:
                    results.append(dict(edit=edit, ok=False, **resolved))
                    continue
                ea = func.start_ea
                baseline = baselines.get(i) if local_only and ea in updated_functions else None
                result = _set_local_type(ea, resolved, guard_frame=not in_transaction,
                                         protected=in_transaction, baseline=baseline, verified=local_cache)
                if result.get("ok"):
                    updated_functions.add(ea)
                results.append(dict(result, edit=edit))

            elif kind == "stack":
                results.append(_set_stack_type(edit))

            else:
                results.append(dict(edit=edit, ok=False, applied=False, error=f"Unknown kind: {kind}"))

        except (CancelledError, IDASyncError):
            raise
        except _LocalTypeMismatch as exc:
            results.append(dict(edit=edit, ok=False, error=str(exc), **exc.details))
        except Exception as e:
            results.append({"edit": edit, "ok": False, "error": str(e)})

    return results


def _infer_type_at(ea):
    unknown = (None, None, "none")
    if not idaapi.getseg(ea) or ida_bytes.get_item_head(ea) != ea:
        return unknown

    tif = ida_typeinf.tinfo_t()
    if ida_nalt.get_tinfo(tif, ea):
        confidence = "high" if ida_nalt.is_userti(ea) else "medium"
        return str(tif), "existing", confidence

    flags = ida_bytes.get_flags(ea)
    data = ida_bytes.is_data(flags) and not ida_bytes.is_align(flags)
    func = ida_funcs.get_func(ea)
    if not data and not (func and func.start_ea == ea):
        return unknown

    evidence = compat.guess_tinfo_source(tif, ea)
    if evidence:
        method, confidence = evidence
        return str(tif), method, confidence

    if data:
        size = ida_bytes.get_item_size(ea)
        if size > 0:
            widths = {1: "uint8_t", 2: "uint16_t", 4: "uint32_t", 8: "uint64_t"}
            return widths.get(size, f"uint8_t[{size}]"), "size_based", "low"
    return unknown


@tool
@idasync
def infer_types(
    addrs: Annotated[list[str] | str, "Addresses to infer types for"],
) -> list[dict]:
    """Read the stored type or infer one at an exact function or data start.

    Reports the source as existing, ida, hexrays or size_based. Explicit IDB
    declarations have high confidence. Only defined data items can use their
    size as a fallback. Unmapped addresses, item interiors and untyped
    instructions within a function return a null type with confidence none."""
    results = []
    for addr in normalize_list_input(addrs):
        row = {"addr": addr}
        try:
            inferred_type, method, confidence = _infer_type_at(parse_address(addr))
        except Exception as exc:
            inferred_type, method, confidence = None, None, "none"
            row["error"] = str(exc)
        row.update(inferred_type=inferred_type, method=method, confidence=confidence)
        results.append(row)
    return results


# ============================================================================
# Enum Upsert — idempotent enum creation/update
# ============================================================================


def _parse_enum_value(raw) -> int:
    """Parse an enum member value from int, str ('0x...', decimal), or None."""
    if raw is None:
        raise ValueError("Enum member value is required")
    if isinstance(raw, int):
        return raw
    s = str(raw).strip()
    if s.startswith("0x") or s.startswith("0X"):
        return int(s, 16)
    return int(s)


@tool
@idasync
def enum_upsert(
    queries: Annotated[list[dict] | dict,
        "Enum upsert: name, members [{name, value}], bitfield (optional bool)"],
) -> list[dict]:
    """Create or extend local enums in an idempotent way. Creates the enum if
    it doesn't exist, then upserts each member: skips if name+value already match,
    reports conflict if name or value collides with a different entry. Never
    destructively replaces existing members. A signed value and its bit pattern
    at the enum's width identify the same member."""
    queries = normalize_dict_list(queries)
    results = []

    for query in queries:
        enum_name = str(query.get("name", "") or "").strip()
        members = normalize_dict_list(query.get("members"))
        bitfield = bool(query.get("bitfield", False))

        if not enum_name:
            results.append({"name": enum_name, "error": "Enum name is required"})
            continue
        if not members or members == [{}]:
            results.append({"name": enum_name, "error": "At least one member is required"})
            continue

        try:
            enum_id = idc.get_enum(enum_name)
            created = enum_id == idc.BADADDR
            if created:
                enum_id = idc.add_enum(idc.BADADDR, enum_name, 0)
                if enum_id == idc.BADADDR:
                    results.append({"name": enum_name, "error": f"Failed to create enum: {enum_name}"})
                    continue

            if bool(idc.is_bf(enum_id)) != bitfield and not created:
                results.append({"name": enum_name, "enum_id": hex(enum_id),
                                "error": f"Enum bitfield mismatch for {enum_name}"})
                continue
            if created and bitfield:
                idc.set_enum_bf(enum_id, True)

            member_results = []
            created_count = skipped_count = conflict_count = 0

            for member in members:
                member_name = str(member.get("name", "") or "").strip()
                if not member_name:
                    member_results.append({"name": "", "error": "Member name is required"})
                    conflict_count += 1
                    continue
                try:
                    value = _parse_enum_value(member.get("value"))
                    enum_type = ida_typeinf.tinfo_t()
                    if not enum_type.get_type_by_tid(enum_id):
                        raise ValueError(f"Could not read enum {enum_name}")
                    # The SDK truncates new members even when it reports success.
                    mask = enum_type.calc_enum_mask()
                    if not -((mask + 1) // 2) <= value <= mask:
                        raise ValueError(f"Value conflict: {value} exceeds {mask.bit_length()} bits")
                except Exception as exc:
                    member_results.append({"name": member_name, "error": str(exc)})
                    conflict_count += 1
                    continue

                existing_mid = idc.get_enum_member_by_name(member_name)
                if existing_mid != idc.BADADDR:
                    existing_enum = idc.get_enum_member_enum(existing_mid)
                    existing_value = idc.get_enum_member_value(existing_mid)
                    comparable_value = value & mask
                    if existing_enum == enum_id and existing_value == comparable_value:
                        member_results.append({"name": member_name, "value": value, "skipped": True})
                        skipped_count += 1
                        continue
                    member_results.append({
                        "name": member_name, "value": value,
                        "error": f"Name conflict: {member_name} exists with value {existing_value}",
                    })
                    conflict_count += 1
                    continue

                existing_const = idc.get_enum_member(enum_id, value, 0, -1)
                if existing_const != -1:
                    existing_name = idc.get_enum_member_name(existing_const) or ""
                    if existing_name == member_name:
                        member_results.append({"name": member_name, "value": value, "skipped": True})
                        skipped_count += 1
                        continue
                    member_results.append({
                        "name": member_name, "value": value,
                        "error": f"Value conflict: {value} belongs to {existing_name}",
                    })
                    conflict_count += 1
                    continue

                try:
                    signed = enum_type.is_signed()
                    compat.SDK.add_enum_member(enum_type, member_name, value)
                    if enum_type.is_signed() != signed:
                        sign = ida_typeinf.type_signed if signed else ida_typeinf.type_unsigned
                        if enum_type.set_enum_sign(sign) != ida_typeinf.TERR_OK:
                            compat.SDK.remove_enum_member(enum_type, member_name)
                            raise ValueError(f"Could not preserve signedness of {enum_name}")
                except (ValueError, OverflowError, TypeError) as exc:
                    member_results.append({"name": member_name, "value": value, "error": str(exc)})
                    conflict_count += 1
                    continue
                member_results.append({"name": member_name, "value": value, "created": True})
                created_count += 1

            result_dict: dict = {
                "name": enum_name, "enum_id": hex(enum_id), "created": created,
                "bitfield": bitfield, "members": member_results,
                "summary": {"created": created_count, "skipped": skipped_count, "conflicts": conflict_count},
            }
            if conflict_count > 0:
                result_dict["error"] = f"{conflict_count} member conflict(s)"
            results.append(result_dict)
        except Exception as exc:
            results.append({"name": enum_name, "error": str(exc)})

    return results
