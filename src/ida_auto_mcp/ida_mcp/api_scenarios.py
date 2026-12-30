"""Additional recovery tools with explicit object selection and readback."""

import ida_bytes
import ida_ida
import ida_nalt
import ida_typeinf as ti
import idautils

from . import api_formats, compat
from .rpc import tool
from .sync import IDAError, idasync, operation_progress
from .utils import get_type_by_name, parse_address


@tool
@idasync
def table_convention(
    struct: str, convention: str, fields: list[str] | None = None, source: str = "", preview: bool = True
) -> dict:
    """Change the calling convention of a whole record of callback pointers or selected fields. Optionally require a source convention. Preserve all remaining member metadata and validate the saved layout and signatures. Supported x86 conventions are stdcall, fastcall, thiscall and cdecl."""
    choices = {k: getattr(ti, "CM_CC_" + k.upper()) for k in ("cdecl", "stdcall", "fastcall", "thiscall")}
    if (
        ida_ida.inf_get_procname() != "metapc"
        or convention not in choices
        or (source and source not in choices)
    ):
        raise IDAError("Expected a supported x86 convention")
    record = get_type_by_name(struct)
    layout = ti.udt_type_data_t()
    if not record.is_struct() or not record.get_udt_details(layout):
        raise IDAError("Select a complete structure")
    shape = [(m.name, m.offset, m.size) for m in layout]
    wanted = {}
    rows = []
    selected = None if fields is None else set(fields)
    if selected is not None and not selected.issubset({m.name for m in layout if m.type.is_funcptr()}):
        raise IDAError("Unknown or non-callable field")
    for i, m in enumerate(layout):
        if not m.type.is_funcptr() or selected is not None and m.name not in selected:
            continue
        d = ti.func_type_data_t()
        if not m.type.get_pointed_object().get_func_details(d, ti.GTD_NO_ARGLOCS):
            raise IDAError(m.name)
        old = compat.SDK.calling_convention(d)
        if old == choices[convention] or source and old != choices[source]:
            continue
        if d.is_vararg_cc() or compat.SDK.user_convention(d) or old not in choices.values():
            raise IDAError(f"Unsupported field convention in {m.name}")
        compat.SDK.set_convention(d, choices[convention])
        f, p = ti.tinfo_t(), ti.tinfo_t()
        if not f.create_func(d) or not p.create_ptr(f) or p.get_size() * 8 != m.size:
            raise IDAError(f"Cannot safely rebuild {m.name}")
        wanted[i] = p
        rows.append(dict(field=m.name, offset=m.offset // 8, before=str(m.type), after=str(p)))
    result = dict(changes=rows, total=len(rows), applied=False, preview=preview)
    if preview or not rows:
        return result

    def commit():
        snapshot = ti.udt_type_data_t()
        if not record.get_udt_details(snapshot):
            raise IDAError("Type disappeared")
        for i, p in wanted.items():
            snapshot[i].type = p
        replacement = ti.tinfo_t()
        if (
            not replacement.create_udt(snapshot, record.get_realtype())
            or replacement.get_size() != record.get_size()
        ):
            raise IDAError("Cannot preserve layout")
        rc = replacement.set_named_type(None, struct, ti.NTF_REPLACE)
        if rc != ti.TERR_OK:
            raise IDAError(ti.tinfo_errstr(rc))
        actual = ti.udt_type_data_t()
        if (
            not get_type_by_name(struct).get_udt_details(actual)
            or [(m.name, m.offset, m.size) for m in actual] != shape
        ):
            raise IDAError("Member layout changed")
        for i, m in enumerate(actual):
            if not m.type.equals_to(wanted.get(i, layout[i].type)):
                raise IDAError(f"Readback failed for {m.name}")

    return api_formats._undoable(result, commit)


@tool
@idasync
def join_string_items(start: str, end: str, preview: bool = True, require_refs: bool = True) -> dict:
    """Find printable NUL-terminated UTF-8 strings split into 1/2/4/8 byte items, such as chunks compared by code. Report code references. Refuse protected names, explicit types, instruction bytes and unrelated data. Apply only to the reviewed range (end exclusive, up to 1 MiB)."""
    lo, hi = parse_address(start), parse_address(end)
    if not 1 <= hi - lo <= 1048576:
        raise IDAError("Invalid byte range")
    data = ida_bytes.get_bytes(lo, hi - lo)
    if not data or len(data) != hi - lo:
        raise IDAError("Range must be loaded")
    rows = []
    pos = lo
    while pos < hi:
        operation_progress(pos)
        parts = []
        refs = set()
        protected = False
        cursor = pos
        while cursor < hi and cursor - pos < 4096:
            flags = ida_bytes.get_flags(cursor)
            width = ida_bytes.get_item_size(cursor)
            if (
                not ida_bytes.is_data(flags)
                or not ida_bytes.is_head(flags)
                or width not in (1, 2, 4, 8)
                or ida_bytes.is_strlit(flags)
                or cursor + width > hi
            ):
                break
            # A protected fragment rules out the entire run, including any
            # otherwise printable suffix after that fragment.
            protected |= (
                ida_bytes.has_user_name(flags)
                or ida_bytes.has_cmt(flags)
                or ida_nalt.has_ti(cursor)
                or ida_bytes.is_off(flags, 0)
                or (flags & ida_bytes.DT_TYPE)
                not in (ida_bytes.FF_BYTE, ida_bytes.FF_WORD, ida_bytes.FF_DWORD, ida_bytes.FF_QWORD)
            )
            parts.append(width)
            refs.update(x for x in idautils.DataRefsTo(cursor) if ida_bytes.is_code(ida_bytes.get_flags(x)))
            cursor += width
            if 0 in data[cursor - lo - width : cursor - lo]:
                break
        if not protected and len(parts) >= 2 and (refs or not require_refs):
            raw = data[pos - lo : cursor - lo]
            if raw.endswith(b"\0") and b"\0" not in raw[:-1]:
                try:
                    value = raw[:-1].decode("utf-8")
                except UnicodeDecodeError:
                    value = ""
                if len(value) >= 3 and value.isprintable():
                    rows.append(
                        dict(addr=hex(pos), widths=parts, text=value, refs=list(map(hex, sorted(refs))))
                    )
        pos = max(pos + ida_bytes.get_item_size(pos), cursor)
    result = dict(rows=rows, applied=False, preview=preview)
    if preview or not rows:
        return result

    def commit():
        for row in rows:
            ea = int(row["addr"], 0)
            n = sum(row["widths"])
            if not ida_bytes.del_items(ea, ida_bytes.DELIT_SIMPLE, n) or not ida_bytes.create_strlit(
                ea, n, 0
            ):
                raise IDAError("Cannot create string")
            if not ida_bytes.is_strlit(ida_bytes.get_flags(ea)) or ida_bytes.get_item_size(ea) != n:
                raise IDAError("Unexpected string extent")

    return api_formats._undoable(result, commit)


@tool
@idasync
def resolve_virtual_call(site: str, table: str, preview: bool = True) -> dict:
    """Resolve a raw method call via a dereferenced receiver such as (*self->current)->vtbl. Require a matching receiver, exact constant slot offset, base table prefix and function pointer signature. Confirm in fresh pseudocode. Persists an IDB-local Hex-Rays repair and operand type, undoable as one edit."""
    import ida_hexrays as h
    from . import api_workflow as w, api_types, ctree_repairs

    address = parse_address(site)
    cf = w._tree(address)
    found = [i.cexpr for i in cf.treeitems if i.op == h.cot_call and i.ea == address]
    row = ctree_repairs.virtual_slot(found[0], table) if len(found) == 1 else None
    if not row:
        return dict(applied=False, reason="No unambiguous matching virtual slot")
    result = dict(row, preview=preview, applied=False, before=found[0].dstr())
    if preview:
        return result

    def commit():
        edit = dict(kind="callsite", addr=site, ty=row["ty"])
        r = api_types.set_type.__wrapped__(edit)[0]
        if not r.get("ok"):
            raise IDAError(r.get("error", "Operand readback failed"))
        ctree_repairs.save(cf.entry_ea, "virtual", [row])
        after = w._tree(cf.entry_ea)
        calls = [i.cexpr for i in after.treeitems if i.op == h.cot_call and i.ea == address]
        if (
            len(calls) != 1
            or calls[0].x.op != h.cot_memptr
            or "->" + row["slot"] + "(" not in calls[0].dstr()
        ):
            raise IDAError("Named slot not visible in fresh pseudocode")
        result["after"] = calls[0].dstr()

    return api_formats._undoable(result, commit)


@tool
@idasync
def repair_status(addrs: str | list[str], timeout_sec: int = 120) -> dict:
    """Check IDB-local Hex-Rays repairs against fresh trees. Report active and inactive sites, stale bytes, missing type or operand evidence and stored size. site_warnings preserves native warnings at repair sites. unverified_switch_context lists legacy nested loops without saved selector metadata. unused_stack_inputs identifies ESP locals without remaining tree uses after verified stack address repairs. Requires the plugin after reopening. Does not rewrite the saved records."""
    from . import api_workflow, ctree_repairs

    items = [addrs] if isinstance(addrs, str) else addrs
    if not 1 <= len(items) <= 100 or any(not item.strip() for item in items):
        raise IDAError("Select 1..100 functions")
    entries, _ = api_workflow._entries(items, 0, 100)
    rows, checked = [], {}
    for ea in entries:
        if ea not in checked:
            operation_progress(ea)
            checked[ea] = ctree_repairs.status(ea)
        rows.append(checked[ea])
    return dict(rows=rows, inactive=sum(len(r["inactive"]) for r in rows))
