"""Scoped recovery edits. Validation and writes run on the owning IDA thread."""
from typing import Annotated

import ida_auto
import ida_bytes
import ida_funcs
import ida_hexrays as hx
import ida_ida
import ida_idaapi
import ida_name
import ida_nalt
import ida_segment
import ida_typeinf
import idautils
import idc

from . import api_core, api_modify, api_types, compat
from .rpc import tool
from .sync import guard_records
from .sync import CancelledError, IDAError, IDASyncError, idasync
from .utils import parse_address, decompile_checked, get_type_by_name, local_id


def _entry(ea):
    func = ida_funcs.get_func(ea)
    if not func or func.start_ea != ea:
        raise ValueError(f"Expected a function entry at {ea:#x}")
    return func


def _flags(ea, library, noreturn, preview):
    func = _entry(ea)
    old = new = func.flags
    if library is None and noreturn is None:
        raise ValueError("Specify library or noreturn")
    for value, mask in ((library, ida_funcs.FUNC_LIB), (noreturn, ida_funcs.FUNC_NORET)):
        if value is not None:
            if type(value) is not bool:
                raise ValueError("Flags must be booleans")
            new = new | mask if value else new & ~mask
    if not preview and old != new:
        if not idc.set_func_attr(ea, idc.FUNCATTR_FLAGS, new):
            raise ValueError("IDA rejected the flags")
        if (old ^ new) & ida_funcs.FUNC_NORET:
            ida_auto.reanalyze_callers(ea, False)
        hx.mark_cfunc_dirty(ea)
        if (_entry(ea).flags ^ new) & (ida_funcs.FUNC_LIB | ida_funcs.FUNC_NORET):
            raise ValueError("Flag readback mismatch")
    return dict(addr=hex(ea), ok=True, before=old, after=new, library=bool(new & ida_funcs.FUNC_LIB),
                noreturn=bool(new & ida_funcs.FUNC_NORET), applied=not preview and old != new)


@tool
@idasync
def set_func_flags(addrs: str | list[str], library: bool | None = None,
                   noreturn: bool | None = None, preview: bool = True) -> dict:
    """Defaults to preview. Pass preview=false to write. Preview or update FUNC_LIB and FUNC_NORET on 1..100 exact entries. Omitted flags are preserved. Check prototypes and callers before changing noreturn."""
    items = [addrs] if isinstance(addrs, str) else addrs
    if not 1 <= len(items) <= 100:
        raise IDAError("Expected 1..100 entries")
    rows = []
    for addr in items:
        try:
            rows.append(_flags(parse_address(addr), library, noreturn, preview))
        except (ValueError, IDAError) as exc:
            rows.append(dict(addr=addr, ok=False, error=str(exc)))
    return dict(result=rows, status="preview" if preview else "completed",
                **({"hint": "Pass preview=false to write the proposed flags."} if preview else {}))


def _annotation(item, dry_run, policy, reserved, protected_batch=False):
    fields = {"name", "ty", "signature", "comment", "library", "noreturn", "func_comment"}
    if not fields.intersection(item) or set(item) - fields - {"addr", "expected_name", "preserve_locals", "caller_limit"}:
        raise ValueError("Missing or unsupported annotation fields")
    options = {k: item[k] for k in ("preserve_locals","caller_limit") if k in item}
    if options and "signature" not in item:
        raise ValueError("Local preservation requires a function signature")
    if type(options.get("preserve_locals",False)) is not bool:
        raise ValueError("Expected boolean preserve_locals")
    if type(options.get("caller_limit",0)) is not int or not 0 <= options.get("caller_limit",0) <= 500:
        raise ValueError("Expected caller_limit in 0..500")
    ea = parse_address(item["addr"])
    flags = ida_bytes.get_flags(ea)
    if not ida_bytes.is_mapped(ea) or ida_bytes.get_item_head(ea) != ea:
        raise ValueError("Expected a mapped item head")
    func = ida_funcs.get_func(ea)
    if set(item) & {"signature", "library", "noreturn", "func_comment"}:
        _entry(ea)
    if "ty" in item and (func or ida_bytes.is_code(flags)):
        raise ValueError("ty is for global data. Use signature at a function entry")
    current = ida_name.get_ea_name(ea)
    if item.get("expected_name", current) != current:
        raise ValueError(f"Stale expected_name, found {current!r}")
    before = {"name": current, "comment": ida_bytes.get_cmt(ea, False) or "",
              "signature" if func else "ty": idc.get_type(ea)}
    if func:
        before.update(func_comment=ida_funcs.get_func_cmt(func, False) or "", library=bool(func.flags & ida_funcs.FUNC_LIB), noreturn=bool(func.flags & ida_funcs.FUNC_NORET))
    edits = {k: item[k] for k in before if k in item and before[k] != item[k]}
    if "name" in edits:
        name = edits["name"]
        if not name or ida_name.validate_name(name, ida_name.VNT_IDENT) != name:
            raise ValueError("Invalid name")
        if ida_name.get_name_ea(ida_idaapi.BADADDR, name) not in (ea, ida_idaapi.BADADDR) or name in reserved:
            raise ValueError("Name already in use")
    if any(not isinstance(edits[k], str) for k in ("comment", "func_comment") if k in edits):
        raise ValueError("Expected a comment string")
    if "library" in edits or "noreturn" in edits:
        _flags(ea, edits.get("library"), edits.get("noreturn"), True)
    type_edit = None
    if "signature" in edits:
        wanted = compat.function_signature(edits["signature"])
        if not wanted.is_func():
            raise ValueError("Invalid signature")
        current_type = ida_typeinf.tinfo_t()
        if (ida_nalt.is_userti(ea) and ida_nalt.get_tinfo(current_type, ea)
                and api_types.same_signature(current_type, wanted)):
            edits.pop("signature")
        else:
            type_edit = dict(addr=hex(ea), kind="function", signature=edits["signature"], **options)
    if "ty" in edits:
        tif = get_type_by_name(edits["ty"])
        if not 0 < tif.get_size() <= ida_segment.getseg(ea).end_ea - ea:
            raise ValueError("Global size outside segment")
        current_type = ida_typeinf.tinfo_t()
        if (ida_nalt.is_userti(ea) and ida_nalt.get_tinfo(current_type, ea)
                and current_type.equals_to(tif) and str(current_type)==str(tif)
                and ida_bytes.get_item_size(ea)==tif.get_size()):
            edits.pop("ty")
        else:
            type_edit = dict(addr=hex(ea), kind="global", ty=edits["ty"])
    protected = {"func_comment": bool(before.get("func_comment")), "name": ida_bytes.has_user_name(flags) and "expected_name" not in item, "comment": bool(before["comment"]),
                 "ty": ida_nalt.is_userti(ea), "signature": ida_nalt.is_userti(ea)}
    conflicts = [k for k in edits if protected.get(k)]
    row = dict(addr=hex(ea), before=before, changes=edits, conflicts=conflicts, applied=[], ok=True)
    if conflicts and policy == "skip":
        return dict(row, ok=False, skipped=True)
    if "name" in edits:
        reserved.add(edits["name"])
    if dry_run:
        return row
    try:
        if type_edit:
            if protected_batch and type_edit.get("preserve_locals"):
                result=api_types._edit_types([type_edit])[0]
            else:
                result = api_types.set_type.__wrapped__(type_edit)[0]
            row["type_result"] = result
            if not result.get("ok"):
                raise ValueError(result.get("error") or "Type readback failed")
            row["applied"].append("signature" if "signature" in edits else "ty")
        if "name" in edits:
            error = api_modify._set_symbol_name(ea, edits["name"])
            if error or ida_name.get_ea_name(ea) != edits["name"]:
                raise ValueError(error or "Name readback failed")
            api_core.invalidate_funcs_cache()
            api_core.invalidate_globals_cache()
            if func:
                hx.mark_cfunc_dirty(func.start_ea)
            row["applied"].append("name")
        if "library" in edits or "noreturn" in edits:
            _flags(ea, edits.get("library"), edits.get("noreturn"), False)
            row["applied"].extend(k for k in ("library", "noreturn") if k in edits)
        if "func_comment" in edits:
            if not ida_funcs.set_func_cmt(_entry(ea), edits["func_comment"], False):
                raise ValueError("Function comment rejected")
            if (ida_funcs.get_func_cmt(_entry(ea), False) or "") != edits["func_comment"]:
                raise ValueError("Function comment readback failed")
            row["applied"].append("func_comment")
        if "comment" in edits:
            result = api_modify.set_comments.__wrapped__({"addr": hex(ea), "comment": edits["comment"]})[0]
            row["comment_result"] = result
            if (ida_bytes.get_cmt(ea, False) or "") != edits["comment"]:
                raise ValueError("Comment readback failed")
            row["applied"].append("comment")
    except (CancelledError, IDASyncError):
        raise
    except Exception as exc:
        row.update(ok=False, error=str(exc))
    return row


@tool
@idasync
@guard_records
def apply_annotations(
    items: Annotated[list[dict], "1..100 rows. Each takes addr and optional name, expected_name, signature (function), preserve_locals and caller_limit (0..500 for signature changes), ty (global), library, noreturn, comment (instruction), func_comment."],
    dry_run: Annotated[bool, "Defaults to true (preview only). Pass false to write."] = True, on_conflict: str = "skip", undo_on_error: bool = False,
    timeout_sec: Annotated[int, "IDA execution budget in seconds (1..900). Set explicitly for large jobs."] = 120,
) -> dict:
    """Preview by default. Pass dry_run=false to write. skip protects user names unless expected_name matches, and always protects existing types and comments. overwrite replaces them. With undo_on_error=true require an IDA undo point and attempt rollback on a failed row. Check rolled_back. Pass undo_token to undo_annotations before any other edits."""
    if not 1 <= len(items) <= 100 or on_conflict not in ("skip", "overwrite"):
        raise IDAError("Expected 1..100 items and skip or overwrite")
    rows, reserved = [], set()
    token = None
    if not dry_run and undo_on_error:
        import ida_undo
        import uuid
        token = "ida-auto-mcp-" + uuid.uuid4().hex
        if not compat.SDK.create_undo(ida_undo, token):
            raise IDAError("IDA undo is unavailable. No edits made.")
    for i, item in enumerate(items):
        try:
            rows.append(_annotation(item, dry_run, on_conflict, reserved,protected_batch=bool(token)))
        except (CancelledError, IDASyncError):
            raise
        except Exception as exc:
            rows.append(dict(index=i, ok=False, error=str(exc)))
        if token and not rows[-1]["ok"]:
            break
    result = dict(dry_run=dry_run, ok=all(row["ok"] for row in rows), results=rows)
    if dry_run:
        for row in rows:
            row["would_apply"] = list(row["changes"]) if row.get("ok") else []
            row["valid"] = row.pop("ok")
            row["status"] = "preview" if row["valid"] else "blocked"
        result.update(valid=result.pop("ok"), status="preview", hint="No writes. Pass dry_run=false to apply.", applied_count=0)
    else:
        result.update(status="completed" if result["ok"] else "failed",
                      applied_count=sum(bool(row.get("applied")) for row in rows))
    if token and compat.SDK.finish_undo(ida_undo, token) == compat.SDK.current_undo(ida_undo):
        if result["ok"]:
            result["undo_token"] = token
        else:
            result["rolled_back"] = _undo(token)
            if result["rolled_back"]:
                result.update(status="rolled_back", applied_count=0)
    elif token:
        result.update(rolled_back=False, undo_unavailable=True)
    return result


def _undo(token):
    import ida_undo
    if not token.startswith("ida-auto-mcp-") or compat.SDK.current_undo(ida_undo) != token:
        raise IDAError("Undo point is stale or no longer at the top")
    compat.SDK.finish_undo(ida_undo, None)
    ok = ida_undo.perform_undo()
    if ok:
        # A cache refresh failure cannot undo the native undo itself.
        for refresh in (api_core.invalidate_funcs_cache, api_core.invalidate_globals_cache,
                        api_types._invalidate_type_users):
            try:
                refresh()
            except Exception:
                import logging
                logging.getLogger(__name__).exception("Cache refresh failed after undo")
    return ok


@tool
@idasync
def undo_annotations(undo_token: str) -> dict:
    """Undo the last guarded edit only while its exact token is still the top IDA undo label. Any intervening edit invalidates the request."""
    return dict(rolled_back=_undo(undo_token))


@tool
@idasync
def edit_func(addr: str, action: str, end: str = "", tail_start: str = "", preview: bool = True, new_start: str = "") -> dict:
    """Preview or apply move_start (new_start), resize (end), delete (remove function metadata), append_tail or remove_tail. addr must be an entry, end is exclusive. No instruction or byte deletion."""
    ea = parse_address(addr)
    func = _entry(ea)
    chunks = list(idautils.Chunks(ea))
    start = parse_address(tail_start) if tail_start else ea
    stop = parse_address(end) if end else None
    destination = parse_address(new_start) if new_start else ea
    if bool(new_start) != (action == "move_start"):
        raise IDAError("Use new_start only with move_start")
    if action == "move_start":
        if (destination >= func.end_ea or destination < ida_segment.getseg(ea).start_ea
                or not ida_bytes.is_code(ida_bytes.get_flags(destination))
                or (destination < ea and ida_funcs.get_fchunk(destination))):
            raise IDAError("Expected an instruction in the same segment outside other functions")
    if action not in {"move_start", "resize", "delete", "append_tail", "remove_tail"}:
        raise IDAError("Unknown function edit")
    if bool(tail_start) != action.endswith("_tail") or bool(end) != (action in {"resize", "append_tail"}):
        raise IDAError("Pass tail_start for tail edits and end only for resize or append_tail")
    if action == "remove_tail" and (start == ea or start not in dict(chunks)):
        raise IDAError("No matching tail on this function")
    if stop is not None:
        seg = ida_segment.getseg(start)
        if not seg or not start < stop <= seg.end_ea or ida_bytes.get_item_head(stop - 1) + ida_bytes.get_item_size(stop - 1) != stop:
            raise IDAError("Expected a complete item range in one segment")
        if not ida_bytes.is_code(ida_bytes.get_flags(start)):
            raise IDAError("Expected an instruction at the range start")
        if action == "append_tail" and start in dict(chunks):
            raise IDAError("Chunk already belongs to this function")
    if not preview:
        if action == "move_start":
            ok = ida_funcs.set_func_start(ea, destination) == ida_funcs.MOVE_FUNC_OK
        elif action == "resize":
            ok = ida_funcs.set_func_end(ea, stop)
        elif action == "delete":
            ok = ida_funcs.del_func(ea)
        elif action == "append_tail":
            ok = ida_funcs.append_func_tail(func, start, stop)
        else:
            ok = ida_funcs.remove_func_tail(func, start)
        if not ok:
            raise IDAError(f"IDA rejected {action}")
        api_core.invalidate_funcs_cache()
        hx.mark_cfunc_dirty(ea)
    current = ea if preview else destination
    after = list(idautils.Chunks(current)) if ida_funcs.get_func(current) else []
    verified = {"move_start": destination in dict(after), "resize": dict(after).get(ea) == stop, "delete": not after,
                "append_tail": (start, stop) in after, "remove_tail": start not in dict(after)}
    return dict(addr=hex(ea), action=action, applied=not preview, ok=preview or verified[action],
                before=[[hex(a), hex(b)] for a, b in chunks], current=[[hex(a), hex(b)] for a, b in after])


_PERMS = dict(r=ida_segment.SEGPERM_READ, w=ida_segment.SEGPERM_WRITE, x=ida_segment.SEGPERM_EXEC)


def _segment(seg):
    return dict(start=hex(seg.start_ea), end=hex(seg.end_ea), name=ida_segment.get_segm_name(seg),
                permissions="".join(k for k, mask in _PERMS.items() if seg.perm & mask),
                bits=16 << seg.bitness, segment_class=ida_segment.get_segm_class(seg))


@tool
@idasync
def segments(action: str = "list", start: str = "", end: str = "", name: str = "",
             permissions: str | None = None, segment_class: str = "", preview: bool = True,
             offset: int = 0, count: int = 100) -> dict:
    """List, create or edit segments. Create takes start, exclusive end, name, optional permissions (rwx) and segment_class. Edit at exact start changes metadata only. Writes require preview=false."""
    if action == "list":
        if offset < 0 or not 1 <= count <= 500:
            raise IDAError("Expected offset >= 0 and count 1..500")
        total = ida_segment.get_segm_qty()
        last = min(total, offset + count)
        return dict(total=total, next_offset=last if last < total else None,
                    segments=[_segment(ida_segment.getnseg(i)) for i in range(offset, last)])
    if action not in {"create", "edit"} or not start:
        raise IDAError("Expected create or edit and start")
    if permissions is not None and set(permissions) - set(_PERMS):
        raise IDAError("Expected a combination of r, w and x")
    ea = parse_address(start)
    seg = ida_segment.getseg(ea)
    if name:
        existing = ida_segment.get_segm_by_name(name)
        if existing and existing.start_ea != ea:
            raise IDAError("Segment name already in use")
    if action == "create":
        stop = parse_address(end)
        following = ida_segment.get_next_seg(ea)
        if not name or ea < 0 or not ea < stop <= ida_idaapi.BADADDR or seg or (following and following.start_ea < stop):
            raise IDAError("Expected a name and a valid non-overlapping address range")
        permissions = "rw" if permissions is None else permissions
        segment_class = segment_class or "DATA"
        before = None
    else:
        if not seg or seg.start_ea != ea or end or not (name or segment_class or permissions is not None):
            raise IDAError("Specify an existing start and metadata, without end")
        before = _segment(seg)
        stop = seg.end_ea
    if preview:
        return dict(ok=True, applied=False, before=before, start=hex(ea), end=hex(stop),
                    name=name, permissions=permissions, segment_class=segment_class)
    if action == "create":
        seg = ida_segment.segment_t()
        seg.start_ea, seg.end_ea = ea, stop
        seg.bitness = 2 if ida_ida.inf_is_64bit() else int(ida_ida.inf_is_32bit_exactly())
        seg.sel = ida_segment.setup_selector(0)
        seg.perm = sum(_PERMS[k] for k in set(permissions))
        if not ida_segment.add_segm_ex(seg, name, segment_class, ida_segment.ADDSEG_QUIET | ida_segment.ADDSEG_NOSREG):
            raise IDAError("IDA rejected segment creation")
    else:
        if name and not ida_segment.set_segm_name(seg, name):
            raise IDAError("IDA rejected segment name")
        if segment_class and not ida_segment.set_segm_class(seg, segment_class):
            raise IDAError("IDA rejected segment class. Check the current name.")
        if permissions is not None:
            seg.perm = sum(_PERMS[k] for k in set(permissions))
            seg.update()
    current = _segment(ida_segment.getseg(ea))
    ok = ((not name or name == current["name"]) and (not segment_class or segment_class == current["segment_class"])
          and (permissions is None or set(permissions) == set(current["permissions"])))
    return dict(ok=ok, applied=True, before=before, current=current)


@tool
@idasync
@guard_records
def rename_field(struct: str, field: str, name: str, preview: Annotated[bool, "Defaults to true. Use false to write."] = True) -> dict:
    """Preview by default. Pass preview=false to rename one direct field of a named structure or union. Verify that every member retains its bit offset, size and type."""
    owner = get_type_by_name(struct)
    if not owner.is_udt() or not name or name != ida_name.validate_name(name, ida_name.VNT_IDENT):
        raise IDAError("Expected a named structure or union and a valid member name")
    index, member = compat.tinfo_get_udm(owner, field)
    layout = api_types._member_layout(owner)
    if index < 0 or name in layout:
        raise IDAError("Unknown member or destination name already in use")
    expected = layout.copy()
    expected[name] = expected.pop(field)
    offset = member.offset
    if not preview:
        status = owner.rename_udm(index, name)
        if status != ida_typeinf.TERR_OK:
            raise IDAError(f"Field rename rejected ({status})")
        api_types._invalidate_type_users()
        if api_types._member_layout(get_type_by_name(struct)) != expected:
            raise IDAError("Member layout readback mismatch")
    return dict(ok=True, applied=not preview, preview=preview, status="preview" if preview else "applied",
                hint="No writes. Pass preview=false to rename." if preview else "",
                struct=struct, old=field, name=name, bit_offset=offset)


@tool
@idasync
def read_table(addr: str, struct: str, count: int = 10, stride: int = 0, offset: int = 0) -> dict:
    """Read 1..100 consecutive typed records without applying a type. stride defaults to sizeof(struct), offset counts records. Resolve pointer fields to IDA names."""
    owner = get_type_by_name(struct)
    size = owner.get_size()
    stride = stride or size
    if not owner.is_udt() or not 0 < size < ida_idaapi.BADADDR or stride < size or offset < 0 or not 1 <= count <= 100:
        raise IDAError("Expected a fixed-size record, stride >= size, offset >= 0 and count 1..100")
    ea = parse_address(addr) + stride * offset
    seg = ida_segment.getseg(ea)
    if not seg or ea + stride * (count - 1) + size > seg.end_ea:
        raise IDAError("Table extends beyond this segment")
    pointers = {m.name for m in owner.iter_udt() if m.type.is_ptr()}
    rows = api_types.read_struct.__wrapped__([dict(addr=hex(ea + i * stride), struct=struct) for i in range(count)])
    for i, row in enumerate(rows):
        row["index"] = offset + i
        for member in row.get("members") or ():
            if member["name"] in pointers and not member.get("error"):
                target = int(member["value"], 16)
                member.update(target=hex(target), target_name=ida_name.get_ea_name(target) or None)
    return dict(stride=stride, records=rows)


@tool
@idasync
def local_usage(
    addr: str, local: Annotated[str, "Exact local_id, unique name or * for all bindings"] = "*",
    offset: int = 0, count: int = 50,
    include_summary: Annotated[bool, "Return bindings and lifetime counts. Disable on later pages to retain the same uses and blocks without repeating the summary."] = True,
    timeout_sec: Annotated[int, "IDA execution budget in seconds (1..900)"] = 120,
) -> dict:
    """Inspect every local in one ctree traversal or select one storage location, including split lifetimes. Returns definitions, read/write/address uses, basic blocks, predecessors and cycle membership. Ranges are observed uses, not proof of liveness."""
    if offset < 0 or not 1 <= count <= 200:
        raise IDAError("Expected offset >= 0 and count 1..200")
    cf = decompile_checked(parse_address(addr), fresh=True)
    cf.get_pseudocode()
    if local=="*":
        page = api_types._stack_use_page(cf, None, offset, count, summarize=include_summary, detailed=True)
        if not include_summary:
            return dict(page, selected="*")
        page.update(selected="*",bindings=[dict(api_types._local_row(cf.entry_ea,v),position=i)
                                          for i,v in enumerate(cf.get_lvars())])
        return page
    matches = [v for v in cf.get_lvars() if local in (v.name, local_id(cf.entry_ea, v))]
    if not local or len(matches) != 1:
        raise IDAError("Select one current local_id from list_locals")
    var = matches[0]
    page = api_types._stack_use_page(cf, var.location, offset, count, summarize=include_summary, detailed=True)
    if not include_summary:
        return dict(page, selected=local_id(cf.entry_ea, var))
    page.update(selected=local_id(cf.entry_ea, var), bindings=[
        dict(api_types._local_row(cf.entry_ea, v), definition=hex(v.defea) if v.defea != ida_idaapi.BADADDR else None)
        for v in cf.get_lvars() if v.location.compare(var.location) == 0])
    return page


def _call_row(cf, expr):
    from .api_decomp_scan import _bare, _text
    callee = _bare(expr.x)
    args = []
    for index, arg in enumerate(expr.a):
        value = _bare(arg)
        info = dict(index=index, expression=_text(arg, cf), type=str(arg.type))
        if value.op == hx.cot_var:
            info["local_id"] = local_id(cf.entry_ea, cf.get_lvars()[value.v.idx])
        elif value.op == hx.cot_obj:
            info["object"] = hex(value.obj_ea)
        elif value.op == hx.cot_num:
            info["number"] = str(value.numval())
            if arg.type.is_enum():
                _, edm = arg.type.get_edm_by_value(value.numval())
                if edm:
                    info["enum_member"] = edm.name
        args.append(info)
    return dict(caller=hex(cf.entry_ea), site=hex(expr.ea) if expr.ea != ida_idaapi.BADADDR else None,
                target=hex(callee.obj_ea) if callee.op == hx.cot_obj else None,
                expression=_text(expr.x, cf), signature=str(expr.a.functype), arguments=args)


@tool
@idasync
def call_arguments(addr: str, mode: str = "callers", offset: int = 0, count: int = 25, arg_index: int = -1, whole: bool = False) -> dict:
    """Read direct callers or outgoing calls with effective types and arguments. Select arg_index >= 0 for one argument and grouped values. Set whole=true with offset=0 to combine all pages, including unresolved references."""
    if arg_index < -1:
        raise IDAError("Expected -1 or a zero-based argument index")
    if whole and offset:
        raise IDAError("Use offset=0 with whole=true")
    result = _call_arguments(addr, mode, offset, count)
    while whole and result["next_offset"] is not None:
        page = _call_arguments(addr, mode, result["next_offset"], count)
        result["calls"].extend(page["calls"])
        result["unresolved"].extend(page["unresolved"])
        result["next_offset"] = page["next_offset"]
    if arg_index >= 0:
        groups = {}
        for call in result["calls"]:
            call["arguments"] = [arg for arg in call["arguments"] if arg["index"] == arg_index]
            if not call["arguments"]:
                call["missing_argument"] = True
                continue
            arg = call["arguments"][0]
            key = arg.get("enum_member") or arg.get("number") or arg["expression"]
            groups.setdefault(key, []).append(call["site"])
        result["groups"] = groups
    return result


def _call_arguments(addr, mode, offset, count):
    """Inspect effective argument types and expressions. callers pages direct code references to addr and reports unresolved sites. outgoing pages all calls in one caller, including indirect calls."""
    from itertools import islice
    from .sync import operation_progress
    if mode not in {"callers", "outgoing"} or offset < 0 or not 1 <= count <= 100:
        raise IDAError("Expected callers or outgoing, offset >= 0 and count 1..100")
    ea = parse_address(addr)
    if mode == "outgoing":
        cf = decompile_checked(ea, fresh=True)
        cf.get_pseudocode()
        calls = [item.cexpr for item in cf.treeitems if item.op == hx.cot_call]
        end = offset + count
        return dict(calls=[_call_row(cf, e) for e in calls[offset:end]], unresolved=[],
                    next_offset=end if end < len(calls) else None)
    refs = list(islice(idautils.CodeRefsTo(ea, False), offset, offset + count + 1))
    found, unresolved, trees = [], [], {}
    for site in refs[:count]:
        operation_progress(site)
        try:
            caller = ida_funcs.get_func(site)
            if not caller:
                raise ValueError("Reference outside any function")
            if caller.start_ea not in trees:
                cf = decompile_checked(caller.start_ea, fresh=True)
                cf.get_pseudocode()
                trees[caller.start_ea] = cf
            cf = trees[caller.start_ea]
            rows = [_call_row(cf, item.cexpr) for item in cf.treeitems
                    if item.op == hx.cot_call and item.ea == site]
            matches = [row for row in rows if row["target"] == hex(ea)]
            if not matches:
                raise ValueError("No matching direct ctree call at this reference")
            found.extend(matches)
        except (CancelledError, IDASyncError):
            raise
        except Exception as exc:
            unresolved.append(dict(site=hex(site), error=str(exc)))
    return dict(calls=found, unresolved=unresolved, next_offset=offset + count if len(refs) > count else None)
