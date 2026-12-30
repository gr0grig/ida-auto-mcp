import json
from typing import TypedDict, Annotated

import idaapi
import idautils
import idc
import ida_bytes
import ida_frame
import ida_funcs
import ida_hexrays
import ida_nalt
import ida_netnode
import ida_typeinf
import ida_ua

from . import compat

from .rpc import tool
from .sync import guard_records, idasync, IDAError, CancelledError, IDASyncError
from .api_core import invalidate_funcs_cache, invalidate_globals_cache
from .utils import (
    parse_address,
    decompile_checked,
    has_subscript_in_name,
    local_id,
    refresh_decompiler_ctext,
    CommentOp,
    CommentAppendOp,
    AsmPatchOp,
    DefineOp,
    UndefineOp,
    FunctionRename,
    GlobalRename,
    LocalRename,
    StackRename,
    RenameBatch,
)


class SetCommentResult(TypedDict, total=False):
    addr: str
    ok: bool
    disassembly: bool
    decompiler: bool
    decompiler_addr: str
    skipped_anchor: str
    placement: dict
    error: str


class AppendCommentResult(TypedDict, total=False):
    addr: str
    scope: str
    appended: bool
    skipped: bool
    error: str


class DefineResult(TypedDict, total=False):
    addr: str
    ea: str
    start: str
    end: str
    size: int
    length: int
    error: str


# ============================================================================
# Modification Operations
# ============================================================================


_MAX_BATCH_SIZE = 500


def _set_symbol_name(ea: int, name: str) -> str | None:
    if idaapi.set_name(ea, name, idaapi.SN_CHECK | idaapi.SN_NOWARN):
        return None
    suggestion = idaapi.validate_name(name, idaapi.VNT_IDENT) if name else None
    if suggestion and suggestion != name:
        return f"Invalid IDA name {name!r}. Suggested spelling: {suggestion!r}"
    return f"IDA rejected name {name!r} at {ea:#x}"


def _comment_placement(lines, comment):
    needle = next((part.strip() for part in comment.splitlines() if part.strip()), "")
    matches = []
    total = 0
    if needle:
        for i, plain in enumerate(lines, start=1):
            if needle not in plain.partition("//")[2]:
                continue
            total += 1
            if len(matches) < 3:
                matches.append({"line": i, "text": plain[:240]})
    return {"matching_lines": total, "examples": matches}


def _render_tree_notes(notes):
    return "\n".join(notes[offset] for offset in sorted(notes))


def _set_tree_comment(cfunc, ea, source, old_disasm, comment):
    tl = ida_hexrays.treeloc_t()
    tl.ea = ea
    cfunc.get_pseudocode()
    existing = {key.itp: (value.c_str(), value.used)
                for key, value in cfunc.user_cmts.items() if key.ea == ea} if cfunc.user_cmts else {}
    # One instruction can disappear into a statement shared with other instructions.
    # Store source offsets only for shared/redirected mirrors. Relative keys survive a rebase.
    key = f"$ ida_auto_mcp.comment.{cfunc.entry_ea - ida_nalt.get_imagebase():x}.{ea - cfunc.entry_ea:x}"
    node = ida_netnode.netnode(key)
    blob = node.getblob(0, "C")
    owner_itp, tracked = json.loads(blob) if blob else (None, [])
    slots = list(range(idaapi.ITP_SEMI, idaapi.ITP_COLON))
    if owner_itp in slots:
        slots.remove(owner_itp)
        slots.insert(0, owner_itp)
    offset = source - ea
    for itp in slots:
        tl.itp = itp
        previous, used = existing.get(itp, ("", False))
        if previous and not used:
            continue
        if not comment and not previous:
            continue
        notes = dict(tracked) if itp == owner_itp else {}
        if _render_tree_notes(notes) != previous:
            # Preserve native edits as a statement comment. A matching disassembly
            # note can also be the only mirror saved by an older plugin version.
            legacy = old_disasm == previous and ida_bytes.get_cmt(ea, False) != previous
            notes = {offset if not blob and legacy else 0: previous} if previous else {}
        if comment:
            notes[offset] = comment
        elif offset in notes:
            del notes[offset]
        else:
            continue
        rendered = _render_tree_notes(notes)
        saved = False
        native_saved = False
        try:
            cfunc.set_user_cmt(tl, rendered)
            cfunc.refresh_func_ctext()
            cfunc.get_pseudocode()
            if not rendered or cfunc.user_cmts.at(tl).used:
                cfunc.save_user_cmts()
                native_saved = True
                if any(delta != 0 for delta in notes):
                    node = ida_netnode.netnode(key, 0, True)
                    payload = json.dumps([itp, list(notes.items())], ensure_ascii=False).encode("utf-8")
                    if not node.setblob(payload, 0, "C"):
                        raise IDAError("Could not save pseudocode comment source addresses")
                elif blob and itp == owner_itp:
                    node.kill()
                saved = True
                return True
        finally:
            # Only discard a failed placement. Other user comments can already
            # be orphaned, including after a change to the function's types.
            if not saved:
                cfunc.set_user_cmt(tl, previous)
                cfunc.refresh_func_ctext()
                if native_saved:
                    cfunc.save_user_cmts()
    return not comment


@tool
@idasync
def set_comments(items: list[CommentOp] | CommentOp) -> list[SetCommentResult]:
    """Set an instruction comment. mirror=auto follows Hex-Rays. With exact, a differing anchor is reported as skipped_anchor and left untouched. With off, skip decompilation. Neither mode removes an earlier redirected mirror. Notes from instructions sharing a pseudocode location are kept in address order. Replacing or clearing one note preserves the others. Results report both writes and the mirrored decompiler_addr when available. Set show_placement on an item to count rendered comment lines matching its first nonempty line and return up to three examples after the batch. An empty string clears the annotation. Unrelated orphaned Hex-Rays comments are preserved."""
    if isinstance(items, dict):
        items = [items]

    # Security: limit batch size (each comment triggers decompilation)
    if len(items) > _MAX_BATCH_SIZE:
        raise IDAError(f"Batch too large: maximum {_MAX_BATCH_SIZE} items per request")

    results = []
    placements = {}
    for item in items:
        addr_str = item.get("addr", "")
        comment = item.get("comment", "")
        disassembly_written = False
        mirror = item.get("mirror", "auto")
        if mirror not in ("auto", "exact", "off"):
            results.append({"addr": addr_str, "ok": False, "disassembly": False, "decompiler": False,
                            "error": "Expected mirror=auto, exact or off"})
            continue

        try:
            ea = parse_address(addr_str)

            old_disasm = ida_bytes.get_cmt(ea, False)
            if not ida_bytes.is_mapped(ea) or not idaapi.set_cmt(ea, comment, False):
                results.append(
                    {
                        "addr": addr_str,
                        "ok": False, "disassembly": False, "decompiler": False,
                        "error": f"Failed to set disassembly comment at {hex(ea)}",
                    }
                )
                continue
            disassembly_written = True

            if mirror == "off" or not ida_hexrays.init_hexrays_plugin():
                results.append({"addr": addr_str, "ok": True, "disassembly": True, "decompiler": False})
                continue

            try:
                cfunc = decompile_checked(ea, fresh=True)
            except IDAError:
                results.append({"addr": addr_str, "ok": True, "disassembly": True, "decompiler": False})
                continue

            if ea == cfunc.entry_ea:
                applied = bool(idc.set_func_cmt(ea, comment, True))
                cfunc.refresh_func_ctext()
                results.append({"addr": addr_str, "ok": applied, "disassembly": True, "decompiler": applied,
                                "decompiler_addr": hex(ea)})
                if applied and item.get("show_placement") and comment:
                    placements.setdefault(cfunc.entry_ea, []).append((results[-1], comment))
                continue

            eamap = cfunc.get_eamap()
            try:
                nearest_ea = eamap[ea][0].ea if ea in eamap and len(eamap[ea]) else None
            except ValueError:
                # The SDK exposes an epilogue sentinel instead of a citem_t here.
                nearest_ea = None
            if nearest_ea is None:
                results.append(
                    {
                        "addr": addr_str,
                        "ok": False, "disassembly": True, "decompiler": False,
                        "error": f"Failed to set decompiler comment at {hex(ea)}",
                    }
                )
                continue
            if mirror == "exact" and nearest_ea != ea:
                results.append({"addr": addr_str, "ok": True, "disassembly": True, "decompiler": False,
                                "skipped_anchor": hex(nearest_ea)})
                continue
            if _set_tree_comment(cfunc, nearest_ea, ea, old_disasm, comment):
                results.append({"addr": addr_str, "ok": True, "disassembly": True, "decompiler": True,
                                "decompiler_addr": hex(nearest_ea)})
                if item.get("show_placement") and comment:
                    placements.setdefault(cfunc.entry_ea, []).append((results[-1], comment))
            else:
                results.append(
                    {
                        "addr": addr_str,
                        "ok": False, "disassembly": True, "decompiler": False,
                        "error": f"Failed to set decompiler comment at {hex(ea)}",
                    }
                )
        except Exception as e:
            results.append({"addr": addr_str, "ok": False, "disassembly": disassembly_written,
                            "decompiler": False, "error": str(e)})

    for entry, requests in placements.items():
        try:
            final = decompile_checked(entry, fresh=True)
            lines = [compat.pseudocode_text(line.line).strip() for line in final.get_pseudocode()]
            for row, note in requests:
                row["placement"] = _comment_placement(lines, note)
        except IDAError as exc:
            for row, _ in requests:
                row["placement"] = {"error": str(exc)}
    return results


@tool
@idasync
def patch_asm(items: list[AsmPatchOp] | AsmPatchOp) -> list[dict]:
    """Patch assembly instructions at addresses"""
    if isinstance(items, dict):
        items = [items]

    # Security: limit batch size
    if len(items) > _MAX_BATCH_SIZE:
        raise IDAError(f"Batch too large: maximum {_MAX_BATCH_SIZE} items per request")

    results = []
    for item in items:
        addr_str = item.get("addr", "")
        instructions = item.get("asm", "")

        try:
            ea = parse_address(addr_str)
            assembles = instructions.split(";")
            for assemble in assembles:
                assemble = assemble.strip()
                try:
                    (check_assemble, bytes_to_patch) = idautils.Assemble(ea, assemble)
                    if not check_assemble:
                        results.append(
                            {
                                "addr": addr_str,
                                "error": f"Failed to assemble: {assemble}",
                            }
                        )
                        break
                    ida_bytes.patch_bytes(ea, bytes_to_patch)
                    ea += len(bytes_to_patch)
                except Exception as e:
                    results.append(
                        {"addr": addr_str, "error": f"Failed at {hex(ea)}: {e}"}
                    )
                    break
            else:
                results.append({"addr": addr_str, "ok": True})
        except Exception as e:
            results.append({"addr": addr_str, "error": str(e)})

    return results


def _rename_local(ea: int, old: str, new: str, batch_names: dict | None = None, clear_stale=False) -> None:
    if has_subscript_in_name(new):
        raise ValueError("A local name cannot contain square brackets. Use set_type for an array declaration.")
    cf = decompile_checked(ea, fresh=True)
    cf.get_pseudocode()
    variables = cf.get_lvars()
    if batch_names is None:
        batch_names = {}
    if ea not in batch_names:
        # Renaming loop index i can make Hex-Rays immediately rename j to i.
        names = {}
        for var in variables:
            if var.name:
                names[var.name] = local_id(ea, var) if var.name not in names else None
        batch_names[ea] = names
    names = batch_names[ea]
    target = names.get(old, old)
    if old in names or ":" in old:
        matches = [v for v in variables if local_id(ea, v) == target]
    else:
        matches = [v for v in variables if v.name == old]
    if not old or len(matches) != 1:
        raise ValueError("Expected one current local with the supplied name or local_id")
    if new and new != matches[0].name and any(v.name == new for v in cf.get_lvars()):
        raise ValueError("Another local or argument already uses the requested name")
    locator = ida_hexrays.lvar_locator_t(matches[0].location, matches[0].defea)
    previous = ida_hexrays.lvar_uservec_t()
    ida_hexrays.restore_user_lvar_settings(previous, ea)
    verified = False
    try:
        if clear_stale and new:
            cleaned = ida_hexrays.lvar_uservec_t()
            ida_hexrays.restore_user_lvar_settings(cleaned, ea)
            changed = False
            for entry in cleaned.lvvec:
                if entry.name == new and not any(
                        entry.ll.defea == v.defea and entry.ll.location.compare(v.location) == 0 for v in variables):
                    entry.name = ""
                    changed = True
            if changed:
                ida_hexrays.save_user_lvar_settings(ea, cleaned)
        edit = ida_hexrays.lvar_saved_info_t()
        edit.ll = locator
        edit.name = new
        if new and not ida_hexrays.modify_user_lvar_info(ea, ida_hexrays.MLI_NAME, edit):
            raise ValueError("Hex-Rays rejected the local name")
        # Older IDBs can contain multiple named entries for one exact locator.
        # The SDK may update only the first, while Hex-Rays prints the last.
        if not new or sum(s.ll.compare(locator) == 0 for s in previous.lvvec) > 1:
            updated = ida_hexrays.lvar_uservec_t()
            ida_hexrays.restore_user_lvar_settings(updated, ea)
            for entry in updated.lvvec:
                if entry.ll.compare(locator) == 0 and entry.name:
                    entry.name = new
            ida_hexrays.save_user_lvar_settings(ea, updated)
        ida_hexrays.mark_cfunc_dirty(ea)
        fresh = decompile_checked(ea, fresh=True)
        fresh.get_pseudocode()
        current = [
            v for v in fresh.get_lvars()
            if v.defea == locator.defea and v.location.compare(locator.location) == 0
        ]
        if len(current) == 1:
            var = current[0]
            if new:
                verified = var.name == new
            else:
                # Stack and prototype names may still be marked as user names.
                if has_subscript_in_name(var.name):
                    raise ValueError(f"Hex-Rays still renders {var.name!r} after clearing the saved name. "
                                     "Supply a local identifier explicitly.")
                stored = ida_hexrays.lvar_uservec_t()
                ida_hexrays.restore_user_lvar_settings(stored, ea)
                verified = not any(s.name and s.ll.compare(locator) == 0 for s in stored.lvvec)
        if not verified:
            raise ValueError("Fresh pseudocode did not confirm the requested local name")
        # Later edits may intentionally use a name assigned earlier in this batch.
        if new:
            names[new] = local_id(ea, var)
        if old != new:
            names.pop(old, None)
    finally:
        if not verified:
            ida_hexrays.save_user_lvar_settings(ea, previous)
            ida_hexrays.mark_cfunc_dirty(ea)


def _saved_name_index(ea, settings):
    result = {}
    for item in settings.lvvec:
        ll = item.ll
        if not (ll.is_stk_var() or ll.is_reg1() or ll.is_reg2()):
            if item.name:
                raise IDAError("Unsupported scattered name. Use rename with fresh verification.")
            continue
        key = local_id(ea, ll)
        if key in result:
            raise IDAError(f"Duplicate saved location {key}. Inspect list_locals before transfer.")
        result[key] = item
    return result


def _saved_locator(ea, key):
    import re
    match = re.fullmatch(r"([0-9a-f]{1,16}):([0-9a-f]{1,16}):(?:s([0-9a-f]{1,8})|r(\d{1,5})(?:,(\d{1,5}))?)", key)
    if not match or int(match[1], 16) != ea:
        raise IDAError(f"Invalid saved location {key!r}")
    location = ida_hexrays.vdloc_t()
    if match[3]:
        location.set_stkoff(int(match[3], 16))
    else:
        regs = [int(x) for x in match.group(4, 5) if x]
        if max(regs) >= 0xFFFF:
            raise IDAError("Invalid microregister")
        if len(regs) == 1:
            location.set_reg1(regs[0])
        else:
            location.set_reg2(*regs)
    ll = ida_hexrays.lvar_locator_t(location, int(match[2], 16))
    if local_id(ea, ll) != key:
        raise IDAError(f"Location did not round-trip: {key}")
    return ll


@tool
@idasync
def saved_local_names(
    addr: Annotated[str, "Exact function entry"],
    snapshot: Annotated[dict | None, "Complete result from saved_local_names on an identical database copy"] = None,
    preview: Annotated[bool, "Preview imports by default. Pass false to write and verify saved settings."] = True,
    overwrite: Annotated[bool, "Allow replacing a different name at the same location"] = False,
    timeout_sec: Annotated[int, "IDA execution budget in seconds (1..900)"] = 120,
) -> dict:
    """Export saved register and stack names without decompiling. Use max_output_chars=0 for large exports.
    Import only across copies with the same input, SDK, address and function bytes. Preserves types and
    comments. Storage readback does not verify rendered pseudocode. For that use list_locals or rename."""
    from ..identity import read_input_fingerprint
    from .ctree_repairs import _digest
    ea = parse_address(addr)
    f = ida_funcs.get_func(ea)
    fingerprint = read_input_fingerprint()
    if not fingerprint or not f or ea != f.start_ea:
        raise IDAError("Expected a known input digest and a function entry")
    identity = dict(input_fingerprint=fingerprint, addr=hex(ea), sdk=compat.SDK.kernel,
                    function_digest=_digest(ea), frame=[f.frsize, f.frregs, f.argsize])
    h = ida_hexrays
    original = h.lvar_uservec_t()
    h.restore_user_lvar_settings(original, ea)
    existing = _saved_name_index(ea, original)
    current = {key: item.name for key, item in existing.items() if item.name}
    if snapshot is None:
        return dict(**identity, names=current, count=len(current))
    if any(snapshot.get(k) != v for k, v in identity.items()):
        raise IDAError("Source and destination identities, frames or function bytes differ")
    names = snapshot.get("names")
    if not isinstance(names, dict) or snapshot.get("count") != len(names) or len(names) > 20000:
        raise IDAError("Expected a complete snapshot of up to 20000 names")
    if any(not isinstance(n, str) or not n.isprintable() or not n.strip() or len(n) > 511
           or has_subscript_in_name(n) for n in names.values()):
        raise IDAError("Invalid saved local name")
    merged = {**current, **names}
    if len(set(merged.values())) != len(merged):
        raise IDAError("A different saved location already uses a requested name")
    pending = {key: name for key, name in names.items() if current.get(key) != name}
    if not overwrite and pending.keys() & current.keys():
        raise IDAError("Existing saved names differ. Inspect the target before using overwrite=true.")
    updated = h.lvar_uservec_t()
    h.restore_user_lvar_settings(updated, ea)
    index = _saved_name_index(ea, updated)
    additions = []
    for key, name in pending.items():
        if key in index:
            index[key].name = name
        else:
            record = h.lvar_saved_info_t()
            record.ll = _saved_locator(ea, key)
            record.name = name
            additions.append(record)
    for record in additions:
        updated.lvvec.push_back(record)
    if preview:
        return dict(status="preview", would_apply=len(pending), applied=0)
    if pending:
        verified = False
        try:
            h.save_user_lvar_settings(ea, updated)
            h.mark_cfunc_dirty(ea)
            check = h.lvar_uservec_t()
            h.restore_user_lvar_settings(check, ea)
            actual = _saved_name_index(ea, check)
            if {k: item.name for k, item in actual.items() if item.name} != merged:
                raise IDAError("Storage verification failed. Restoring previous local settings.")
            verified = True
        finally:
            if not verified:
                h.save_user_lvar_settings(ea, original)
                h.mark_cfunc_dirty(ea)
    return dict(status="verified_storage", applied=len(pending), count=len(names), pseudocode_verified=False)


def _resolve_frame_collision(ea, key, name, clear_stale):
    """Recover a name stranded in storage that has no visible local."""
    from .api_formats import _undoable
    cf = decompile_checked(ea, fresh=True)
    cf.get_pseudocode()
    func = ida_funcs.get_func(ea)
    frame = ida_typeinf.tinfo_t()
    if not name or not ida_frame.get_func_frame(frame, func):
        return None
    idx, member = compat.tinfo_get_udm(frame, name)
    if idx < 0 or member is None:
        return None
    start, end = member.offset // 8, (member.offset + member.size + 7) // 8
    variables = cf.get_lvars()
    delta = cf.get_stkoff_delta()
    if (end > func.frsize or ida_frame.is_funcarg_off(func, start)
            or ida_frame.is_special_frame_member(frame.get_udm_tid(idx))
            or any(v.name == name or (v.is_stk_var() and v.get_stkoff() - delta < end
                   and v.get_stkoff() - delta + v.width > start) for v in variables)):
        return None
    users = ida_hexrays.lvar_uservec_t()
    ida_hexrays.restore_user_lvar_settings(users, ea)
    stale = [s for s in users.lvvec if s.name == name and local_id(ea, s.ll) != key]
    # Even a dormant spill may have been named deliberately.
    if not clear_stale or any(v.has_user_name and s.ll.compare(v) == 0
                              for v in variables for s in stale):
        return dict(error=f"Name reserved by unused stack member at {start:#x}. Retry with clear_stale=true.")
    replacement = f"{name}_frame_{start:X}"
    if any(v.name == replacement for v in variables) or any(m.name == replacement for m in frame.iter_udt()):
        return None
    def apply():
        if frame.rename_udm(idx, replacement) != ida_typeinf.TERR_OK:
            raise ValueError(f"Failed to disambiguate frame name at {start:#x}")
        for s in stale:
            s.name = ""
        if stale:
            ida_hexrays.save_user_lvar_settings(ea, users)
        ida_hexrays.mark_cfunc_dirty(ea)
        _rename_local(ea, key, name)
        current = decompile_checked(ea, fresh=True)
        current.get_pseudocode()
        if [local_id(ea, v) for v in current.get_lvars() if v.name == name] != [key]:
            raise ValueError("Name did not survive fresh decompilation")
    state = _undoable({}, apply)
    if not state["applied"]:
        return dict(error=state["reason"], rolled_back=state["rolled_back"])
    return dict(ok=True, error=None, name_after=name, undo_token=state["undo_token"],
                frame_rename=dict(offset=start, old=name, new=replacement),
                retired_overrides=[local_id(ea, s.ll) for s in stale])


def _next_local_suffix(base, names, hints):
    """Reuse the previous search frontier within one function's rename batch."""
    i = hints.get(base, 2)
    while f"{base}_{i}" in names:
        i += 1
    hints[base] = i + 1
    return f"{base}_{i}"


def _rename_local_group(ea, rows, suffix_conflicts, clear_stale):
    """Bind all names before the first change. Commit and verify one vector per function."""
    h = ida_hexrays
    cf = decompile_checked(ea, fresh=True)
    cf.get_pseudocode()
    variables = {}
    names = {}
    # Only unnamed non-arguments require a visibility proof. Traversing the
    # whole ctree for ordinary named targets dominates large batches.
    visible = None
    unnamed = {}
    for pos, var in enumerate(cf.get_lvars()):
        key = local_id(ea, var)
        if not var.is_arg_var and not var.name:
            unnamed[key] = pos
        variables[key] = var if key not in variables else None
        if var.name:
            names[var.name] = key if var.name not in names else None
    from .local_names import name_info, positional_key
    previous = h.lvar_uservec_t()
    h.restore_user_lvar_settings(previous, ea)
    live_vars = cf.get_lvars()
    origins = name_info(cf, previous) if any(isinstance(r["old"], dict) for r in rows) else None
    original = names.copy()
    suffix_hints = {}
    wanted = {}
    for row in rows:
        old, new = row["old"], row["new"]
        try:
            if isinstance(old, dict):
                key = positional_key(old, live_vars, origins, ea)
            else:
                key = original.get(old, names.get(old, old))
            if "expected_local_id" in row and row["expected_local_id"] != key:
                if variables.get(key) is not None:
                    row["observed_local_id"] = key
                row["error"] = "Local binding changed. Refresh list_locals before retrying"
                continue
            if key in wanted:
                raise ValueError(f"Local {key} already selected in this batch")
            var = variables.get(key)
            if not old or var is None:
                raise ValueError(f"Expected one current local for {old!r}. Refresh list_locals with a fresh ctree.")
        except ValueError as exc:
            row.update(error=str(exc), candidates=[])
            continue
        if key in unnamed and new:
            if visible is None:
                visible = {item.cexpr.v.idx for item in cf.treeitems if item.op == h.cot_var}
            if unnamed[key] not in visible:
                row.update(error="Unnamed local is not visible in pseudocode. Use saved_local_names for storage only.")
                continue
        if not isinstance(new, str) or has_subscript_in_name(new):
            row.update(error="A local name cannot contain square brackets. Use set_type for an array.")
            continue
        if new and new in names and names[new] != key:
            if not suffix_conflicts:
                owner = names[new]
                row.update(error="Another local or argument already uses the requested name",
                           conflict_source="batch" if owner in wanted else "existing",
                           conflict_local_id=owner)
                continue
            new = _next_local_suffix(new, names, suffix_hints)
            row["new"] = new
        prior = var.name
        if names.get(prior) == key:
            del names[prior]
            if suffix_hints and prior != new:
                # A vacated name can make a lower suffix available again.
                suffix_hints.pop(prior.rpartition("_")[0], None)
        if new:
            names[new] = key
        wanted[key] = new
        row["local_id"] = key
    if not wanted:
        return
    changed = h.lvar_uservec_t()
    h.restore_user_lvar_settings(changed, ea)
    # Index by definition and location, then compare the actual SDK locators.
    def locator_key(loc):
        return loc.defea, h.print_vdloc(loc.location, 1)
    live = {}
    for key, var in variables.items():
        if var is not None:
            live.setdefault(locator_key(var), []).append(key)
    remaining = set(wanted)
    reserved = set(wanted.values())
    for saved in changed.lvvec:
        candidates = live.get(locator_key(saved.ll), ())
        match = next((k for k in candidates if saved.ll.location.compare(variables[k].location) == 0), None)
        if match in wanted:
            saved.name = wanted[match]
            remaining.discard(match)
        elif clear_stale and match is None and saved.name in reserved:
            saved.name = ""
    for key in wanted:
        if key in remaining and wanted[key]:
            var = variables[key]
            entry = h.lvar_saved_info_t()
            entry.ll = h.lvar_locator_t(var.location, var.defea)
            entry.name = wanted[key]
            changed.lvvec.push_back(entry)
    verified = False
    try:
        h.save_user_lvar_settings(ea, changed)
        h.mark_cfunc_dirty(ea)
        fresh = decompile_checked(ea, fresh=True)
        fresh.get_pseudocode()
        actual = {}
        targets = {}
        for var in fresh.get_lvars():
            key = local_id(ea, var)
            actual[key] = var.name if key not in actual else None
            if key in wanted and var.is_arg_var:
                targets[key] = var
        failed = [key for key, name in wanted.items()
                  if actual.get(key) is None or (name and actual[key] != name)]
        if failed:
            # Retry only verified locators from the original vector. Never
            # reinterpret a regenerated automatic name as a different local.
            h.save_user_lvar_settings(ea, previous)
            h.mark_cfunc_dirty(ea)
            verified = True
            retry = []
            for row in rows:
                key = row.get("local_id")
                if key in failed:
                    observed = actual.get(key)
                    collision = next((k for k, n in actual.items() if n == wanted[key] and k != key), None)
                    row.update(observed_name=observed, error=f"Fresh pseudocode did not confirm {wanted[key]!r} "
                               f"at {key}. Observed {observed!r}. " +
                               (f"Name used by {collision}" if collision else "Binding hidden or regenerated."))
                elif key in wanted:
                    retry.append(dict(old=key, new=row["new"], ok=False))
            if retry:
                _rename_local_group(ea, retry, suffix_conflicts, clear_stale)
                for row, retried in zip((r for r in rows if r.get("local_id") in wanted
                                         and r["local_id"] not in failed), retry):
                    row.update(retried, old=row["old"])
            for row in rows:
                key = row.get("local_id")
                if key in failed and variables[key].is_reg1() and not variables[key].is_arg_var:
                    recovery = _resolve_frame_collision(ea, key, wanted[key], clear_stale)
                    if recovery:
                        row.update(recovery)
            return
        if "" in reserved:
            check = h.lvar_uservec_t()
            h.restore_user_lvar_settings(check, ea)
            # Keep the SDK vector alive while comparing its borrowed locators.
            by_definition = {}
            for saved in check.lvvec:
                if saved.name:
                    by_definition.setdefault(saved.ll.defea, []).append(saved)
            for key, name in wanted.items():
                if not name and (has_subscript_in_name(actual[key]) or any(
                    s.ll.location.compare(variables[key].location) == 0
                    for s in by_definition.get(variables[key].defea, ()))):
                    raise ValueError(f"Hex-Rays still renders {actual[key]!r} after clearing the saved name")
        from .api_types import _sync_arguments
        sync = _sync_arguments(fresh, targets.values(), names_only=True, requested=wanted, observed=actual)
        status = dict.fromkeys(targets, sync)
        for row in rows:
            if "local_id" in row:
                row.update(ok=True, error=None, name_after=actual[row["local_id"]], **status.get(row["local_id"], {}))
        verified = True
    finally:
        if not verified:
            h.save_user_lvar_settings(ea, previous)
            h.mark_cfunc_dirty(ea)


def _local_function_entry(value, entries):
    # All rows are grouped before the first local rename. Resolve each
    # spelling and each distinct address only once during this stage.
    if type(value) not in (str, int):
        raise ValueError("Expected a function address or name")
    if value not in entries:
        address = parse_address(value)
        if address not in entries:
            if hasattr(ida_funcs, "get_func_start"):
                start = ida_funcs.get_func_start(address)
            else:
                func = idaapi.get_func(address)
                start = func.start_ea if func else idaapi.BADADDR
            if start == idaapi.BADADDR:
                raise ValueError("No function found")
            entries[address] = start
        entries[value] = entries[address]
    return entries[value]


@tool
@idasync
@guard_records
def rename(batch: RenameBatch, suffix_conflicts: bool = False, clear_stale: bool = False,
           timeout_sec: Annotated[int, "IDA execution budget in seconds (1..900). Set explicitly for large jobs."] = 120,
           compact_locals: bool = False, compact_data: bool = False) -> dict:
    """Rename functions, globals, locals, and stack variables. IDA-rejected function and global names return per-item errors without a dialog. compact_data=true omits only exact global renames verified at batch end. data_omitted counts them. Retained data rows include zero-based index. compact_locals=true omits ordinary verified local successes only. local_omitted counts them. Retained local rows include zero-based index, failures, prototype details, clears and adjusted names. Local-only batches allow 20000 entries with a single settings write and fresh verification per function. For locals, old accepts a current name or local_id from list_locals. Pass expected_local_id with a name to reject a reassigned binding after retyping or decompilation. For a local without a stored name, old also accepts {position, expected_type} with an exact type match. A stale vN is only a candidate hint. Check name_source and argument before retrying. A batch binds starting names to their original locals even when Hex-Rays regenerates loop index names. A batch can target each local only once. The first valid selector wins across names, IDs and positions. Use an empty new name to restore automatic naming. Specify array dimensions with set_type because brackets in a local name corrupt pseudocode subscripts. Local renames are verified by definition and storage in fresh pseudocode. Hidden temporaries are rejected individually. Other verified edits survive a failed name. For arguments, check prototype_synced and review prototype_edit before applying it with set_type. suffix_conflicts adds _2, _3 etc. clear_stale clears colliding dormant overrides and permits moving an unused colliding stack name to a reported frame_rename."""

    def _normalize_items(items):
        """Convert single item or None to list"""
        if items is None:
            return []
        return [items] if isinstance(items, dict) else items

    if type(compact_data) is not bool:
        raise IDAError("compact_data must be a boolean")
    if type(compact_locals) is not bool:
        raise IDAError("compact_locals must be a boolean")

    # Security: limit total rename operations across all categories
    total_items = sum(
        len(_normalize_items(batch.get(cat)))
        for cat in ("func", "data", "local", "stack")
    )
    maximum = 20000 if set(batch) == {"local"} else _MAX_BATCH_SIZE
    if total_items > maximum:
        raise IDAError(f"Batch too large: {total_items} total renames exceeds maximum of {maximum}")

    def unique(ea, requested):
        if not suffix_conflicts or not requested:
            return requested
        for i in range(1, 10001):
            name = requested if i == 1 else f"{requested}_{i}"
            if idaapi.get_name_ea(idaapi.BADADDR, name) in (ea, idaapi.BADADDR):
                return name
        raise ValueError("No unused suffix within 10000 candidates")

    def _rename_funcs(items: list[FunctionRename]) -> list[dict]:
        results = []
        for item in items:
            try:
                ea = parse_address(item["addr"])
                item = dict(item, name=unique(ea, item["name"]))
                error = _set_symbol_name(ea, item["name"])
                if error is None:
                    func = idaapi.get_func(ea)
                    if func:
                        refresh_decompiler_ctext(func.start_ea)
                results.append(
                    {
                        "addr": item["addr"],
                        "name": item["name"],
                        "ok": error is None,
                        "error": error,
                    }
                )
            except Exception as e:
                results.append({"addr": item.get("addr"), "error": str(e)})
        return results

    data_addresses = {}

    def _rename_globals(items: list[GlobalRename]) -> list[dict]:
        results = []
        for index, item in enumerate(items):
            try:
                ea = idaapi.get_name_ea(idaapi.BADADDR, item["old"])
                if ea == idaapi.BADADDR and item["old"].lower().startswith("0x"):
                    ea = parse_address(item["old"])
                if (
                    ea == idaapi.BADADDR
                    or not idaapi.getseg(ea)
                    or ida_bytes.get_item_head(ea) != ea
                    or ida_bytes.is_code(ida_bytes.get_flags(ea))
                ):
                    results.append(
                        {
                            "old": item["old"],
                            "new": item["new"],
                            "ok": False,
                            "error": f"Global '{item['old']}' not found",
                        }
                    )
                    continue
                item = dict(item, new=unique(ea, item["new"]))
                error = _set_symbol_name(ea, item["new"])
                if compact_data and error is None:
                    data_addresses[index] = ea
                results.append(
                    {
                        "old": item["old"],
                        "new": item["new"],
                        "ok": error is None,
                        "error": error,
                    }
                )
            except Exception as e:
                results.append({"old": item.get("old"), "error": str(e)})
        return results

    def _rename_locals(items: list[LocalRename]) -> list[dict]:
        results, groups = [], {}
        entries = {}
        for item in items:
            row = dict(func_addr=item.get("func_addr"), old=item.get("old"), new=item.get("new"), ok=False)
            results.append(row)
            try:
                entry = _local_function_entry(item["func_addr"], entries)
                if "expected_local_id" in item:
                    guard = item["expected_local_id"]
                    if not isinstance(guard, str) or not guard.strip():
                        raise ValueError("expected_local_id must be a nonempty string")
                    row["expected_local_id"] = guard
                if not isinstance(row["old"], (str, dict)) or not isinstance(row["new"], str):
                    raise ValueError("Expected a current name, local_id or position selector and a new string")
                groups.setdefault(entry, []).append(row)
            except (CancelledError, IDASyncError):
                raise
            except Exception as exc:
                row["error"] = str(exc)
        for ea, group in groups.items():
            try:
                _rename_local_group(ea, group, suffix_conflicts, clear_stale)
                if any("candidates" in r or "observed_name" in r for r in group):
                    current = decompile_checked(ea, fresh=True)
                    current.get_pseudocode()
                    from .local_names import candidates, name_info
                    origins = name_info(current)
                    final = {local_id(ea, v): v.name for v in current.get_lvars()}
                    for row in group:
                        if "observed_name" in row:
                            row["name_after"] = final.get(row["local_id"])
                        if "candidates" in row:
                            row["candidates"] = candidates(row["old"], current.get_lvars(), origins, ea)
            except (CancelledError, IDASyncError):
                raise
            except Exception as exc:
                for row in group:
                    row.setdefault("error", str(exc))
        return results

    def _rename_stack(items: list[StackRename]) -> list[dict]:
        results = []
        for item in items:
            try:
                func = idaapi.get_func(parse_address(item["func_addr"]))
                if not func:
                    results.append(
                        {
                            "func_addr": item["func_addr"],
                            "old": item["old"],
                            "new": item["new"],
                            "ok": False,
                            "error": "No function found",
                        }
                    )
                    continue

                frame_tif = ida_typeinf.tinfo_t()
                if not ida_frame.get_func_frame(frame_tif, func):
                    results.append(
                        {
                            "func_addr": item["func_addr"],
                            "old": item["old"],
                            "new": item["new"],
                            "ok": False,
                            "error": "No frame",
                        }
                    )
                    continue

                old = item["old"]
                if not isinstance(old, str) or not old.strip() or "\0" in old:
                    raise ValueError("Expected a nonempty current stack member name")
                idx, udm = compat.tinfo_get_udm(frame_tif, old)
                if not udm:
                    results.append(
                        {
                            "func_addr": item["func_addr"],
                            "old": item["old"],
                            "new": item["new"],
                            "ok": False,
                            "error": f"'{item['old']}' not found",
                        }
                    )
                    continue

                tid = frame_tif.get_udm_tid(idx)
                if ida_frame.is_special_frame_member(tid):
                    results.append(
                        {
                            "func_addr": item["func_addr"],
                            "old": item["old"],
                            "new": item["new"],
                            "ok": False,
                            "error": "Special frame member",
                        }
                    )
                    continue

                udm = ida_typeinf.udm_t()
                frame_tif.get_udm_by_tid(udm, tid)
                offset = udm.offset // 8
                for field, bits in (("expected_offset", udm.offset), ("expected_size", udm.size)):
                    if field not in item:
                        continue
                    value = item[field]
                    if isinstance(value, str):
                        import re
                        if not re.fullmatch(r"(?:[0-9]+|0[xX][0-9a-fA-F]+)", value):
                            raise ValueError(f"{field} requires decimal or hex bytes")
                        value = int(value, 16 if value.lower().startswith("0x") else 10)
                    if type(value) is not int or value < 0 or value * 8 != bits:
                        raise ValueError(f"{field} mismatch for {old}, observed {bits} bits")
                if ida_frame.is_funcarg_off(func, offset):
                    results.append(
                        {
                            "func_addr": item["func_addr"],
                            "old": item["old"],
                            "new": item["new"],
                            "ok": False,
                            "error": "Argument member",
                        }
                    )
                    continue

                # Redefining the slot can change unrelated Hex-Rays locals.
                # Rename the existing member in place and verify its identity.
                new = item["new"]
                if not isinstance(new, str) or not new.strip() or "\0" in new:
                    raise ValueError("Expected a nonempty stack member name")
                if new != item["old"] and compat.tinfo_get_udm(frame_tif, new)[1] is not None:
                    raise ValueError("Stack member name already exists")
                success = new == item["old"] or frame_tif.rename_udm(idx, new) == ida_typeinf.TERR_OK
                if success:
                    if new != item["old"] and ida_hexrays.init_hexrays_plugin():
                        ida_hexrays.mark_cfunc_dirty(func.start_ea)
                    current = ida_typeinf.tinfo_t()
                    if not ida_frame.get_func_frame(current, func):
                        raise ValueError("Cannot read back stack frame after rename")
                    slot, member = compat.tinfo_get_udm(current, new)
                    if (not member or current.get_udm_tid(slot) != tid or member.offset != udm.offset
                            or member.size != udm.size or not member.type.equals_to(udm.type)):
                        raise ValueError("Stack member identity or layout changed after rename")
                results.append(
                    {
                        "func_addr": item["func_addr"],
                        "old": item["old"],
                        "new": item["new"],
                        "ok": success,
                        "error": None if success else "Rename failed",
                    }
                )
            except (CancelledError, IDASyncError):
                raise
            except Exception as e:
                results.append(dict(func_addr=item.get("func_addr"), old=item.get("old"),
                                    new=item.get("new"), ok=False, error=str(e)))
        return results

    # Process each category
    result = {}
    if "func" in batch:
        result["func"] = _rename_funcs(_normalize_items(batch["func"]))
        invalidate_funcs_cache()
    if "data" in batch:
        result["data"] = _rename_globals(_normalize_items(batch["data"]))
        invalidate_globals_cache()
    if "local" in batch:
        local_items = _normalize_items(batch["local"])
        result["local"] = _rename_locals(local_items)
        result["local_verified"] = sum(row["ok"] for row in result["local"])
        result["local_failed"] = len(result["local"]) - result["local_verified"]
        if compact_locals:
            ordinary = {"func_addr", "old", "new", "expected_local_id", "ok", "error", "local_id", "name_after"}
            retained = []
            for index, row in enumerate(result["local"]):
                requested = local_items[index].get("new")
                if (requested and row.get("ok") is True and not row.get("error")
                        and row.get("name_after") == requested == row.get("new")
                        and row.keys() <= ordinary):
                    continue
                retained.append(dict(row, index=index))
            result["local_omitted"] = len(result["local"]) - len(retained)
            result["local"] = retained
    if "stack" in batch:
        result["stack"] = _rename_stack(_normalize_items(batch["stack"]))

    if compact_data and "data" in result:
        import ida_name
        retained = []
        items = _normalize_items(batch["data"])
        for index, row in enumerate(result["data"]):
            if index in data_addresses:
                try:
                    final = ida_name.get_ea_name(data_addresses[index])
                except Exception as exc:
                    row["verification_error"] = str(exc)
                else:
                    if final and final == row["new"] == items[index]["new"]:
                        continue
                    row["name_after"] = final
            retained.append(dict(row, index=index))
        result["data_omitted"] = len(result["data"]) - len(retained)
        result["data"] = retained
    return result


# ============================================================================
# Append-style Comment (non-destructive)
# ============================================================================


def _append_comment_text(current: str, new_text: str, *, dedupe: bool) -> tuple[str, bool]:
    """Merge new_text into current. Returns (merged_text, skipped_as_duplicate)."""
    normalized_new = new_text.strip()
    if dedupe and normalized_new:
        existing_entries = [line.strip() for line in current.splitlines()]
        if normalized_new in existing_entries:
            return current, True
    if not current:
        return new_text, False
    if not new_text:
        return current, False
    joiner = "" if current.endswith("\n") else "\n"
    return f"{current}{joiner}{new_text}", False


@tool
@idasync
def append_comments(
    items: list[CommentAppendOp] | CommentAppendOp,
) -> list[AppendCommentResult]:
    """Append comments at addresses, deduping exact text by default. Unlike
    set_comments (which overwrites), this preserves existing annotations — use
    it for incremental commentary. scope='auto' (default) writes a function
    comment when addr is a function start, otherwise a line comment; force
    with scope='func' or 'line'. dedupe=True skips writes when the exact
    stripped text already appears on its own line."""
    if isinstance(items, dict):
        items = [items]

    if len(items) > _MAX_BATCH_SIZE:
        raise IDAError(f"Batch too large: maximum {_MAX_BATCH_SIZE} items per request")

    results: list[AppendCommentResult] = []
    for item in items:
        addr_str = item.get("addr", "")
        comment = item.get("comment", "")
        scope = str(item.get("scope", "auto") or "auto").lower()
        dedupe = bool(item.get("dedupe", True))

        try:
            ea = parse_address(addr_str)
            if scope not in {"auto", "func", "line"}:
                results.append({"addr": addr_str, "error": f"Unsupported scope: {scope}"})
                continue
            if not ida_bytes.is_mapped(ea):
                results.append({"addr": addr_str, "error": f"Unmapped address {ea:#x}"})
                continue

            fn = idaapi.get_func(ea)
            use_func_comment = scope == "func" or (
                scope == "auto" and fn is not None and fn.start_ea == ea
            )

            if use_func_comment:
                if fn is None:
                    results.append({"addr": addr_str, "error": f"No function found at {hex(ea)}"})
                    continue
                target_ea = fn.start_ea
                current = idc.get_func_cmt(target_ea, False) or ""
                new_comment, skipped = _append_comment_text(current, comment, dedupe=dedupe)
                if skipped:
                    results.append({"addr": addr_str, "scope": "func", "skipped": True})
                    continue
                if not idc.set_func_cmt(target_ea, new_comment, False):
                    results.append({
                        "addr": addr_str,
                        "error": f"Failed to set function comment at {hex(target_ea)}",
                    })
                    continue
                results.append({"addr": addr_str, "scope": "func", "appended": True})
                continue

            current = idaapi.get_cmt(ea, False) or ""
            new_comment, skipped = _append_comment_text(current, comment, dedupe=dedupe)
            if skipped:
                results.append({"addr": addr_str, "scope": "line", "skipped": True})
                continue
            if not idaapi.set_cmt(ea, new_comment, False):
                results.append({
                    "addr": addr_str,
                    "error": f"Failed to set disassembly comment at {hex(ea)}",
                })
                continue
            results.append({"addr": addr_str, "scope": "line", "appended": True})
        except Exception as e:
            results.append({"addr": addr_str, "error": str(e)})

    return results


# ============================================================================
# Code / Function Definition & Undefinition
# ============================================================================


# Cap on the number of bytes a single undefine call may affect. Prevents a
# stray `end` address or oversized `size` from wiping large regions of the
# IDB. Mirrors this project's 1 MB memory read/write caps in spirit.
_MAX_UNDEFINE_BYTES = 16 * 1024 * 1024


@tool
@idasync
def define_func(items: list[DefineOp] | DefineOp) -> list[DefineResult]:
    """Define a function at each given address. IDA infers bounds unless an
    explicit end address is provided. Returns {addr, start, end} on success or
    {addr, start, error} if the function already exists or add_func fails.
    Use this when IDA auto-analysis missed a function entry point."""
    if isinstance(items, dict):
        items = [items]

    if len(items) > _MAX_BATCH_SIZE:
        raise IDAError(f"Batch too large: maximum {_MAX_BATCH_SIZE} items per request")

    results: list[DefineResult] = []
    had_success = False
    for item in items:
        addr_str = item.get("addr", "")
        end_str = item.get("end", "")

        try:
            start_ea = parse_address(addr_str)
            if not idaapi.is_loaded(start_ea):
                results.append({
                    "addr": addr_str,
                    "start": hex(start_ea),
                    "error": f"Address {hex(start_ea)} is not mapped in the IDB",
                })
                continue
            end_ea = parse_address(end_str) if end_str else idaapi.BADADDR

            if end_ea != idaapi.BADADDR and end_ea <= start_ea:
                results.append({
                    "addr": addr_str,
                    "start": hex(start_ea),
                    "end": hex(end_ea),
                    "error": f"Invalid range: end ({hex(end_ea)}) must be greater than start ({hex(start_ea)})",
                })
                continue

            existing = idaapi.get_func(start_ea)
            if existing and existing.start_ea == start_ea:
                results.append({
                    "addr": addr_str,
                    "start": hex(start_ea),
                    "error": "Function already exists at this address",
                })
                continue
            if existing and existing.start_ea != start_ea:
                results.append({
                    "addr": addr_str,
                    "start": hex(start_ea),
                    "error": (
                        f"Address {hex(start_ea)} is inside function at "
                        f"{hex(existing.start_ea)}; cannot start a new function here"
                    ),
                })
                continue

            if ida_funcs.add_func(start_ea, end_ea):
                func = idaapi.get_func(start_ea)
                had_success = True
                results.append({
                    "addr": addr_str,
                    "start": hex(func.start_ea),
                    "end": hex(func.end_ea),
                })
            else:
                results.append({
                    "addr": addr_str,
                    "start": hex(start_ea),
                    "error": "define_func failed",
                })
        except Exception as e:
            results.append({"addr": addr_str, "error": str(e)})

    if had_success:
        invalidate_funcs_cache()
        invalidate_globals_cache()

    return results


@tool
@idasync
def define_code(items: list[DefineOp] | DefineOp) -> list[DefineResult]:
    """Convert raw bytes to a code instruction at each given address. Returns
    {addr, ea, length} on success (length is the instruction byte length) or
    {addr, ea, error} if create_insn failed. Use this when IDA classified an
    instruction as data or failed to decode."""
    if isinstance(items, dict):
        items = [items]

    if len(items) > _MAX_BATCH_SIZE:
        raise IDAError(f"Batch too large: maximum {_MAX_BATCH_SIZE} items per request")

    results: list[DefineResult] = []
    for item in items:
        addr_str = item.get("addr", "")

        try:
            ea = parse_address(addr_str)
            if not idaapi.is_loaded(ea):
                results.append({
                    "addr": addr_str,
                    "ea": hex(ea),
                    "error": f"Address {hex(ea)} is not mapped in the IDB",
                })
                continue
            length = ida_ua.create_insn(ea)
            if length > 0:
                results.append({"addr": addr_str, "ea": hex(ea), "length": length})
            else:
                results.append({
                    "addr": addr_str,
                    "ea": hex(ea),
                    "error": "Failed to create instruction",
                })
        except Exception as e:
            results.append({"addr": addr_str, "error": str(e)})

    return results


@tool
@idasync
def undefine(items: list[UndefineOp] | UndefineOp) -> list[DefineResult]:
    """Undefine item(s) at each address, converting them back to raw bytes.
    Size is determined from `end` (exclusive) or `size`; defaults to 1 byte.
    Uses ida_bytes.DELIT_EXPAND so adjacent items spanning into the range are
    fully removed. Returns {addr, start, size} on success."""
    if isinstance(items, dict):
        items = [items]

    if len(items) > _MAX_BATCH_SIZE:
        raise IDAError(f"Batch too large: maximum {_MAX_BATCH_SIZE} items per request")

    results: list[DefineResult] = []
    for item in items:
        addr_str = item.get("addr", "")
        end_str = item.get("end", "")
        size = item.get("size", 0)

        try:
            start_ea = parse_address(addr_str)
            if not idaapi.is_loaded(start_ea):
                results.append({
                    "addr": addr_str,
                    "start": hex(start_ea),
                    "error": f"Address {hex(start_ea)} is not mapped in the IDB",
                })
                continue

            if end_str:
                end_ea = parse_address(end_str)
                nbytes = end_ea - start_ea
            elif size:
                nbytes = size
            else:
                nbytes = 1

            if nbytes <= 0:
                results.append({
                    "addr": addr_str,
                    "start": hex(start_ea),
                    "error": f"Invalid range: {nbytes} bytes",
                })
                continue

            if nbytes > _MAX_UNDEFINE_BYTES:
                results.append({
                    "addr": addr_str,
                    "start": hex(start_ea),
                    "error": (
                        f"Range too large: {nbytes} bytes exceeds "
                        f"_MAX_UNDEFINE_BYTES ({_MAX_UNDEFINE_BYTES}). "
                        "Split into smaller undefine calls."
                    ),
                })
                continue

            if ida_bytes.del_items(start_ea, ida_bytes.DELIT_EXPAND, nbytes):
                results.append({
                    "addr": addr_str,
                    "start": hex(start_ea),
                    "size": nbytes,
                })
            else:
                results.append({
                    "addr": addr_str,
                    "start": hex(start_ea),
                    "error": "undefine failed",
                })
        except Exception as e:
            results.append({"addr": addr_str, "error": str(e)})

    return results
