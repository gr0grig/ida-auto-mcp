"""Stack frame operations for ida-auto-mcp.

This module provides batch operations for managing stack frame variables,
including reading, creating, and deleting stack variables in functions.
"""

from typing import Annotated
import ida_typeinf
import ida_frame
import idaapi

from . import compat

from .rpc import tool
from .sync import IDAError, idasync
from .utils import (
    normalize_list_input,
    normalize_dict_list,
    parse_address,
    get_type_by_name,
    StackVarDecl,
    StackVarDelete,
    get_stack_frame_variables_internal,
)


# ============================================================================
# Stack Frame Operations
# ============================================================================


@tool
@idasync
def stack_frame(addrs: Annotated[list[str] | str, "Address(es)"]) -> list[dict]:
    """List the stack frame variables of one or more functions.

    Returns each local's name, offset, size and type — the frame layout behind
    the var_NN names in decompiler output."""
    addrs = normalize_list_input(addrs)
    results = []

    for addr in addrs:
        try:
            ea = parse_address(addr)
            vars = get_stack_frame_variables_internal(ea, True)
            results.append({"addr": addr, "vars": vars})
        except Exception as e:
            results.append({"addr": addr, "vars": None, "error": str(e)})

    return results


def _frame_members(fn):
    frame = ida_typeinf.tinfo_t()
    fields = ida_typeinf.udt_type_data_t()
    if not ida_frame.get_func_frame(frame, fn) or not frame.get_udt_details(fields):
        raise IDAError("Cannot read the function frame")
    return frame, fields


def _member_identity(field):
    return (field.offset, field.size, field.name, str(field.type), field.cmt,
            field.is_retaddr(), field.is_savregs())


@tool
@idasync
def repair_frame(addr: str, preview: bool = True) -> dict:
    """Preview a missing return address slot for Hex-Rays 'function frame is wrong'. Apply with preview=false at an exact function entry. Requires a free slot, matching pointer width and undo support. Verify the special member, original fields and two fresh decompilations. Use undo_annotations with the returned token to undo."""
    import ida_hexrays as hx
    from .api_formats import _undoable
    from .api_decomp_scan import _ctree_digest, _warm_state

    ea = parse_address(addr)
    fn = idaapi.get_func(ea)
    if not fn or fn.start_ea != ea:
        raise IDAError("Expected an exact function entry")
    if not hx.init_hexrays_plugin():
        raise IDAError("Hex-Rays is unavailable")
    flags = hx.DECOMP_NO_CACHE | hx.DECOMP_NO_WAIT | hx.DECOMP_GXREFS_NOUPD
    hf = hx.hexrays_failure_t()
    if hx.decompile(ea, hf, flags) or hf.code != hx.MERR_BADFRAME:
        raise IDAError("Expected a current MERR_BADFRAME failure")
    frame, fields = _frame_members(fn)
    offset = ida_frame.frame_off_retaddr(fn)
    size = ida_frame.get_frame_retsize(fn)
    ptr = ida_typeinf.tinfo_t()
    if (size <= 0 or offset != fn.frsize + fn.frregs
            or not ptr.create_ptr(ida_typeinf.tinfo_t(ida_typeinf.BT_UNKNOWN))
            or ptr.get_size() != size):
        raise IDAError("Inconsistent return address layout")
    name = ida_frame.FRAME_UDM_NAME_R
    start, stop = 8 * offset, 8 * (offset + size)
    if any(m.is_retaddr() or m.name == name or
           (m.offset < stop and m.offset + m.size > start) for m in fields):
        raise IDAError("Return address already present or occupied")
    original = {_member_identity(m): ida_typeinf.tinfo_t(m.type) for m in fields}
    result = dict(addr=hex(ea), offset=offset, size=size, member=name, preview=preview)
    if preview:
        return dict(result, applied=False)

    def verify(restore=False):
        current, members = _frame_members(idaapi.get_func(ea))
        if restore:
            # Hex-Rays can infer new widths even on a NO_CACHE read. Restore
            # original fields before each independent pass and before commit.
            changed = original.keys() - {_member_identity(m) for m in members}
            for key in sorted(changed):
                off, _, old_name, *_ = key
                same = any(m.offset == off and m.name == old_name and not m.is_special_member()
                           for m in members)
                if not same or off % 8 or not ida_frame.set_frame_member_type(
                        idaapi.get_func(ea), off // 8, original[key], None, ida_typeinf.ETF_NO_ARRAY):
                    raise IDAError("Cannot preserve original stack member")
            if changed:
                current, members = _frame_members(idaapi.get_func(ea))
        slots = [i for i, m in enumerate(members) if m.is_retaddr()
                 and m.offset == start and m.size == size * 8 and m.name == name]
        if (len(slots) != 1 or not ida_frame.is_special_frame_member(current.get_udm_tid(slots[0]))
                or not set(original).issubset({_member_identity(m) for m in members})):
            raise IDAError("Frame member verification failed")

    def apply():
        member = ida_typeinf.udm_t(name, ptr, start)
        member.set_retaddr()
        if frame.add_udm(member) != ida_typeinf.TERR_OK:
            raise IDAError("Cannot create the special return address member")
        _warm_state.clear()
        verify()
        # Let Hex-Rays propagate guesses before comparing two independent
        # inspections. Never pick one side of an oscillating prototype.
        trees, returns = [], []
        for index in range(4):
            cf = hx.decompile(ea, None, flags)
            if not cf:
                raise IDAError("Repaired frame did not decompile")
            cf.get_pseudocode()
            if index >= 2:
                trees.append(_ctree_digest(cf))
                returns.append(str(cf.type.get_rettype()))
            del cf
            verify(restore=True)
        if trees[0] != trees[1]:
            reason = "Unstable decompilation after frame repair"
            if returns[0] != returns[1]:
                reason += (f". Return type changed from {returns[0]} to {returns[1]}. "
                           "Confirm the prototype independently and apply it with set_type before retrying.")
            raise IDAError(reason)
        verify()

    outcome = _undoable(result, apply)
    return dict(outcome, verified=outcome["applied"])


@tool
@idasync
def declare_stack(
    items: list[StackVarDecl] | StackVarDecl,
) -> list[dict]:
    """Declare a stack variable at the byte offset reported by stack_frame.

    An existing member can be renamed and retyped at its start. A declaration
    crossing another member is rejected before IDA can change either member.
    """
    items = normalize_dict_list(items)
    results = []
    for item in items:
        fn_addr = item.get("addr", "")
        offset = item.get("offset", "")
        var_name = item.get("name", "")
        type_name = item.get("ty", "")

        try:
            func = idaapi.get_func(parse_address(fn_addr))
            if not func:
                results.append(
                    {"addr": fn_addr, "name": var_name, "error": "No function found"}
                )
                continue

            frame_offset = parse_address(offset)

            frame_tif = ida_typeinf.tinfo_t()
            if not ida_frame.get_func_frame(frame_tif, func):
                results.append(
                    {"addr": fn_addr, "name": var_name, "error": "No frame returned"}
                )
                continue

            tif = get_type_by_name(type_name)
            members = ida_typeinf.udt_type_data_t()
            if not frame_tif.get_udt_details(members):
                raise ValueError("Cannot read the function's stack frame layout")
            start = frame_offset * 8
            size = tif.get_size()
            if size <= 0 or size == idaapi.BADADDR:
                raise ValueError(f"{type_name} has no fixed storage size")
            end = start + size * 8
            for idx, member in enumerate(members):
                if member.offset >= end or member.offset + member.size <= start:
                    continue
                if member.offset != start:
                    raise ValueError(f"Declaration overlaps {member.name} at frame offset {member.offset // 8:#x}")
                if ida_frame.is_special_frame_member(frame_tif.get_udm_tid(idx)):
                    raise ValueError(f"{member.name} is a special frame member")
            # stack_frame reports offsets from the start of the frame, while
            # define_stkvar expects a signed frame-pointer displacement.
            displacement = ida_frame.soff_to_fpoff(func, frame_offset)
            if not ida_frame.define_stkvar(func, var_name, displacement, tif):
                results.append(
                    {"addr": fn_addr, "name": var_name, "error": "Failed to define"}
                )
                continue

            results.append({"addr": fn_addr, "name": var_name, "ok": True})
        except Exception as e:
            results.append({"addr": fn_addr, "name": var_name, "error": str(e)})

    return results


@tool
@idasync
def delete_stack(
    items: list[StackVarDelete] | StackVarDelete,
) -> list[dict]:
    """Delete stack vars"""

    items = normalize_dict_list(items)
    results = []
    for item in items:
        fn_addr = item.get("addr", "")
        var_name = item.get("name", "")

        try:
            func = idaapi.get_func(parse_address(fn_addr))
            if not func:
                results.append(
                    {"addr": fn_addr, "name": var_name, "error": "No function found"}
                )
                continue

            frame_tif = ida_typeinf.tinfo_t()
            if not ida_frame.get_func_frame(frame_tif, func):
                results.append(
                    {"addr": fn_addr, "name": var_name, "error": "No frame returned"}
                )
                continue

            idx, udm = compat.tinfo_get_udm(frame_tif, var_name)
            if not udm:
                results.append(
                    {
                        "addr": fn_addr,
                        "name": var_name,
                        "error": f"{var_name} not found",
                    }
                )
                continue

            tid = frame_tif.get_udm_tid(idx)
            if ida_frame.is_special_frame_member(tid):
                results.append(
                    {
                        "addr": fn_addr,
                        "name": var_name,
                        "error": f"{var_name} is special frame member",
                    }
                )
                continue

            udm = ida_typeinf.udm_t()
            frame_tif.get_udm_by_tid(udm, tid)
            offset = udm.offset // 8
            size = udm.size // 8
            if ida_frame.is_funcarg_off(func, offset):
                results.append(
                    {
                        "addr": fn_addr,
                        "name": var_name,
                        "error": f"{var_name} is argument member",
                    }
                )
                continue

            if not ida_frame.delete_frame_members(func, offset, offset + size):
                results.append(
                    {"addr": fn_addr, "name": var_name, "error": "Failed to delete"}
                )
                continue

            results.append({"addr": fn_addr, "name": var_name, "ok": True})
        except Exception as e:
            results.append({"addr": fn_addr, "name": var_name, "error": str(e)})

    return results
