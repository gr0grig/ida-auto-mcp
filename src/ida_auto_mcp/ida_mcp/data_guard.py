"""Guard existing physical structures against unintended scalar fragmentation."""
import ida_bytes as b
from ida_idaapi import BADADDR
import ida_idp
import ida_nalt
import ida_netnode
import ida_typeinf as ti


def _comments(ea, size):
    # get_cmt on a tail returns the head comment. The original comments
    # at member offsets become visible again when a structure is split.
    result = {}
    for pos in range(ea, ea + size):
        node = ida_netnode.netnode(ida_nalt.ea2node(pos))
        pair = (node.supval(ida_nalt.NSUP_CMT), node.supval(ida_nalt.NSUP_REPCMT))
        if any(pair):
            result[pos] = pair
    return result


class _Records(ida_idp.IDP_Hooks):
    def __init__(self):
        super().__init__()
        self.before = {}

    def ev_undefine(self, ea):
        if ea not in self.before and b.is_struct(b.get_flags(ea)):
            t = ti.tinfo_t()
            size = b.get_item_size(ea)
            if ida_nalt.get_tinfo(t, ea) and t.is_udt() and t.get_size() == size:
                comments = _comments(ea, size) if size <= 65536 else {}
                self.before[ea] = size, ida_nalt.get_strid(ea), str(t), ida_nalt.is_userti(ea), comments
        return 0


def _restore(ea, size, tid, t, user, comments):
    # Restore the original physical layout (which can use RVA fields)
    # separately from the semantic type. Never consume a new named item,
    # member annotation, typed object, reference target or adjacent object.
    layout = ti.tinfo_t()
    if not layout.get_type_by_tid(tid) or layout.get_size() != size:
        return False
    flags = b.get_flags(ea)
    width = b.get_item_size(ea)
    if b.is_defarg0(flags):
        # IDA annotates a split pointer as an offset automatically.
        first = next(iter(layout.iter_udt()), None)
        if not (b.is_off0(flags) and first and first.offset == 0 and
                first.size == width * 8 and first.type.is_ptr()):
            return False
    if (size > 65536 or not
            ((width == 4 and b.is_dword(flags)) or (width == 8 and b.is_qword(flags)))):
        return False
    if _comments(ea, size) != comments:
        return False
    for pos in range(ea + 1, ea + size):
        f = b.get_flags(pos)
        if ((not b.is_tail(f) if pos < ea + width else not b.is_unknown(f))
                or b.has_any_name(f) or b.has_extra_cmts(f) or b.has_xref(f)
                or ida_nalt.get_tinfo(ti.tinfo_t(), pos)):
            return False
    if not b.create_struct(ea, size, tid, True):
        return False
    verified = False
    try:
        ida_nalt.set_tinfo(ea, t)
        (ida_nalt.set_userti if user else ida_nalt.clr_userti)(ea)
        actual = ti.tinfo_t()
        verified = (b.get_item_size(ea) == size and ida_nalt.get_strid(ea) == tid
                    and ida_nalt.get_tinfo(actual, ea) and actual.equals_to(t) and _comments(ea, size) == comments)
        return verified
    finally:
        if not verified:
            b.del_items(ea, b.DELIT_SIMPLE, size)
            b.create_data(ea, b.FF_DWORD if width == 4 else b.FF_QWORD, width, BADADDR)
            ida_nalt.set_tinfo(ea, t)


def protect_records(call):
    watch = _Records()
    if not watch.hook():
        raise RuntimeError("Cannot monitor data item changes")
    changed = []
    try:
        result = call()
    finally:
        watch.unhook()
        for ea, (size, tid, name, user, comments) in watch.before.items():
            current = ti.tinfo_t()
            actual = b.get_item_size(ea)
            if (actual >= size or b.get_item_head(ea) != ea or not ida_nalt.get_tinfo(current, ea)
                    or str(current) != name or current.get_size() != size):
                continue
            row = dict(addr=hex(ea), type=name, declared=size, physical=actual, restored=False)
            try:
                row["restored"] = _restore(ea, size, tid, current, user, comments)
            except Exception as exc:
                row["error"] = str(exc)
            changed.append(row)
    if changed:
        failed = [r for r in changed if not r["restored"]]
        for output in result if isinstance(result, list) else [result]:
            if isinstance(output, dict):
                if failed or output is (result[0] if isinstance(result, list) else result):
                    output["data_integrity"] = dict(affected=len(changed), mismatches=len(failed),
                                                    examples=(failed or changed)[:20])
                if failed:
                    output.update(ok=False, status="integrity_failed", partial=True)
                    output["error"] = ((output.get("error") or "") +
                                       " Data fragmentation after batch. Edits may persist. Inspect data_integrity.").strip()
    return result
