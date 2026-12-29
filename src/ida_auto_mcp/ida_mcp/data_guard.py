"""Guard existing physical structures against unintended scalar fragmentation."""
import ida_auto
import ida_bytes as b
from ida_idaapi import BADADDR
import ida_idp
import ida_nalt
import ida_netnode
import ida_typeinf as ti
import ida_xref as xr


def _outgoing(ea):
    refs = {}
    it = xr.xrefblk_t()
    more = it.first_from(ea, xr.XREF_DATA)
    while more:
        if b.is_mapped(it.to):
            refs[it.to] = (it.type, bool(it.user))
        more = it.next_from()
    return refs


def _restore_refs(ea, refs):
    # IDA stores references on the item head, including member offsets.
    # Do not silently downgrade user xrefs or overwrite another reference kind.
    current = _outgoing(ea)
    for target, (kind, user) in refs.items():
        if not b.is_mapped(target):
            raise RuntimeError(f"Data reference target no longer mapped: {target:#x}")
        if target in current and current[target] != (kind, user):
            raise RuntimeError(f"Conflicting data reference {ea:#x} -> {target:#x}")
        if target not in current:
            xr.add_dref(ea, target, kind | (xr.XREF_USER if user else 0))
    current = _outgoing(ea)
    for target, expected in refs.items():
        if current.get(target) != expected:
            raise RuntimeError(f"Missing outgoing data reference {ea:#x} -> {target:#x}")
        it = xr.xrefblk_t()
        more = it.first_to(target, xr.XREF_DATA)
        while more and it.frm != ea:
            more = it.next_to()
        if not more or (it.type, bool(it.user)) != expected:
            raise RuntimeError(f"Missing reverse data reference {target:#x} from {ea:#x}")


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


class _Created(ida_idp.IDB_Hooks):
    """IDA can re-expand a newly created structure into scalars after return."""
    def __init__(self):
        super().__init__()
        self.records = set()
        self.idle = ida_auto.auto_is_ok()
        self.auto = set()
        self.draining = False

    def changing_ti(self, ea, new_type, new_fnames):
        # set_tinfo can replace the semantic UDT before ev_undefine.
        # Save the original metadata while it is still available.
        # A newly created head may acquire a semantic declaration, then
        # lose it again in the very same call. Skip only its initial binding.
        try:
            if ea in self.records:
                current = ti.tinfo_t()
                if not ida_nalt.get_tinfo(current, ea) or not current.is_udt():
                    return
            self.watch.ev_undefine(ea)
        except Exception as exc:
            self.record_error(f"changing_ti {ea:#x}", exc)

    def make_data(self, ea, flags, tid, length):
        try:
            self._make_data(ea, flags, tid, length)
        except Exception as exc:
            self.record_error(f"make_data {ea:#x}", exc)
        return 0

    def _make_data(self, ea, flags, tid, length):
        if b.is_struct(flags):
            self.records.add(ea)
        elif (self.draining or ida_auto.get_auto_state() != ida_auto.AU_NONE) and b.is_struct(b.get_flags(ea)):
            # Some native analyzers replace structures without ev_undefine.
            # make_data runs before the first scalar overwrites the head.
            self.watch.ev_undefine(ea)
            self.auto.add(ea)
        return 0

    def protect(self, restored):
        if not self.idle:
            return 0  # Never discard analysis pending before the request.
        count = 0
        for ea in self.records | restored:
            if not b.is_struct(b.get_flags(ea)):
                continue
            size = b.get_item_size(ea)
            if ida_auto.peek_auto_queue(ea, ida_auto.AU_USED) >= ea + size:
                continue
            t = ti.tinfo_t()
            if ida_nalt.get_tinfo(t, ea) and t.is_udt() and t.get_size() == size:
                # The old scalar heads can also be queued inside the new UDT.
                ida_auto.auto_unmark(ea, ea + size, ida_auto.AU_USED)
                count += 1
        return count


def flexible_record(ea):
    """The physical extent includes the tail, unlike the UDT's static size."""
    if not b.is_struct(b.get_flags(ea)):
        return None
    tid = ida_nalt.get_strid(ea)
    typ = ti.tinfo_t()
    if tid == BADADDR or not typ.get_type_by_tid(tid) or not typ.is_varstruct():
        return None
    import ida_name
    current = ti.tinfo_t()
    return dict(addr=hex(ea), type=str(typ), physical_tid=hex(tid),
                header_size=typ.get_size(), physical=b.get_item_size(ea),
                name=ida_name.get_name(ea) or "", automatic=b.has_auto_name(b.get_flags(ea)),
                declaration=str(current) if ida_nalt.get_tinfo(current, ea) else "")


def _check_flexible(ea, original, refs):
    import ida_name
    current = ti.tinfo_t()
    typed = ida_nalt.get_tinfo(current, ea)
    declaration = str(current) if typed else ""
    tid = hex(ida_nalt.get_strid(ea)) if b.is_struct(b.get_flags(ea)) else None
    size = b.get_item_size(ea)
    name = ida_name.get_name(ea) or ""
    reasons = []
    if tid != original["physical_tid"]:
        reasons.append("physical structure TID changed")
    if size != original["physical"] or b.get_item_head(ea) != ea:
        reasons.append("physical extent changed")
    if declaration != original["declaration"] and not (
            typed and current.is_varstruct() and hex(current.get_tid()) == original["physical_tid"]):
        reasons.append("declaration changed independently of the flexible layout")
    if original["name"] and name != original["name"]:
        reasons.append("original name changed")
    if refs:
        observed = _outgoing(ea)
        if any(observed.get(target) != kind for target, kind in refs.items()):
            reasons.append("outgoing data references lost or changed")
    if reasons:
        return dict(original, restored=False, original_size=original["physical"], physical=size,
                    current_tid=tid, current_type=declaration, current_name=name,
                    error="Flexible structure: " + ", ".join(reasons))


class _Records(ida_idp.IDP_Hooks):
    def __init__(self):
        super().__init__()
        self.before = {}
        self.typed = set()
        self.references = {}
        self.flexible = {}
        self.created = None

    def ev_undefine(self, ea):
        try:
            self._ev_undefine(ea)
        except Exception as exc:
            self.record_error(f"ev_undefine {ea:#x}", exc)
        return 0

    def _ev_undefine(self, ea):
        if ea not in self.before and ea not in self.flexible and b.is_struct(b.get_flags(ea)):
            layout = flexible_record(ea)
            if layout:
                self.flexible[ea] = (layout, _outgoing(ea))
                return 0
            t = ti.tinfo_t()
            size = b.get_item_size(ea)
            # A script can clear semantic tinfo before undefining the
            # physical UDT. Retain the layout even in this order.
            tid = ida_nalt.get_strid(ea)
            if ida_nalt.get_tinfo(t, ea) and t.is_udt() and t.get_size() == size:
                self.typed.add(ea)
            else:
                t = ti.tinfo_t()
                t.get_type_by_tid(tid)
            if t.is_udt() and t.get_size() == size:
                comments = _comments(ea, size) if size <= 65536 else {}
                if size <= 65536:
                    refs = _outgoing(ea)
                    if refs:
                        self.references[ea] = (refs, b.get_bytes(ea, size))
                if self.created.draining or ida_auto.get_auto_state() != ida_auto.AU_NONE:
                    self.created.auto.add(ea)
                self.before[ea] = size, ida_nalt.get_strid(ea), str(t), ida_nalt.is_userti(ea), comments
        return 0


def _restore(ea, size, tid, t, user, comments, propagated, original, pending_refs):
    # Restore the original physical layout (which can use RVA fields)
    # separately from the semantic type. Never consume a new named item,
    # member annotation, typed object, reference target or adjacent object.
    layout = ti.tinfo_t()
    if not layout.get_type_by_tid(tid) or layout.get_size() != size:
        return False
    flags = b.get_flags(ea)
    width = b.get_item_size(ea)
    if b.is_defarg0(flags) and not propagated:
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
    refs = _outgoing(ea)
    if original:
        old, raw = original
        if raw is None or raw != b.get_bytes(ea, size):
            raise RuntimeError("Record bytes changed. Cannot safely replay data references")
        for target, info in old.items():
            if refs.setdefault(target, info) != info:
                raise RuntimeError(f"Conflicting original data reference to {target:#x}")
    for pos in range(ea + 1, ea + size):
        f = b.get_flags(pos)
        if (b.has_user_name(f) or b.has_extra_cmts(f) or b.has_xref(f)
                or ida_nalt.get_tinfo(ti.tinfo_t(), pos)):
            return False
        if b.is_head(f):
            for target, info in _outgoing(pos).items():
                if info[0] != xr.dr_O or refs.setdefault(target, info) != info:
                    raise RuntimeError(f"Cannot merge data reference at {pos:#x} to {target:#x}")
        if propagated:
            # Only analyzer-generated scalar fields and embedded strings.
            if not (b.is_tail(f) or b.is_unknown(f) or b.is_dword(f) or b.is_qword(f) or b.is_strlit(f)):
                return False
            if b.get_item_end(pos) > ea + size:
                return False
        elif b.has_any_name(f) or (not b.is_tail(f) if pos < ea + width else not b.is_unknown(f)):
            return False
    if not b.create_struct(ea, size, tid, True):
        return False
    # Never destroy the rebuilt record a second time on a metadata error.
    # Check the semantic type independently of the physical UDT and flag a
    # partial result if either type or the original annotations cannot be read.
    ida_nalt.set_tinfo(ea, t)
    (ida_nalt.set_userti if user else ida_nalt.clr_userti)(ea)
    if refs:
        pending_refs[ea] = refs, b.get_bytes(ea, size)
    actual = ti.tinfo_t()
    return (b.get_item_size(ea) == size and ida_nalt.get_strid(ea) == tid
            and ida_nalt.get_tinfo(actual, ea) and actual.equals_to(t)
            and ida_nalt.is_userti(ea) == user and _comments(ea, size) == comments)


def protect_records(call):
    watch = _Records()
    created = _Created()
    created.watch = watch
    watch.created = created
    errors, changed, installed = [], [], []

    def record_error(stage, exc):
        if len(errors) < 10:
            errors.append(f"{stage}: {exc}"[:240])

    created.record_error = watch.record_error = record_error
    result = failure = propagation = None
    protected = 0
    pending_refs = {}
    try:
        try:
            for hook in (watch, created):
                if not hook.hook():
                    raise RuntimeError("Cannot monitor data item changes")
                installed.append(hook)
        except Exception as exc:
            failure = exc
            record_error("hook", exc)
        else:
            try:
                result = call()
            except Exception as exc:
                failure = exc
            try:
                # Even a timed-out/cancelled operation can already have committed
                # a type. Let IDA propagate it while both guards are still active.
                # A nonempty queue does not exempt subsequent AU_TYPE work. Run
                # pending analyses under both hooks before protecting rebuilt heads.
                if (ida_auto.peek_auto_queue(0, ida_auto.AU_TYPE) != BADADDR
                        or (not created.idle and (created.records or watch.before or watch.flexible)
                            and ida_auto.peek_auto_queue(0, ida_auto.AU_USED) != BADADDR)):
                    if not ida_auto.is_auto_enabled():
                        raise RuntimeError("Type propagation pending with analysis disabled. Edits may persist.")
                    created.draining = True
                    created.idle = bool(ida_auto.auto_wait() and ida_auto.auto_is_ok())
                    if not created.idle:
                        raise RuntimeError("Type propagation interrupted. Check data integrity before saving.")
            except Exception as exc:
                propagation = exc
    finally:
        for hook in reversed(installed):
            try:
                if hook.unhook() is False:
                    raise RuntimeError("Native hook still active")
            except Exception as exc:
                record_error("unhook", exc)
        for ea, (size, tid, name, user, comments) in list(watch.before.items()):
            actual = None
            try:
                current = ti.tinfo_t()
                actual = b.get_item_size(ea)
                typed = ida_nalt.get_tinfo(current, ea)
                same = typed and str(current) == name
                struct = b.is_struct(b.get_flags(ea))
                row = dict(addr=hex(ea), type=name, declared=size, physical=actual, restored=False)
                if b.get_item_head(ea) != ea or not typed:
                    if (not typed and struct and actual == size and ea not in watch.typed
                            and b.get_item_head(ea) == ea and ida_nalt.get_strid(ea) == tid):
                        continue
                    changed.append(dict(row, declaration_lost=True, error="Original structure declaration lost"))
                    continue
                if not same or actual >= size:
                    # Only exempt an explicitly requested, verified global.
                    # Match the final declaration too, not just its width.
                    requested = isinstance(result, list) and any(
                        isinstance(r, dict) and r.get("addr") == hex(ea)
                        and r.get("ok") and r.get("layout_matches")
                        and r.get("declared_size") == actual and r.get("declaration_verified")
                        and r.get("stored_type") == str(current) for r in result)
                    bad_layout = (current.get_size() != actual
                                  or (same and (not struct or actual != size or ida_nalt.get_strid(ea) != tid)))
                    if bad_layout or (not same and not requested):
                        changed.append(dict(row, current_type=str(current),
                                            error="Original declaration replaced or physical size inconsistent"))
                    continue
                row["restored"] = _restore(ea, size, tid, current, user, comments, ea in created.auto,
                                           watch.references.get(ea), pending_refs)
            except Exception as exc:
                record_error(f"verify {ea:#x}", exc)
                row = dict(addr=hex(ea), type=name, declared=size, physical=actual, restored=False, error=str(exc))
            changed.append(row)
        try:
            if len(installed) == 2:
                protected = created.protect({int(row["addr"], 16) for row in changed if row["restored"]})
        except Exception as exc:
            record_error("protect", exc)
    if pending_refs:
        try:
            if not ida_auto.auto_is_ok() and not (ida_auto.is_auto_enabled() and ida_auto.auto_wait()
                                                  and ida_auto.auto_is_ok()):
                raise RuntimeError("Reference propagation did not finish")
            for row in changed:
                ea = int(row["addr"], 16)
                if not row["restored"]:
                    continue
                try:
                    size, tid, name, user, comments = watch.before[ea]
                    final = ti.tinfo_t()
                    if (b.get_item_size(ea) != size or not b.is_struct(b.get_flags(ea))
                            or ida_nalt.get_strid(ea) != tid or not ida_nalt.get_tinfo(final, ea)
                            or str(final) != name or final.get_size() != size
                            or ida_nalt.is_userti(ea) != user or _comments(ea, size) != comments):
                        raise RuntimeError("Structure changed during reference propagation")
                    if ea in pending_refs:
                        refs, raw = pending_refs[ea]
                        if raw is None or raw != b.get_bytes(ea, size):
                            raise RuntimeError("Record bytes changed during reference propagation")
                        _restore_refs(ea, refs)
                        row["verified_drefs"] = len(refs)
                except Exception as exc:
                    row.update(restored=False, error=str(exc))
        except Exception as exc:
            record_error("verify references", exc)
            for row in changed:
                if int(row["addr"], 16) in pending_refs and row["restored"]:
                    row.update(restored=False, error=str(exc))
    for ea, (layout, refs) in watch.flexible.items():
        try:
            issue = _check_flexible(ea, layout, refs)
            if issue:
                changed.append(issue)
        except Exception as exc:
            record_error(f"verify flexible structure {ea:#x}", exc)
    failed = [r for r in changed if not r["restored"]]
    report = dict(complete=not errors and propagation is None, affected=len(changed), mismatches=len(failed), protected=protected,
                  examples=(failed or changed)[:20])
    if errors:
        report["guard_errors"] = errors
    if propagation is not None:
        report["propagation_error"] = str(propagation)
    if failure is not None or propagation is not None:
        error = failure if failure is not None else propagation
        if changed or protected or errors or propagation is not None:
            error.data_integrity = report
        raise error
    if changed or protected or errors:
        if result == [] and (failed or errors):
            result.append({})
        for output in result if isinstance(result, list) else [result]:
            if isinstance(output, dict):
                if failed or errors or output is (result[0] if isinstance(result, list) else result):
                    output["data_integrity"] = report
                if failed or errors:
                    output.update(ok=False, status="integrity_failed", partial=True)
                    output["error"] = ((output.get("error") or "") +
                                       " Data integrity check failed after batch. Edits may persist. Inspect data_integrity.").strip()
    return result
