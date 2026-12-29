"""Conservative x86-32 proof of register results omitted by a scalar prototype."""
from itertools import islice

import ida_bytes
import ida_funcs
from . import compat
import ida_gdl
import ida_idp
import ida_ua
import idautils


def _access(ins, reg):
    accesses = ida_idp.reg_accesses_t()
    if ida_idp.ph_get_reg_accesses(accesses, ins, 0) <= 0:
        return None
    read = write = full = False
    zero = (ins.get_canon_mnem() in ("xor", "sub") and ins.ops[0].type == ida_ua.o_reg
            and ins.ops[1].type == ida_ua.o_reg and ins.ops[0].reg == ins.ops[1].reg)
    for a in accesses:
        if a.regnum != reg:
            continue
        read |= bool(a.access_type & ida_idp.READ_ACCESS and not (zero and a.opnum in (0, 1)))
        if a.access_type & ida_idp.WRITE_ACCESS:
            write = True
            full |= a.range.bitoff() == 0 and a.range.bitsize() >= 32
    return read, write, full


def _call_targets(entry, stats):
    from .control_evidence import pointer_load,slot_for_call
    seen = set()
    for site in idautils.CodeRefsTo(entry, False):
        ins = ida_ua.insn_t()
        if (
            ida_ua.decode_insn(ins, site)
            and ida_idp.is_call_insn(ins)
            and ins.ops[0].type in (ida_ua.o_near, ida_ua.o_far)
            and ins.ops[0].addr == entry
        ):
            seen.add(site)
            yield site, None
    if stats is None:
        return
    import ida_ida

    width = 8 if ida_ida.inf_is_64bit() else 4
    for slot in idautils.DataRefsTo(entry):
        if not ida_bytes.is_data(ida_bytes.get_flags(slot)):
            continue
        raw = ida_bytes.get_bytes(slot, width)
        if not raw or int.from_bytes(raw, "little") != entry:
            continue
        for site in idautils.DataRefsTo(slot):
            if site in seen:
                continue
            ins = ida_ua.insn_t()
            if (
                ida_ua.decode_insn(ins, site)
                and ida_idp.is_call_insn(ins)
                and ins.ops[0].type == ida_ua.o_mem
                and ins.ops[0].addr == slot
            ):
                seen.add(site)
                yield site, slot
                continue
            if not ida_ua.decode_insn(ins,site) or not pointer_load(ins,ins.ops[0].reg,width):
                stats.setdefault("unresolved",[]).append(hex(site))
                continue
            cursor=site
            for _ in range(32):
                refs=list(idautils.CodeRefsFrom(cursor,True))
                if len(refs)!=1 or not ida_ua.decode_insn(ins,refs[0]):
                    break
                cursor=refs[0]
                if ida_idp.is_call_insn(ins):
                    if slot_for_call(ins)==slot:
                        if cursor not in seen:
                            seen.add(cursor)
                            yield cursor,slot
                        cursor=None
                    break
            if cursor is not None:
                stats.setdefault("unresolved",[]).append(hex(site))


def _consumers(entry, registers, limit=64, stats=None):
    seen = {}
    if stats is not None:
        stats.update(sites=0, site_limit=limit, step_limit=64, truncated=False)
    for index, (site, slot) in enumerate(islice(_call_targets(entry, stats), limit + 1)):
        if index == limit:
            if stats is not None:
                stats["truncated"] = True
            break
        if stats is not None:
            stats["sites"] += 1
        ins = ida_ua.insn_t()
        if not ida_ua.decode_insn(ins, site) or not ida_idp.is_call_insn(ins):
            continue
        if slot is not None:
            stats.setdefault("indirect_slots", {})[hex(site)] = hex(slot)
        caller = ida_funcs.get_func(site)
        if not caller:
            if stats is not None:
                stats.setdefault("unresolved",[]).append(hex(site))
            continue
        work = [(site + ins.size, frozenset(registers) - seen.keys())]
        visited = set()
        while work and len(visited) < 64:
            ea, remaining = work.pop()
            pending = set(remaining) - seen.keys()
            state = (ea, frozenset(pending))
            if not pending or state in visited:
                continue
            if not compat.function_contains(caller, ea):
                if stats is not None:
                    stats.setdefault("unresolved",[]).append(hex(ea))
                continue
            visited.add(state)
            if (
                not ida_bytes.is_code(ida_bytes.get_flags(ea))
                or not ida_ua.decode_insn(ins, ea)
                or ida_idp.is_call_insn(ins)
            ):
                if stats is not None:
                    stats.setdefault("unresolved",[]).append(hex(ea))
                continue
            if ins.get_canon_mnem() in ("ret", "retn"):
                continue
            mnem = ins.get_canon_mnem()
            if mnem.startswith("j"):
                if ins.ops[0].type in (ida_ua.o_near, ida_ua.o_far):
                    work.extend((n, pending) for n in idautils.CodeRefsFrom(ea, True))
                elif stats is not None:
                    stats.setdefault("unresolved",[]).append(hex(ea))
                continue
            for reg in tuple(pending):
                rw = _access(ins, reg)
                if rw is None:
                    if stats is not None:
                        stats["truncated"] = True
                    pending.remove(reg)
                elif rw[0] or rw[1]:
                    if rw[0]:
                        seen[reg] = (site, ea)
                    pending.remove(reg)
            if not ins.get_canon_feature() & (ida_idp.CF_STOP | ida_idp.CF_JUMP):
                work.append((ea + ins.size, pending))
        if work and stats is not None:
            stats["truncated"] = True
        if len(seen) == len(registers):
            break
    return seen


def _definition(block, reg, visited):
    if block.id in visited or len(visited) >= 12:
        return None
    ins = ida_ua.insn_t()
    for ea in reversed(list(idautils.Heads(block.start_ea, block.end_ea))):
        if not ida_ua.decode_insn(ins, ea) or ida_idp.is_call_insn(ins):
            return None
        mnem = ins.get_canon_mnem()
        if mnem in ("ret", "retn", "nop") or mnem.startswith("j"):
            continue
        rw = _access(ins, reg)
        if rw is None:
            return None
        if rw[1]:
            if (not rw[2] or mnem not in ("mov", "lea", "xor", "sub")
                    or ins.ops[0].type != ida_ua.o_reg or ins.ops[0].reg != reg):
                return None
            # A reload from memory may restore the incoming value of a saved register.
            if mnem == "mov" and ins.ops[1].type not in (ida_ua.o_reg, ida_ua.o_imm):
                return None
            if mnem == "mov" and ins.ops[1].type == ida_ua.o_reg and ins.ops[1].reg == reg:
                return None
            return {ea}
    preds = list(block.preds())
    if not preds:
        return None
    result = set()
    for pred in preds:
        defs = _definition(pred, reg, visited | {block.id})
        if not defs:
            return None
        result.update(defs)
    return result


def scalar_result_evidence(func, details):
    if not details.rettype.is_integral() or details.rettype.get_size() > 8:
        return
    loc = details.retloc
    if not loc.is_reg1() and not loc.is_reg2():
        return
    declared = {loc.reg1()}
    if loc.is_reg2():
        declared.add(loc.reg2())
    regs = {ida_idp.str2reg(s): s for s in ("edx", "ecx", "ebx")}
    witnesses = _consumers(func.start_ea, set(regs) - declared)
    if not witnesses:
        return
    graph = ida_gdl.FlowChart(func, flags=ida_gdl.FC_PREDS)
    exits = []
    ins = ida_ua.insn_t()
    for block in graph:
        if list(block.succs()):
            continue
        ea = ida_bytes.prev_head(block.end_ea, block.start_ea)
        if not ida_ua.decode_insn(ins, ea) or ins.get_canon_mnem() not in ("retn", "ret"):
            return
        exits.append(block)
    if not exits:
        return
    for reg, (site, use) in witnesses.items():
        definitions = [_definition(b, reg, set()) for b in exits]
        if all(definitions):
            addrs = sorted(set.union(*definitions))
            yield regs[reg], addrs, site, use
