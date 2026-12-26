"""Join-aware register evidence for decoded x86 functions. Unknown paths never authorize edits."""

from collections import defaultdict, deque

import ida_bytes
import ida_idp
import ida_name
import ida_nalt
import ida_typeinf
import ida_ua


def _offset_context(base, target):
    head = ida_bytes.get_item_head(target)
    exact = ida_name.get_ea_name(head)
    # Keep the actual item even when it is unnamed. Nearby names are hints only.
    nearest = None
    cursor = head
    for _ in range(256):
        flags = ida_bytes.get_flags(cursor)
        if ida_bytes.is_data(flags) and ida_bytes.has_name(flags):
            nearest = dict(addr=hex(cursor), name=ida_name.get_ea_name(cursor), delta=target - cursor)
            break
        prev = ida_bytes.prev_head(cursor, max(0, target - 0x10000))
        if prev >= cursor:
            break
        cursor = prev
    return dict(
        base_name=ida_name.get_ea_name(base),
        target_head=hex(head),
        target_name=exact,
        nearest_named_data=nearest,
        target_delta=target - head,
        target_size=ida_bytes.get_item_size(head),
    )


def _merge(a, b):
    if a is None:
        return b.copy()
    return {r: a[r] | b[r] for r in a.keys() & b.keys()}


class RegisterFlow:
    def __init__(self, entry, details, size):
        self.entry = entry
        self.size = size
        self.start = None
        self.succ = {}
        self.events = defaultdict(list)
        self.arguments = {}
        self.candidates = []
        self.split = {}
        self.pending = None
        for i, arg in enumerate(details or []):
            if arg.argloc.is_reg1():
                self.arguments[i] = (
                    arg.argloc.reg1(),
                    arg.type.get_size(),
                    arg.name or f"arg{i}",
                    bool(arg.flags & (ida_typeinf.FAI_HIDDEN | ida_typeinf.FAI_RETPTR)),
                )
        self.result = details.retloc.reg1() if details is not None and details.retloc.is_reg1() else None

    def block(self, b):
        self.node = b.id
        self.split.clear()
        if b.start_ea == self.entry:
            self.start = b.id
        self.succ[b.id] = [s.id for s in b.succs()]

    def boundary(self, ea, kind):
        self.split.clear()
        self.pending = None
        self.events[self.node].append((ea, kind, None, None, None, None))

    def call(self, ea, inputs, target, reason):
        self.split.clear()
        self.pending = None
        self.events[self.node].append((ea, "call", inputs, None, target, reason))

    def instruction(self, ins, reads, writes, loaded):
        dst, src = ins.ops[0], ins.ops[1]
        op = ins.get_canon_mnem()
        copy = None
        if (
            op == "mov"
            and dst.type == src.type == ida_ua.o_reg
            and ida_ua.get_dtype_size(dst.dtype) == self.size
            and ida_ua.get_dtype_size(src.dtype) == self.size
        ):
            copy = (dst.reg, src.reg)
        if op.startswith(("cmov", "cmpxchg")):
            reads = reads | writes.keys()
        if (
            op == "add"
            and dst.type == src.type == ida_ua.o_reg
            and dst.reg != src.reg
            and all(ida_ua.get_dtype_size(x.dtype) == self.size for x in (dst, src))
        ):
            for scaled, base in ((dst.reg, src.reg), (src.reg, dst.reg)):
                if scaled in self.split:
                    row = self.split[scaled]
                    self.candidates.append(
                        (
                            self.node,
                            len(self.events[self.node]),
                            {base},
                            dict(row, combined_at=hex(ins.ea)),
                            False,
                        )
                    )
        for reg in writes:
            self.split.pop(reg, None)
        if op == "lea" and dst.type == ida_ua.o_reg and ida_ua.get_dtype_size(dst.dtype) == self.size:
            if self.pending:
                self.split[dst.reg] = self.pending
        self.pending = None
        self.events[self.node].append((ins.ea, "step", reads, writes, loaded, copy))

    def displacement(self, ea, op, regs, text, flags, base):
        import re

        original = regs
        regs = {
            r
            for r in regs
            if r >= 0 and not re.search(rf"\b{ida_idp.get_reg_name(r, self.size)}\s*\*", text, re.I)
        }
        ref = ida_nalt.refinfo_t()
        formatted = ida_bytes.is_off(flags, op.n)
        image = bool(formatted and ida_nalt.get_refinfo(ref, ea, op.n) and ref.base == base)
        if (
            not regs
            and len(original) == 1
            and base
            and op.n == 1
            and 0 < op.addr < 1 << 32
            and ida_bytes.is_mapped(base + op.addr)
        ):
            self.pending = dict(
                addr=hex(ea),
                operand=op.n,
                base=hex(base),
                target=hex(base + op.addr),
                expression=text,
                formatted=formatted,
            )
        if not regs or not base or not 0 < op.addr < 1 << 32 or not ida_bytes.is_mapped(base + op.addr):
            return
        self.candidates.append(
            (
                self.node,
                len(self.events[self.node]),
                regs,
                dict(
                    addr=hex(ea),
                    operand=op.n,
                    base=hex(base),
                    target=hex(base + op.addr),
                    expression=text,
                    formatted=formatted,
                ),
                image,
            )
        )

    def _walk(self, node, incoming, observe=None):
        state = incoming.copy()
        for index, (ea, kind, reads, writes, load, copy) in enumerate(self.events[node]):
            if observe is not None and index in observe:
                observe[index].update(state)
            if kind != "step":
                state.clear()
                continue
            source = state.get(copy[1]) if copy else None
            for reg in writes:
                state.pop(reg, None)
            if source:
                state[copy[0]] = source
            if load is not None:
                state[load] = frozenset([ea])
        if observe is not None and len(self.events[node]) in observe:
            observe[len(self.events[node])].update(state)
        return state

    def offsets(self):
        if not self.candidates or self.start is None:
            return [], []
        at = {self.start: {}}
        work = deque([self.start])
        while work:
            node = work.popleft()
            out = self._walk(node, at[node])
            for nxt in self.succ.get(node, []):
                new = _merge(at.get(nxt), out)
                if new != at.get(nxt):
                    at[nxt] = new
                    work.append(nxt)
        observed = defaultdict(dict)
        for node, index, *_ in self.candidates:
            observed[node][index] = {}
        for node, indices in observed.items():
            if node in at:
                self._walk(node, at[node], indices)
        offsets, suspicious = [], []
        for node, index, regs, row, image in self.candidates:
            live = observed[node][index]
            sources = regs & live.keys()
            if len(sources) != 1 and not image:
                continue
            row.update(_offset_context(int(row["base"], 0), int(row["target"], 0)))
            if len(sources) == 1:
                reg = next(iter(sources))
                origins = sorted(live[reg])
                row.update(
                    load=hex(origins[0]),
                    loads=list(map(hex, origins[:16])),
                    register=ida_idp.get_reg_name(reg, self.size),
                )
                offsets.append(row)
            else:
                suspicious.append(row)
        return offsets, suspicious

    def liveness(self):
        report = []
        for i, (reg, width, name, protected) in self.arguments.items():
            if self.start is None or not 0 < width <= self.size:
                continue
            seen, reads, kills, unknown = set(), set(), set(), set()
            calls = []
            forwarded = False
            work = [self.start]
            while work:
                n = work.pop()
                if n in seen:
                    continue
                seen.add(n)
                for ea, kind, used, writes, target, reason in self.events[n]:
                    if kind == "call":
                        if isinstance(reason, set):
                            if reg in reason:
                                forwarded = True
                                reason = "forwarded only to a proven unused input in this batch"
                            else:
                                reason = ""
                        calls.append(dict(addr=hex(ea), target=target,
                                          reason=reason or ("argument or target register" if reg in used
                                                            else "not a declared input")))
                        if used is None:
                            unknown.add(ea)
                            break
                        if reg in used:
                            reads.add(ea)
                            break
                        # Do not infer an overwrite from the calling convention.
                        continue
                    if kind == "return":
                        if self.result == reg:
                            reads.add(ea)
                        break
                    if kind != "step":
                        unknown.add(ea)
                        break
                    if reg in used:
                        reads.add(ea)
                        break
                    if reg in writes:
                        if writes[reg] >= width * 8 or (writes[reg] == 32 and self.size == 8):
                            kills.add(ea)
                        else:
                            unknown.add(ea)
                        break
                else:
                    if not self.succ.get(n):
                        unknown.add(self.entry)
                    work.extend(self.succ.get(n, []))
            report.append(
                dict(
                    index=i,
                    name=name,
                    register=ida_idp.get_reg_name(reg, width),
                    reads=list(map(hex, sorted(reads)[:32])),
                    writes=list(map(hex, sorted(kills)[:32])),
                    uncertain=list(map(hex, sorted(unknown)[:32])),
                    blocks=len(seen),
                    **({"call_evidence": calls[:32]} if calls else {}),
                    removable=bool((kills or forwarded) and not (reads or unknown or protected)),
                )
            )
        return report
