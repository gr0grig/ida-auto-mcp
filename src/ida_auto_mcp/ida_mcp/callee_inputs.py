"""Bounded x64 register live-in proofs for explicitly requested parameters."""
import ida_bytes
import ida_funcs
from . import compat
import ida_ida
import ida_idp
import ida_nalt
import ida_typeinf as ti
import ida_ua
import idc

from .recovery_evidence import _accesses, located
from .sync import IDAError, operation_progress


class InputTrace:
    """One boolean per instruction tracks reachability with the input intact.

    Explore both direct call edges and continuations. Never assume a call
    clobbers the input. A tail jump has only one edge. Revisiting an instruction
    in the same function cannot add information, even for mutual recursion.
    """
    def __init__(self):
        if not ida_ida.inf_is_64bit() or ida_ida.inf_get_procname() != "metapc":
            raise IDAError("Interprocedural argument evidence requires x86-64")
        self.regs = {ida_idp.str2reg(r) for r in ("rcx", "rdx", "r8", "r9")}
        self.imports = None

    def _import(self, slot, reg):
        if self.imports is None:
            self.imports = set()

            def remember(ea, name, ordinal):
                self.imports.add(ea)
                return True

            for i in range(ida_nalt.get_import_module_qty()):
                ida_nalt.enum_import_names(i, remember)
        typ = ti.tinfo_t()
        if not (slot in self.imports and ida_nalt.is_userti(slot) and ida_nalt.get_tinfo(typ, slot)
                and typ.is_funcptr()):
            return None
        typ = typ.get_pointed_object()
        args = located(typ)
        if args is None or typ.is_vararg_cc() or any(
                not (a.argloc.is_reg1() or a.argloc.is_stkoff()) for a in args):
            return None
        return any(a.argloc.is_reg1() and a.argloc.reg1() == reg for a in args)

    def check(self, func, args, result):
        arg = args[result["index"]]
        reg = arg.argloc.reg1()
        if reg not in self.regs or arg.flags & (ti.FAI_HIDDEN | ti.FAI_RETPTR):
            return dict(result, removable=False, reason="Unsupported or protected argument")
        if (not args.rettype.is_void() and
                (not args.retloc.is_reg1() or args.retloc.reg1() == reg)):
            return dict(result, removable=False, reason="Input may also carry the return value")
        reads, kills, unknown, visited, calls = set(), set(), {}, set(), []
        todo = [(func.start_ea, func.start_ea)]
        while todo:
            entry, ea = todo.pop()
            if (entry, ea) in visited:
                continue
            if len(visited) >= 16384:
                unknown[ea] = "instruction limit"
                break
            if len(visited) % 512 == 0:
                operation_progress(ea, phase="callee_inputs", instructions=len(visited))
            visited.add((entry, ea))
            owner = ida_funcs.get_func(entry)
            ins = ida_ua.insn_t()
            if (not owner or owner.start_ea != entry or not compat.function_contains(owner, ea)
                    or not ida_bytes.is_code(ida_bytes.get_flags(ea)) or not ida_ua.decode_insn(ins, ea)):
                unknown[ea] = "unresolved function boundary"
                continue
            mnemonic = ins.get_canon_mnem()
            if mnemonic in ("ret", "retn", "retf"):
                typ = ti.tinfo_t()
                details = located(typ) if ida_nalt.get_tinfo(typ, entry) else None
                if details is None:
                    unknown[ea] = "unknown return location"
                elif details.retloc.is_reg1() and details.retloc.reg1() == reg:
                    reads.add(ea)
                elif not (details.rettype.is_void() or details.retloc.is_reg1()):
                    unknown[ea] = "compound return location"
                continue
            op = ins.ops[0]
            direct = op.type == ida_ua.o_near
            if mnemonic in {"syscall", "sysenter", "sysexit", "sysret", "int", "int3", "into", "xbegin", "xabort"}:
                unknown[ea] = "unmodeled control transfer"
                continue
            call = ida_idp.is_call_insn(ins)
            if mnemonic == "jmp" and direct and compat.function_contains(owner, op.addr):
                todo.append((entry, op.addr))
                continue
            if call or mnemonic == "jmp":
                target = hex(op.addr) if direct or op.type == ida_ua.o_mem else idc.print_operand(ea, 0)
                edge = dict(addr=hex(ea), target=target, kind="call" if call else "tail")
                calls.append(edge)
                if direct:
                    dest = ida_funcs.get_func(op.addr)
                    if not dest or dest.start_ea != op.addr:
                        unknown[ea] = edge["reason"] = "missing callee entry"
                        continue
                    edge["reason"] = "traced direct callee"
                    todo.append((op.addr, op.addr))
                else:
                    uses = self._import(op.addr, reg) if op.type == ida_ua.o_mem else None
                    if uses is None:
                        unknown[ea] = edge["reason"] = "unresolved indirect transfer"
                        continue
                    if uses:
                        edge["reason"] = "declared import input"
                        reads.add(ea)
                        continue
                    edge["reason"] = "not an input of an explicitly typed import"
                if call:
                    todo.append((entry, ea + ins.size))
                continue
            if mnemonic.startswith(("j", "loop")):
                if (mnemonic.startswith("loop") or mnemonic in ("jcxz", "jecxz", "jrcxz")) and reg == ida_idp.str2reg("rcx"):
                    reads.add(ea)
                    continue
                if not direct:
                    unknown[ea] = "unresolved branch"
                    continue
                todo.append((entry, op.addr))
            elif mnemonic != "nop":
                access = _accesses(ins)
                if not access or ins.get_canon_feature() & (ida_idp.CF_STOP | ida_idp.CF_JUMP):
                    unknown[ea] = "unknown instruction or control flow"
                    continue
                used, writes = access
                if reg in used:
                    reads.add(ea)
                    continue
                if reg in writes:
                    if writes[reg] >= 32 and not mnemonic.startswith(("cmov", "cmpxchg")):
                        kills.add(ea)
                    else:
                        unknown[ea] = "conditional or partial write"
                    continue
            todo.append((entry, ea + ins.size))
        return dict(result, reads=[hex(x) for x in sorted(reads)[:32]], writes=[hex(x) for x in sorted(kills)[:32]],
                    uncertain=[hex(x) for x in sorted(unknown)[:32]],
                    blockers=[dict(addr=hex(x), reason=r) for x, r in list(unknown.items())[:32]],
                    call_evidence=calls[:32], instructions=len(visited), interprocedural=True,
                    removable=bool((calls or kills) and not reads and not unknown))
