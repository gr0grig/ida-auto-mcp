"""Local, opt-in recognition of reviewed functions across IDBs."""
from collections import Counter, defaultdict
import hashlib
import json
import re
import time
import uuid

import ida_auto
import ida_bytes
import ida_fixup
import ida_funcs
import ida_ida
import ida_idaapi
import ida_kernwin
import ida_name
import ida_nalt
import ida_ua
import idautils
import idc

from .. import knowledge as kb
from ..identity import read_input_digest
from ..reuse_store import digest
from . import api_recovery, api_workflow, api_similarity, api_bulk
from .rpc import tool
from .sync import IDAError, CancelledError, IDASyncError, idasync, scan_loop
from .transfer_metadata import transfer_metadata
from .utils import iter_function_entries, parse_address

SESSION = uuid.uuid4().hex
AUTO = re.compile(r"unknown_libname_.*|.*sub_[0-9a-f]{4,}.*|(?:j_)?(?:nullsub|loc|unk)_.*", re.I)
OPTIONS = dict(prototype=True, globals=True, locals=True, types=[])


def _identity():
    source = read_input_digest("sha256")
    if not source or not ida_auto.auto_is_ok():
        raise IDAError("Require a loaded input SHA-256 and finished analysis")
    platform = [api_similarity._arch(), ida_ida.inf_get_procname(), ida_ida.inf_is_be(),
                ida_ida.inf_get_filetype(), ida_ida.inf_get_cc_id(), ida_ida.inf_get_cc_cm(),
                ida_ida.inf_get_cc_size_i(), ida_ida.inf_get_cc_size_l()]
    return source, platform


def _name(ea):
    name = ida_name.get_ea_name(ea)
    return "" if not name or AUTO.fullmatch(name) or ida_bytes.has_dummy_name(ida_bytes.get_flags(ea)) else name


def _evidence(check, ea, platform, retain=True):
    fn = api_recovery._entry(ea)
    ranges = sorted(idautils.Chunks(ea))
    exact, normalized, refs, masks = [], [], [], []
    count = 0
    unsafe = bool(fn.flags & ida_funcs.FUNC_THUNK)
    for index, (start, end) in enumerate(ranges):
        check()
        if end-start > 4 << 20 or not (raw := ida_bytes.get_bytes(start,end-start)):
            raise ValueError(f"Unreadable or oversized chunk at {start:#x}")
        owners = len(list(iter_function_entries(start)))
        frame = [start == ea, end-start, owners]
        unsafe |= owners != 1
        exact.append([frame, raw.hex()])
        masked = bytearray(raw)
        pos = start
        while pos < end:
            check()
            insn = ida_ua.insn_t()
            size = ida_ua.decode_insn(insn,pos)
            if not size or pos+size>end or not ida_bytes.is_code(ida_bytes.get_flags(pos)):
                unsafe = True
                pos += 1
                continue
            count += 1
            targets = [("code", a) for a in idautils.CodeRefsFrom(pos,False)]
            targets += [("data", a) for a in idautils.DataRefsFrom(pos)]
            for kind, target in sorted(set(targets)):
                dest = next(([j,target-a] for j,(a,b) in enumerate(ranges) if a<=target<b), None)
                label = _name(target) if dest is None else ""
                if kind=="data" and dest is None:
                    # Distinguish references with different literal contents.
                    code = ida_bytes.get_flags(target)
                    if ida_bytes.is_strlit(code):
                        value = ida_bytes.get_strlit_contents(target,-1,ida_nalt.get_str_type(target))
                        if value:
                            label = "literal:" + hashlib.sha256(value).hexdigest()
                refs.append([index,pos-start,kind,dest,label,hex(target)])
                if dest is not None or not platform[0].startswith("x86"):
                    continue
                for op in insn.ops:
                    if op.type==ida_ua.o_void:
                        break
                    off = op.offb
                    if not off or off>=size or idc.get_operand_value(pos,op.n)!=target:
                        continue
                    width = 0
                    if op.type==ida_ua.o_near and size-off in (1,4):
                        # Only mask a proven PC-relative displacement.
                        displacement = int.from_bytes(raw[pos-start+off:pos-start+size],"little",signed=True)
                        if pos+size+displacement==target:
                            width = size-off
                    else:
                        fix = ida_fixup.fixup_data_t()
                        if ida_fixup.get_fixup(fix,pos+off):
                            width = {ida_fixup.FIXUP_OFF32:4,ida_fixup.FIXUP_OFF64:8}.get(fix.get_type(),0)
                            if off+width>size or int.from_bytes(raw[pos-start+off:pos-start+off+width],"little")!=target:
                                width = 0
                    if width:
                        where = pos-start+off
                        masked[where:where+width] = bytes(width)
                        masks.append([index,where,width,kind,op.n,op.type])
                        break
            pos += size
        normalized.append([frame,masked.hex()])
    if not exact:
        raise ValueError("Missing chunks")
    prints = {level:kb.fingerprint(level,platform,data,retain)
              for level,data in (("exact",exact),("normalized",[normalized,masks]))}
    return dict(prints=prints, refs=refs, masks=masks, unsafe=bool(unsafe or count<5),
                length=sum(b-a for a,b in ranges), instructions=count)


def _scan(check, entries, platform, retain=True):
    rows, errors = {}, []
    for ea in entries:
        check()
        try:
            rows[hex(ea)] = _evidence(check,ea,platform,retain)
        except (CancelledError,IDASyncError):
            raise
        except (ValueError,RuntimeError) as exc:
            errors.append(dict(addr=hex(ea),error=str(exc)))
    return rows,errors


def _page(addrs, offset, count):
    if addrs == [] or addrs == "":
        raise IDAError("Omit addrs to select all entries")
    entries, following = api_workflow._entries(addrs,offset,count)
    if len(set(entries)) != len(entries) or (offset and not entries):
        raise IDAError("Invalid page or duplicate entries")
    return entries,following


@tool
@idasync
def knowledge_control(action: str, collection: str = "", filename: str = "", include_material: bool = False,
                      confirm: str = "", timeout_sec: int = 120) -> dict:
    """Manage local signature packs. list, export, validate, import, trust, disable, enable, revoke or delete.
    Use simple filenames. Export omits canonical bytes by default. Import starts untrusted. Inspect the file
    before confirming trust with the displayed collection checksum. Delete requires confirm=collection."""
    return kb.control(action,collection,filename,include_material,confirm)


@tool
@idasync
def knowledge_store(collection: str, reviewer: str, addrs: list[str] | str, retain_material: bool = False,
                    metadata: bool = True, external_library: str = "", version: str = "", compiler: str = "",
                    supersede: bool = False, types: list[str] | None = None,
                    offset: int = 0, count: int = 100, timeout_sec: int = 120) -> dict:
    """Capture explicitly reviewed functions into one local collection. Specify external_library only for
    confirmed third-party code. Opt into retain_material for later verified transfers. Generated names skip.
    Metadata includes user types, globals and locals. Keep options consistent when following next_offset."""
    kb.identifier(collection)
    if not reviewer.strip() or not addrs or (types and not metadata):
        raise IDAError("Supply reviewer and explicit entries. Types require metadata.")
    source, platform = _identity()
    entries, following = _page(addrs,offset,count)
    rows,errors = api_bulk._stable_walk(_scan,entries,platform,retain_material)
    stored, skipped = [], []
    for address, row in rows.items():
        ea = int(address,16)
        name = _name(ea)
        if not name:
            skipped.append(address)
            continue
        fn = api_recovery._entry(ea)
        comments = [ida_funcs.get_func_cmt(fn,r) or "" for r in (False,True)]
        packet = transfer_metadata(ea,dict(OPTIONS,types=types or []),None,False)["metadata"] if metadata else None
        stored.append(dict(row,name=name,entry=address,source=source,platform=platform,reviewer=reviewer,
                           library=external_library,version=version,compiler=compiler,metadata=packet,
                           ida=ida_kernwin.get_kernel_version(),comments=comments))
    if (source,platform)!=_identity():
        raise IDAError("Source changed")
    return dict(stored=kb.save(collection,stored,supersede=supersede),skipped=skipped,errors=errors,next_offset=following)


@tool
@idasync
def knowledge_stats(collection: str) -> dict:
    """Show local pack state, retained material, indexed targets and application history."""
    revision, rows = kb.load(collection,active=False)
    with kb.store() as db:
        state = db.execute("SELECT state FROM packs WHERE name=?", (collection,)).fetchone()[0]
        indexed = db.execute("SELECT COUNT(*) FROM inventory WHERE pack=?", (collection,)).fetchone()[0]
        history = [json.loads(body) for (body,) in db.execute(
            "SELECT result FROM history WHERE pack=? ORDER BY created DESC LIMIT 50", (collection,))]
    return dict(state=state,revision=revision,records=len(rows),indexed=indexed,applications=history,
                retained=sum("material" in r["prints"]["exact"] for r in rows.values()))


@tool
@idasync
def knowledge_index(collection: str, addrs: list[str] | str | None = None,
                    offset: int = 0, count: int = 100, timeout_sec: int = 120) -> dict:
    """Inventory function fingerprints without publishing annotations. Page by next_offset.
    Removed entries are reconciled on the final whole-IDB page."""
    kb.identifier(collection)
    source,platform = _identity()
    entries, following = _page(addrs,offset,count)
    rows, errors = api_bulk._stable_walk(_scan,entries,platform,False)
    present = {hex(a) for a in idautils.Functions()} if not following and addrs is None else None
    with kb.store(write=True) as db:
        old = dict(db.execute("SELECT entry,revision FROM inventory WHERE pack=? AND source=?",(collection,source)))
        changed = [a for a,r in rows.items() if old.get(a)!=digest(r)]
        removed = sorted(old.keys()-present) if present is not None else []
        db.executemany("INSERT OR REPLACE INTO inventory VALUES(?,?,?,?)",
                       [(collection,source,a,digest(rows[a])) for a in changed])
        db.executemany("DELETE FROM inventory WHERE pack=? AND source=? AND entry=?",
                       [(collection,source,a) for a in removed])
    return dict(checked=len(rows),changed=changed,unchanged=len(rows)-len(changed),removed=removed,
                errors=errors,next_offset=following)


def _bindings(source, target, resolved):
    if len(source["refs"]) != len(target["refs"]):
        return False
    for a,b in zip(source["refs"],target["refs"]):
        if a[:4] != b[:4]:
            return False
        if a[3] is not None:
            continue
        if a[4] and a[4]==b[4]:
            continue
        if a[2]=="code" and resolved.get(b[5])==(source["source"],a[5]):
            continue
        return False
    return True


def _recognize(rows, records):
    buckets = defaultdict(list)
    for key, row in records.items():
        for level in ("exact","normalized"):
            buckets[level,tuple(row["prints"][level]["key"][:2])].append(key)
    matches, resolved = {}, {}
    for address, target in rows.items():
        found = {}
        for level in ("exact","normalized"):
            fp = target["prints"][level]
            for key in buckets[level,tuple(fp["key"][:2])]:
                outcome = kb.compare(records[key]["prints"][level],fp)
                found.setdefault(key,(level,outcome))
        matches[address] = found

    def choose(addr):
        target, found = rows[addr],matches[addr]
        if not found:
            return dict(status="unknown")
        if any(outcome=="collision" for _,outcome in found.values()):
            return dict(status="conflict",reason="hash collision")
        verified = [k for k in found if _bindings(records[k],target,resolved)]
        if len(verified)!=1:
            return dict(status="conflict" if len(found)>1 else "review",
                        reason="ambiguous or unresolved references",candidates=sorted(found)[:10])
        key, = verified
        record = records[key]
        level,status = found[key]
        out = dict(status=level,evidence=key,name=record["name"])
        if status!="verified" or target["unsafe"] or record["unsafe"]:
            out.update(status="review",reason="missing material, short, shared or uncertain function")
        return out

    # Resolve reference chains from independent anchors. Cycles without anchors never converge to verified.
    for _ in range(16):
        proposals = {addr:choose(addr) for addr in rows}
        counts = Counter(r["name"] for r in proposals.values() if r.get("name"))
        updated = {}
        for addr,item in proposals.items():
            if item["status"] in ("exact","normalized"):
                if counts[item["name"]]>1:
                    item.update(status="conflict",reason="duplicate target")
                else:
                    record = records[item["evidence"]]
                    updated[addr] = record["source"],record["entry"]
        if updated == resolved:
            return proposals
        resolved = updated
    raise IDAError("Reference chain did not converge. Narrow the scope.")


def _survey(collection, addrs, legacy, offset, count, summary):
    source, platform = _identity()
    entries = ([api_recovery._entry(parse_address(a)).start_ea for a in api_bulk._entries(addrs)]
               if addrs is not None else [ida_funcs.getn_func(i).start_ea for i in range(ida_funcs.get_func_qty())])
    if len(set(entries))!=len(entries):
        raise IDAError("Duplicate entries")
    indices,following = api_bulk._page(len(entries),offset,count,500)
    rows, errors = api_bulk._stable_walk(_scan,entries,platform)
    if legacy:
        proposals = {}
        for addr in rows:
            names = kb.legacy(collection,platform[0],api_workflow._library_key(int(addr,16))[0])
            proposals[addr] = dict(status="review" if names else "unknown",legacy_names=names)
        revision, records = 0, {}
    else:
        selectors = [(level,*fp["key"][:2]) for r in rows.values() for level,fp in r["prints"].items()]
        revision, records = kb.load(collection,selectors=selectors)
        proposals = _recognize(rows,records)
    for e in errors:
        proposals[e["addr"]] = dict(status="error",error=e["error"])
    totals = Counter(r["status"] for r in proposals.values())
    result = dict(revision=revision,checked=len(rows),errors=errors,totals=dict(totals))
    if not summary:
        result.update(rows={hex(entries[i]):proposals[hex(entries[i])] for i in indices}, next_offset=following)
    return result, records, rows


@tool
@idasync
def knowledge_restore(collection: str, addrs: list[str] | str | None = None, summary: bool = False,
                      legacy: bool = False, offset: int = 0, count: int = 100, timeout_sec: int = 120) -> dict:
    """Read-only library survey. Omit addrs to search every function. Resolve ambiguity over the whole scope.
    summary returns counts only. legacy reads a name_library for review only. Follow next_offset."""
    return _survey(collection,addrs,legacy,offset,count,summary)[0]


@tool
@idasync
def knowledge_lookup(collection: str, addrs: list[str] | str, details: bool = False,
                     offset: int = 0, count: int = 50, timeout_sec: int = 120) -> dict:
    """Look up selected functions in a reviewed collection. details includes source annotations without bytes."""
    result,records,_ = _survey(collection,addrs,False,offset,count,False)
    if details:
        for item in result["rows"].values():
            keys = [item["evidence"]] if "evidence" in item else item.get("candidates",[])
            item["sources"] = {k:{name:value for name,value in records[k].items() if name!="prints"} for k in keys}
    return result
