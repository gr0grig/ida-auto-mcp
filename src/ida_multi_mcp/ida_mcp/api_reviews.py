"""Persist decompiler finding reviews in the open IDB and check their evidence."""
import hashlib
import json
from typing import Annotated

import ida_bytes
import ida_funcs
import ida_hexrays as hx
import ida_name
import ida_nalt
import ida_typeinf
import ida_netnode
import idautils
import idc

from .rpc import tool
from .sync import IDAError, idasync
from .utils import parse_address

_NODE = "$ ida_multi_mcp.finding_reviews.v1"


def _records():
    blob = ida_netnode.netnode(_NODE).getblob(0, "R")
    return json.loads(blob) if blob else {}


def _save(records):
    node = ida_netnode.netnode(_NODE, 0, True)
    if not node.setblob(json.dumps(records, ensure_ascii=False).encode("utf-8"), 0, "R"):
        raise IDAError("Could not save finding reviews in this database")


def _key(row):
    identity = [row.get(k) for k in ("function", "rule", "ea", "global_ea")]
    identity.append(row.get("subject") or row["evidence"])
    return hashlib.sha256(json.dumps(identity).encode()).hexdigest()[:32]


def _range_digest(start, end):
    digest = hashlib.sha256()
    for pos in range(start, end, 65536):
        block = ida_bytes.get_bytes_and_mask(pos, min(65536, end - pos))
        if block:
            data, mask = block
            digest.update(data)
            digest.update(mask)
        else:
            digest.update(b"unloaded")
    return [start, end, digest.hexdigest()]


def _entity(ea, detailed, cache, legacy=False):
    func = ida_funcs.get_func(ea)
    start = func.start_ea if func else ida_bytes.get_item_head(ea)
    key = (start, detailed, legacy)
    if key in cache:
        return cache[key]
    name = ida_name.get_ea_name(start)
    ranges = idautils.Chunks(start) if func else [(start, start + ida_bytes.get_item_size(start))]
    # First decompilation may populate a previously absent guessed prototype.
    # The detailed snapshot already covers the effective ctree type.
    guessed = func and not legacy and ida_nalt.is_type_guessed_by_hexrays(start)
    state = [name, None if guessed else idc.get_type(start), [_range_digest(a, b) for a, b in ranges]]
    if detailed and not func:
        from .api_analysis import _referenced_layout

        tif = ida_typeinf.tinfo_t()
        if ida_nalt.get_tinfo(tif, start):
            state.append(_referenced_layout(tif, {}))
    if detailed and func:
        from .api_analysis import _snapshot_function

        try:
            cf = cache.get(("cf", start)) or hx.decompile(start, None, hx.DECOMP_NO_CACHE)
        except hx.DecompilationFailure:
            cf = None
        if cf:
            cf.get_pseudocode()
            state.append({k: hashlib.sha256(v).hexdigest() for k, v in _snapshot_function(cf, {}, explicit_callees=not legacy).items()
                          if legacy or k != "pseudocode"})
        else:
            state.append("decompilation unavailable")
    digest = hashlib.sha256(json.dumps(state, sort_keys=True).encode()).hexdigest()
    cache[key] = digest
    return digest


def _components(row, related, cache, legacy=False):
    addresses = {int(row[k], 16) for k in ("function", "ea", "global_ea") if row.get(k)}
    addresses.update(related)
    evidence = [row["evidence"], row["status"]]
    if row["rule"] in {"unowned_code", "hidden_function"}:
        evidence.append(_range_digest(int(row["ea"], 16), int(row["end_ea"], 16)))
    parts = {"evidence": hashlib.sha256(json.dumps(evidence).encode()).hexdigest()}
    for ea in sorted(addresses):
        refs = sorted((x.frm, x.type, _entity(x.frm, False, cache, legacy)) for x in idautils.XrefsTo(ea, 0))
        entity = _entity(ea, True, cache, legacy)
        if legacy:
            evidence.append((ea, entity, refs))
            continue
        parts[f"entity:{ea:#x}"] = entity
        parts[f"references:{ea:#x}"] = hashlib.sha256(json.dumps(refs).encode()).hexdigest()
    return hashlib.sha256(json.dumps(evidence).encode()).hexdigest() if legacy else parts


class ReviewFilter:
    def __init__(self, include_reviewed):
        self.records = _records()
        self.include_reviewed = include_reviewed
        self.cache = {}
        self.omitted = 0

    def visible(self, row):
        if not self.records:
            return True
        key = _key(row)
        record = self.records.get(key)
        if record is None:
            return True
        previous = record.get("components")
        current = _components(row, record["related"], self.cache, legacy=previous is None)
        accepted = current == (previous if previous is not None else record.get("fingerprint"))
        if not accepted:
            row["changed_components"] = ([k for k in current if current[k] != previous.get(k)]
                                         if previous else ["legacy review needs verification"])
        if accepted and not self.include_reviewed:
            self.omitted += 1
            return False
        row.update(review_id=key, review_state="reviewed" if accepted else "reopened",
                   review_note=record["note"], related_addrs=[hex(a) for a in record["related"]])
        return True


@tool
@idasync
def review_finding(
    action: Annotated[str, "record, list, reconfirm or forget"],
    rule: Annotated[str, "Exact rule from decomp_scan"] = "",
    addr: Annotated[str, "Evidence address (ea) of the finding"] = "",
    function: Annotated[str, "Containing function from decomp_scan; omit for standalone database findings"] = "",
    note: Annotated[str, "Reason for the review decision"] = "",
    related_addrs: Annotated[list[str] | None, "Additional evidence addresses in this IDB"] = None,
    subject: Annotated[str | None, "Optional exact subject to distinguish findings at the same address"] = None,
    evidence: Annotated[str, "Optional exact finding text to guard against a stale decision"] = "",
    review_id: Annotated[str, "Saved review ID for forget"] = "",
    offset: Annotated[int, "First saved review for list"] = 0,
    count: Annotated[int, "Maximum saved reviews to list (1..100)"] = 25,
) -> dict:
    """Record a reason for accepting one current finding. Ordinary scans omit it while the evidence matches. An edit to the examined function, its incoming references or related code can reopen the finding. List returns stored notes; use decomp_scan(include_reviewed=true) to verify their current state. Forget removes one decision. Save the IDB to persist records across sessions."""
    records = _records()
    if action == "list":
        if offset < 0 or not 1 <= count <= 100:
            raise IDAError("Expected offset >= 0 and count in 1..100")
        keys = sorted(records)
        rows = [dict(review_id=k, finding=records[k]["finding"], note=records[k]["note"],
                     related_addrs=[hex(a) for a in records[k]["related"]]) for k in keys[offset:offset+count]]
        return {"reviews": rows, "total": len(keys), "next_offset": offset+count if offset+count < len(keys) else None}
    if action == "reconfirm":
        return _reconfirm([review_id], records)[0]
    if action == "forget":
        if review_id not in records:
            raise IDAError("Unknown review ID")
        del records[review_id]
        _save(records)
        return {"forgotten": review_id}
    if action != "record":
        raise IDAError("Expected record, list or forget")
    return _record_many([dict(addr=addr, function=function, note=note, rule=rule, related_addrs=related_addrs,
                              subject=subject, evidence=evidence)], records)[0]


def _record_many(items, records, *, persist=True):
    from .api_decomp_scan import (Inspection, RULES, DATA_AUDIT, _code_spans, _global_row,
                                  _unnamed_global, _data_audit_rows, _hidden_rows)

    grouped, prepared, cache = {}, [], {}
    for i, item in enumerate(items):
        rule = item.get("rule")
        note = item.get("note")
        if not isinstance(note, str) or not note.strip() or not (item.get("ea") or item.get("addr")):
            raise IDAError(f"Item {i} requires an evidence address and review note")
        ea = parse_address(item.get("ea") or item["addr"])
        function = item.get("function")
        entry = None
        if rule in RULES and (function or rule != "global_name"):
            func = ida_funcs.get_func(parse_address(function) if function else ea)
            if not func:
                raise IDAError(f"No containing function for item {i}")
            entry = func.start_ea
            grouped.setdefault(entry, set()).add(rule)
        elif function or rule not in DATA_AUDIT | {"global_name", "hidden_function", "unowned_code", "raw_code_pointer"}:
            raise IDAError(f"Unknown or incompatible rule for item {i}")
        related = sorted({parse_address(a) for a in item.get("related_addrs") or ()})
        if any(not ida_bytes.is_mapped(a) for a in related):
            raise IDAError(f"A related address in item {i} is outside the database")
        prepared.append((entry, ea, rule, item, note.strip(), related))

    scanned = {}
    for entry, rules in grouped.items():
        scan = Inspection(ida_funcs.get_func(entry), rules, rules)
        scan.inspect()
        scanned[entry] = scan.rows.values()
        if getattr(scan, "cf", None):
            cache[("cf", entry)] = scan.cf

    # A name-only inspection need not decompile. Stabilize auto prototypes
    # before capturing any callers of other functions in this batch.
    if persist and len(grouped)>1:
        for entry in grouped:
            if ("cf",entry) not in cache and not idc.get_type(entry):
                try:
                    hx.decompile(entry)
                except hx.DecompilationFailure:
                    pass

    result, seen = [], set()
    for i, (entry, ea, rule, item, note, related) in enumerate(prepared):
        if entry is not None:
            rows = scanned[entry]
        elif rule == "unowned_code":
            span = next(_code_spans(ea), None)
            rows = [span[1]] if span and span[0] == ea and span[1] else []
        elif rule == "global_name":
            obj = _unnamed_global(ea)
            rows = [_global_row(*obj)] if obj else []
        elif rule == "raw_code_pointer":
            from .recovery_extended import interior_pointers
            rows = interior_pointers(ea,ea+1)
        elif rule == "hidden_function":
            rows = _hidden_rows(ea, ea + 1)
        else:
            rows = _data_audit_rows(ea, {rule})
        matches = [r for r in rows if r["ea"] == hex(ea) and r["rule"] == rule
                   and (not item.get("subject") or r.get("subject") == item["subject"])
                   and (not item.get("evidence") or r["evidence"] == item["evidence"])]
        if len(matches) != 1:
            raise IDAError(f"Matched {len(matches)} current findings for item {i}. Check address, function, subject and evidence")
        row = matches[0]
        key = _key(row)
        if key in seen:
            raise IDAError(f"Duplicate review in item {i}")
        seen.add(key)
        if persist:
            records[key] = {"finding": row, "note": note, "related": related, "components": _components(row, related, cache)}
        result.append(dict(review_id=key, finding=row, note=note, related_addrs=[hex(a) for a in related]))
    if persist:
        _save(records)
    return result


def _reconfirm(ids, records):
    items = []
    for key in ids:
        if key not in records:
            raise IDAError("Unknown review ID")
        old = records[key]
        items.append(dict(old["finding"], note=old["note"], related_addrs=[hex(a) for a in old["related"]]))
    return _record_many(items, records)


@tool
@idasync
def review_batch(items: Annotated[list[dict] | None, "1..100 current decomp_scan findings, each with a nonempty note. Accepts ea or addr, rule, function, subject, evidence and related_addrs."] = None,
                 reconfirm: Annotated[list[str] | None, "Explicit reviewed IDs to revalidate with stored notes instead of items"] = None) -> dict:
    """Revalidate all findings grouped by function, then save decisions in one IDB write. Ambiguous, stale or duplicate entries abort the batch."""
    if reconfirm is not None:
        if items is not None or not 1 <= len(reconfirm) <= 100:
            raise IDAError("Provide 1..100 explicit IDs instead of items")
        return {"reviews": _reconfirm(reconfirm, _records())}
    if not items or not 1 <= len(items) <= 100:
        raise IDAError("Expected 1..100 reviews")
    return {"reviews": _record_many(items, _records())}
