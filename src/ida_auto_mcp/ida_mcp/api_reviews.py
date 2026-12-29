"""Persist decompiler finding reviews in the open IDB and check their evidence."""
import copy
import functools
import hashlib
import re
import zlib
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

_NODE = "$ ida_auto_mcp.finding_reviews.v1"


# Renaming a Python package must not discard IDB metadata. Read both stores
# until the first explicit write. A completed merge owns subsequent deletions.
_PREVIOUS_NODE = "$ ida_multi_mcp.finding_reviews.v1"


@functools.lru_cache(maxsize=1)
def _decoded_reviews(blob):
    # The second value holds only indexes derived from these exact bytes.
    # All callers replace whole records, never mutate nested values.
    records = json.loads(blob)
    _decoded_reviews.last_blob = blob
    return records, {}


def _records(*, indexed=False):
    node = ida_netnode.netnode(_NODE)
    blob = node.getblob(0, "R")
    saved = getattr(_decoded_reviews, "saved", None)
    if saved is not None:
        if blob == saved[0] and node.altval(0):
            return (saved[1].copy(), saved[3]) if indexed else saved[1].copy()
        # Undo, database switch, migration or an external edit.
        _decoded_reviews.saved = None
    if blob and node.altval(0):
        # Read IDA on every call, including after undo and external changes.
        # Keep one bounded snapshot. Never cache evidence checks or writes.
        if isinstance(blob, bytes) and len(blob) <= 16 * 1024 * 1024:
            # getblob creates new bytes. After exact comparison reuse the
            # original cache key so Python need not hash megabytes again.
            last = getattr(_decoded_reviews, "last_blob", None)
            records, indexes = _decoded_reviews(last if last == blob else blob)
            return (records.copy(), indexes) if indexed else records.copy()
        records = json.loads(blob)
        return (records, {}) if indexed else records
    current = json.loads(blob) if blob else {}
    old = ida_netnode.netnode(_PREVIOUS_NODE).getblob(0, "R")
    if old:
        current = {**json.loads(old), **current}
    return (current, {}) if indexed else current


def _save_batch(records, *, replaced=None):
    """Reuse unchanged JSON blocks for large batches without changing the IDB format.

    _record_many replaces complete records. Only reuse blocks whose ordered
    keys and record identities match the last verified, detached snapshot.
    Normalize changed blocks through JSON before exposing them to a new read.
    """
    if len(records) < 512:
        _save(records)
        return
    saved = getattr(_decoded_reviews, "saved", None)
    old = saved[1] if saved else {}
    blocks = []
    normalized = records.copy()
    keys = list(records)
    chunks = None
    if saved and replaced == set():
        # Deleting one ID must not shift the boundaries of every later block.
        # Keep the original indices even if a whole block disappears.
        kept = [[k for k in chunk if k in records] for chunk, _ in saved[2]]
        if [k for chunk in kept for k in chunk] == keys:
            chunks = kept
    if chunks is None:
        # Forget can leave short interior blocks. Preserve their widths on
        # subsequent edits and fill the last block before appending new ones.
        # Always slice current keys: moves still require an exact match below.
        start = 0
        chunks = []
        if saved:
            for prior, _ in saved[2][:-1]:
                chunks.append(keys[start:start + len(prior)])
                start += len(prior)
        chunks.extend(keys[i:i + 128] for i in range(start, len(keys), 128))
    for index, chunk in enumerate(chunks):
        if not chunk:
            continue
        if (saved and index < len(saved[2]) and saved[2][index][0] == chunk
                and all(records[key] is old[key] for key in chunk)):
            blocks.append(saved[2][index])
        else:
            part = json.dumps({key: records[key] for key in chunk},
                              ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            # On the first write after open, the other records were already
            # decoded from the IDB. Only newly built records can contain tuples
            # or references to request data. Always verify the full blob below.
            if replaced is None or not replaced.isdisjoint(chunk):
                normalized.update(json.loads(part))
            blocks.append((chunk, part[1:-1]))
    # Assemble once. Concatenating the braces separately copies the full IDB
    # payload twice, even if a single note changed.
    parts = [b"{"]
    for _, block in blocks:
        parts.extend((block, b","))
    parts[-1] = b"}"
    payload = b"".join(parts)
    _save(records, payload)
    _decoded_reviews.cache_clear()
    _decoded_reviews.last_blob = None
    _decoded_reviews.saved = None
    if len(payload) <= 16 * 1024 * 1024:
        # Rebase every slice, including reused ones, onto this single payload.
        # Otherwise a stream of small writes could retain older snapshots.
        view = memoryview(payload)
        offset = 1
        for i, (chunk, block) in enumerate(blocks):
            blocks[i] = (chunk, view[offset:offset + len(block)])
            offset += len(block) + 1
        _decoded_reviews.saved = payload, normalized, blocks, {}


def _save(records, payload=None):
    node = ida_netnode.netnode(_NODE, 0, True)
    if payload is None:
        payload = json.dumps(records, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if not node.setblob(payload, 0, "R"):
        raise IDAError("Could not save finding reviews in this database")
    if node.getblob(0, "R") != payload:
        raise IDAError("Finding review readback failed. Verify saved reviews before retrying.")
    if not node.altval(0):
        node.altset(0, 1)
        if not node.altval(0):
            raise IDAError("Reviews written but the storage migration marker could not be verified")


@functools.lru_cache(maxsize=16384)
def _text_review_id(identity):
    # Only the deterministic ID conversion is shared. Never cache whether a
    # finding matches, its evidence fingerprint, or any database decision.
    quote = json.encoder.encode_basestring_ascii
    payload = "[" + ", ".join(["null" if x is None else quote(x) for x in identity]) + "]"
    return hashlib.sha256(payload.encode()).hexdigest()[:32]


def _key(row):
    identity = (row.get("function"), row.get("rule"), row.get("ea"), row.get("global_ea"),
                row.get("subject") or row["evidence"])
    # Bound retained text. Preserve the historical JSON representation for
    # oversized, legacy and non-scalar inputs (including bool versus int).
    for x in identity:
        if x is not None and (type(x) is not str or len(x) > 256):
            return hashlib.sha256(json.dumps(identity).encode()).hexdigest()[:32]
    return _text_review_id(identity)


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


def _review_diagnostic(locals_, state):
    """Distinguish changes in inferred locals without weakening review invalidation."""
    bindings, guesses = [], []
    for key, name, typ, explicit, _, _ in locals_:
        bindings.append((key, name, typ if explicit else ""))
        if not explicit:
            guesses.append((key, typ))

    def digest(value):
        return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()[:24]

    return dict(explicit=digest([state, sorted(bindings)]), inferred=digest(sorted(guesses)))


def _name_bindings(locals_, object_eas, state):
    """Match only inferred-type changes, preserving storage and all other sections."""
    bindings = []
    subjects = {}
    for index, (key, name, typ, explicit, width, argument) in enumerate(locals_):
        inferred = not explicit and width > 0
        bindings.append((key, name, width, argument, None if inferred else typ))
        if inferred:
            subjects[f"lvar {index}"] = (name or "(unnamed)") + ": " + typ
    objects = {ea: [ida_name.get_ea_name(ea), idc.get_type(ea)]
               for ea in object_eas if ida_nalt.is_userti(ea)}
    sections = dict(state[-1], locals=bindings, explicit_objects=objects)
    stable = hashlib.sha256(json.dumps(state[:-1] + [sections], sort_keys=True).encode()).hexdigest()
    return stable, subjects


def _name_signature(row, parts, cache):
    if not row.get("function") or row["rule"] not in {"local_name", "argument_name"}:
        return None
    entry = int(row["function"], 16)
    binding = cache.get(("bindings", entry))
    if not binding:
        return None
    stable, subjects = binding
    subject = row.get("subject")
    normalized = parts.copy()
    for addr in {entry, int(row["ea"], 16)}:
        key = f"entity:{addr:#x}"
        if parts[key] == parts[f"entity:{entry:#x}"]:
            normalized[key] = stable
    if subjects.get(subject) == row["evidence"]:
        normalized["evidence"] = [subject, row["status"]]
    return hashlib.sha256(json.dumps(normalized, sort_keys=True).encode()).hexdigest()


def _variation(previous, current):
    if (previous and current and previous["explicit"] == current["explicit"]
            and previous["inferred"] != current["inferred"]):
        return "Inferred local types changed with unchanged bytes, names and explicit local types. Recheck fresh ctrees."


def _array_bytes(text):
    """Recognize integer buffers only. Never parse review text as a declaration."""
    if len(text) > 512:
        return None
    match = re.fullmatch(r"\s*([\w: ]+?)\s*((?:\[\s*\d{1,10}\s*\]\s*)+)", text)
    if not match:
        return None
    token = " ".join(x for x in match[1].split() if x not in ("const", "volatile"))
    width = {"_BYTE": 1, "_WORD": 2, "_DWORD": 4, "_QWORD": 8, "_OWORD": 16,
             "_YMMWORD": 32, "_ZMMWORD": 64, "char": 1, "short": 2, "short int": 2,
             "long long": 8, "long long int": 8}.get(re.sub(r"^(un)?signed ", "", token))
    fixed = re.fullmatch(r"(?:(?:un)?signed )?(?:__)?u?int(8|16|32|64|128)(?:_t)?", token)
    if fixed:
        width = int(fixed[1]) // 8
    if width is None:
        typ = ida_typeinf.tinfo_t()
        if typ.get_named_type(None, token) and typ.is_integral():
            width = typ.get_size()
        elif re.fullmatch(r"(?:(?:un)?signed )?(?:int|long(?: int)?)|(?:un)?signed", token):
            import ida_ida
            width = ida_ida.inf_get_cc_size_l() if "long" in token else ida_ida.inf_get_cc_size_i()
    if not width or width > 64:
        return None
    for count in re.findall(r"\d+", match[2]):
        width *= int(count)
        if not 0 < width < 2**32:
            return None
    return width


def _previous_array_view(cf, packed, state, records):
    """Prove an old review differs only by an equal-size inferred local view.

    Reconstruct the prior locals section and demand an exact match of the
    original full entity digest. References and other fields still compare.
    """
    from .api_analysis import _pack_snapshot
    from .utils import local_id
    def equivalent_width(old, current, width):
        if not width or width < 0 or len(old) > 512:
            return False
        if "[" in old or "[" in current:
            return _array_bytes(old) == width == _array_bytes(current)
        # Compare plain integer and flat pointer views. Never evaluate text
        # from a stored review as C input or assume the host's data model.
        def size(text):
            if re.fullmatch(r"[\w: ]+\*+(?:\s*const)?", text):
                import ida_ida
                return 8 if ida_ida.inf_is_64bit() else 4 if ida_ida.inf_is_32bit_exactly() else None
            return _array_bytes(text + "[1]")
        return size(old) == width == size(current)

    locals_ = json.loads(zlib.decompress(packed))
    evidence = {}
    for record in records:
        row = record["finding"]
        index = re.fullmatch(r"lvar (\d+)", row.get("subject", ""))
        if not index or int(index[1]) >= len(cf.get_lvars()):
            continue
        var = cf.get_lvars()[int(index[1])]
        key = local_id(cf.entry_ea, var)
        prefix = (var.name or "(unnamed)") + ": "
        old = row["evidence"].removeprefix(prefix)
        if (var.has_user_type or old == str(var.type()) or not row["evidence"].startswith(prefix)
                or len(locals_.get(key, [])) != 1 or locals_[key][0]["user_type"]
                or not equivalent_width(old, str(var.type()), var.width)):
            continue
        locals_[key][0]["type"] = old
        evidence[_key(row)] = row["evidence"]
    if evidence:
        old_state = state[:-1] + [dict(state[-1], locals=hashlib.sha256(_pack_snapshot(locals_)).hexdigest())]
        return hashlib.sha256(json.dumps(old_state, sort_keys=True).encode()).hexdigest(), evidence


def _bind_ctree(cache, start, cf):
    # A previous row may have visited this entry as a related address.
    if cache.get(("cf", start)) is not cf:
        for key in ((start, True, False), (start, True, True), ("variant", start),
                    ("diagnostic", start), ("legacy_objects", start), ("bindings", start)):
            cache.pop(key, None)
        cache["cf", start] = cf


def _review_ctree(start, cache):
    current = cache.get(("cf", start))
    if current is not None:
        return current
    flags = 0 if ("allow_cached_ctree", start) in cache else hx.DECOMP_NO_CACHE
    return hx.decompile(start, None, flags)


def _entity(ea, detailed, cache, legacy=False):
    owners = cache.get("batch_owners")
    if owners is not None and ea in owners:
        start, func = owners[ea]
    else:
        owner = ida_funcs.get_func(ea)
        func = bool(owner)
        start = owner.start_ea if func else ida_bytes.get_item_head(ea)
        if owners is not None:
            owners[ea] = start, func
    key = (start, detailed, legacy)
    if key in cache:
        return cache[key]
    name = ida_name.get_ea_name(start)
    ranges = idautils.Chunks(start) if func else [(start, start + ida_bytes.get_item_size(start))]
    # First decompilation may populate a previously absent guessed prototype.
    # The detailed snapshot already covers the effective ctree type.
    guessed = func and not legacy and ida_nalt.is_type_guessed_by_hexrays(start)
    # The same bytes can occur in both a shallow xref and a detailed target.
    # Reuse only identical bounds during this synchronous batch. Keep the two
    # entity fingerprints, type checks and all per-site xrefs independent.
    digests = cache.get("batch_ranges")
    chunks = []
    for a, b in ranges:
        if digests is not None and (a, b) in digests:
            chunks.append(digests[a, b])
        else:
            chunks.append(_range_digest(a, b))
            if digests is not None:
                digests[a, b] = chunks[-1]
    state = [name, None if guessed else idc.get_type(start), chunks]
    if detailed and not func:
        from .api_analysis import _referenced_layout

        tif = ida_typeinf.tinfo_t()
        if ida_nalt.get_tinfo(tif, start):
            state.append(_referenced_layout(tif, {}))
    if detailed and func:
        from .api_analysis import _snapshot_function

        try:
            cf = _review_ctree(start, cache)
        except hx.DecompilationFailure:
            cf = None
        if cf:
            cf.get_pseudocode()
            locals_ = None if legacy else []
            need_names = not legacy and ("name_entries" not in cache or start in cache["name_entries"])
            objects = {} if need_names else None
            sections = _snapshot_function(cf, {}, explicit_callees=not legacy,
                                          review_locals=locals_, review_objects=objects)
            if not legacy:
                cache["diagnostic", start] = _review_diagnostic(locals_, state)
            state.append({k: hashlib.sha256(v).hexdigest() for k, v in sections.items()
                          if legacy or k != "pseudocode"})
            if need_names:
                cache["bindings", start] = _name_bindings(locals_, objects, state)
            prior = cache.get(("prior_arrays", start))
            if prior and not legacy:
                variant = _previous_array_view(cf, sections["locals"], state, prior)
                if variant:
                    cache[("variant", start)] = variant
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
        if not legacy and ("refs", ea) in cache:
            parts[f"entity:{ea:#x}"] = _entity(ea, True, cache)
            parts[f"references:{ea:#x}"] = cache["refs", ea]
            continue
        refs = sorted((x.frm, x.type, _entity(x.frm, False, cache, legacy)) for x in idautils.XrefsTo(ea, 0))
        entity = _entity(ea, True, cache, legacy)
        if legacy:
            evidence.append((ea, entity, refs))
            continue
        parts[f"entity:{ea:#x}"] = entity
        cache["refs", ea] = hashlib.sha256(json.dumps(refs).encode()).hexdigest()
        parts[f"references:{ea:#x}"] = cache["refs", ea]
    return hashlib.sha256(json.dumps(evidence).encode()).hexdigest() if legacy else parts


def _scope(row):
    return tuple(row.get(k) or None for k in ("function", "rule", "ea", "global_ea", "subject"))


def _extension_suffix(rule):
    return {"warning": ". Reaching comparisons and input writes",
            "call_signature": ". Target "}.get(rule)


def _extended(old, row):
    # A mere text prefix such as "passes 1" vs "passes 10" is not a match.
    suffix = _extension_suffix(row["rule"])
    return bool(suffix and old.get("evidence") and _scope(old) == _scope(row)
                and row["evidence"].startswith(old["evidence"] + suffix))


class ReviewFilter:
    def __init__(self, include_reviewed):
        self.records, self._indexes = _records(indexed=True)
        self.include_reviewed = include_reviewed
        # A related function can be fingerprinted before its own finding.
        # Index every saved name signature before visiting any ctree.
        name_entries = set()
        self.cache = {"name_entries": name_entries}
        self.omitted = 0
        self.legacy_reopened = 0
        self.legacy_unverified = 0
        self.strict_legacy = True
        self.unreviewed_by_rule = {}
        self._by_scope = self._indexes.get("scopes")
        # Never share ctrees, mutable scan state or evidence decisions.
        # The indexes belong to a single decoded blob, including after undo.
        if "names" in self._indexes:
            names, arrays = self._indexes["names"]
            name_entries.update(names)
            self.cache.update((key, list(group)) for key, group in arrays.items())
            return
        for record in self.records.values():
            old = record["finding"]
            if record.get("name_signature") and old.get("function"):
                name_entries.add(int(old["function"], 16))
            if (old.get("rule") in {"local_name", "argument_name"} and old.get("function")
                    and record.get("components") and not record.get("name_signature")):
                self.cache.setdefault(("prior_arrays", int(old["function"], 16)), []).append(record)

        self._indexes["names"] = frozenset(name_entries), {
            key: tuple(group) for key, group in self.cache.items() if key != "name_entries"
        }

    def _prior_key(self, row):
        if row["rule"] not in ("warning", "call_signature"):
            return None
        if self._by_scope is None:
            self._by_scope = {}
            for key, record in self.records.items():
                finding = record["finding"]
                if finding.get("rule") in ("warning", "call_signature"):
                    self._by_scope.setdefault(_scope(finding), []).append(key)
            self._indexes["scopes"] = self._by_scope
        matches = [k for k in self._by_scope.get(_scope(row), ())
                   if _extended(self.records[k]["finding"], row)]
        return matches[0] if len(matches) == 1 else None

    def visible(self, row):
        key = _key(row) if self.records else None
        expanded = key not in self.records
        if expanded and self.records:
            key = self._prior_key(row)
        if key is None:
            if row["status"] != "remnant" and row["rule"] in {"warning", "call_signature", "type_conflict"}:
                rule = row["rule"]
                self.unreviewed_by_rule[rule] = self.unreviewed_by_rule.get(rule, 0) + 1
            return True
        record = self.records[key]
        # An intact fingerprint cannot authenticate a note whose saved finding
        # belongs to another ID. Never display that note against the current row.
        if record["finding"] != row and _key(record["finding"]) != key:
            row.update(review_id=key, review_state="reopened", changed_components=["review_id"])
            return True
        previous = record.get("components")
        if previous is None or expanded or _extended(record["finding"], row):
            accepted = False
            row["changed_components"] = ["legacy review needs verification"]
            self.legacy_reopened += 1
        else:
            current = _components(row, record["related"], self.cache)
            accepted = current == previous
            if record.get("name_signature"):
                accepted = record["name_signature"] == _name_signature(row, current, self.cache)
                if accepted and current != previous:
                    row["decompiler_variation"] = "Only inferred local types changed. Storage and explicit types verified."
            if not accepted and not record.get("name_signature") and row.get("function") and row["rule"] in {"local_name", "argument_name"}:
                entry = int(row["function"], 16)
                variant = self.cache.get(("variant", entry))
                if variant:
                    digest, evidence = variant
                    alternate = current.copy()
                    for addr in {entry, int(row["ea"], 16)}:
                        component = f"entity:{addr:#x}"
                        if alternate.get(component) == current.get(f"entity:{entry:#x}"):
                            alternate[component] = digest
                    if key in evidence and row["status"] == record["finding"]["status"]:
                        alternate["evidence"] = hashlib.sha256(json.dumps([evidence[key], row["status"]]).encode()).hexdigest()
                    if alternate == previous:
                        accepted = True
                        row["decompiler_variation"] = "Only the inferred local view changed. Previous entity verified."
            if accepted and not record.get("name_signature") and row.get("function") and row["rule"] in {"local_name", "argument_name"}:
                # The old hash already covered direct callees, but omitted
                # global types even when the inferred local view is unchanged.
                entry = int(row["function"], 16)
                tree = self.cache.get(("cf", entry))
                dependencies = self.cache.get(("legacy_objects", entry))
                if dependencies is None and tree is not None:
                    objects, callees = set(), set()
                    for item in tree.treeitems:
                        if not item.is_expr():
                            continue
                        expr = item.cexpr
                        if expr.op == hx.cot_obj:
                            objects.add(expr.obj_ea)
                        elif expr.op == hx.cot_call and expr.x.op == hx.cot_obj:
                            callees.add(expr.x.obj_ea)
                    dependencies = sorted(hex(ea) for ea in objects - callees)
                    self.cache["legacy_objects", entry] = dependencies
                if dependencies is None or dependencies:
                    # Only explicit compatibility mode may omit an exact match
                    # whose historical global dependencies cannot be verified.
                    accepted = current == previous and not getattr(self, "strict_legacy", True)
                    if accepted:
                        self.legacy_unverified += 1
                    row["requires_reconfirmation"] = True
                    row["unverified_dependencies"] = (dependencies or [])[:16]
                    row["decompiler_variation"] = "Legacy review lacks confirmed global dependencies. Reconfirm this review."
            if not accepted:
                row["changed_components"] = sorted(k for k in current.keys() | previous.keys()
                                                   if current.get(k) != previous.get(k))
                if not row["changed_components"]:
                    row["changed_components"] = ["name_signature"]
                if row.get("function"):
                    diagnostic = self.cache.get(("diagnostic", int(row["function"], 16)))
                    variation = _variation(record.get("diagnostic"), diagnostic)
                    if variation and not row.get("requires_reconfirmation"):
                        row["decompiler_variation"] = variation
        if accepted and not self.include_reviewed:
            self.omitted += 1
            return False
        row.update(review_id=key, review_state="reviewed" if accepted else "reopened",
                   review_note=record["note"], related_addrs=[hex(a) for a in record["related"]])
        return True


@tool
@idasync
def review_finding(
    action: Annotated[str, "record, list, audit_ids, reconfirm or forget"],
    rule: Annotated[str, "Exact rule from decomp_scan"] = "",
    addr: Annotated[str, "Evidence address (ea) of the finding"] = "",
    function: Annotated[str, "Containing function from decomp_scan; omit for standalone database findings"] = "",
    note: Annotated[str, "Reason for the review decision"] = "",
    related_addrs: Annotated[list[str] | None, "Additional evidence addresses in this IDB. Omit to preserve existing links, pass [] to clear."] = None,
    subject: Annotated[str | None, "Optional exact subject to distinguish findings at the same address"] = None,
    evidence: Annotated[str, "Optional exact finding text to guard against a stale decision"] = "",
    review_id: Annotated[str, "Saved review ID for forget or reconfirm. Optional exact identity guard when recording."] = "",
    offset: Annotated[int, "First saved review for list or first conflict for audit_ids"] = 0,
    count: Annotated[int, "Maximum saved reviews or ID conflicts to list (1..100)"] = 25,
    timeout_sec: Annotated[int, "Execution budget in seconds (1..900). Increase for large functions."] = 120,
    use_cache: Annotated[bool, "Allow cached ctrees. Leave off after edits."] = False,
) -> dict:
    """Record a reason for accepting one current finding. Ordinary scans omit it while the evidence matches. An edit to the examined function, its incoming references or related code can reopen the finding. List returns stored notes. audit_ids checks all saved IDs against their stored findings and pages only conflicts without decompiling. Use decomp_scan(include_reviewed=true) to verify current evidence. Forget removes one decision. Save the IDB to persist records across sessions."""
    records = _records()
    if action in ("list", "audit_ids"):
        if offset < 0 or not 1 <= count <= 100:
            raise IDAError("Expected offset >= 0 and count in 1..100")
        if action == "audit_ids":
            conflicts = []
            for key, record in records.items():
                try:
                    expected = _key(record["finding"])
                except (KeyError, TypeError, AttributeError):
                    expected = None
                if expected != key:
                    conflicts.append((key, expected))
            conflicts.sort()
            page = [dict(review_id=k, expected_id=v) for k, v in conflicts[offset:offset+count]]
            return dict(checked=len(records), mismatches=len(conflicts), conflicts=page,
                        next_offset=offset+count if offset+count < len(conflicts) else None)
        keys = sorted(records)
        rows = [dict(review_id=k, finding=copy.deepcopy(records[k]["finding"]), note=records[k]["note"],
                     rules_version=records[k].get("rules_version"), legacy="components" not in records[k], related_addrs=[hex(a) for a in records[k]["related"]]) for k in keys[offset:offset+count]]
        return {"reviews": rows, "total": len(keys), "next_offset": offset+count if offset+count < len(keys) else None}
    if action == "reconfirm":
        return _reconfirm([review_id], records, use_cache=use_cache)[0]
    if action == "forget":
        if review_id not in records:
            raise IDAError("Unknown review ID")
        del records[review_id]
        _save_batch(records, replaced=set())
        return {"forgotten": review_id}
    if action != "record":
        raise IDAError("Expected record, list, audit_ids, reconfirm or forget")
    return _record_many([dict(addr=addr, function=function, note=note, rule=rule, related_addrs=related_addrs,
                              subject=subject, evidence=evidence, review_id=review_id or None)],
                        records, use_cache=use_cache)[0]


def _review_matches(candidates, item, site, indexes, *, exact_subject=False):
    """Build only the requested lookup within a crowded function site."""
    subject, evidence = item.get("subject"), item.get("evidence")
    match_subject = exact_subject or bool(subject)
    if not match_subject and not evidence:
        return candidates
    if (site is None or len(candidates) < 8
            or (subject and not isinstance(subject, str))
            or (evidence and not isinstance(evidence, str))):
        return [r for r in candidates if (not match_subject or (r.get("subject") or None) == (subject or None))
                and (not evidence or r["evidence"] == evidence)]
    key = site, match_subject, bool(evidence)
    if key not in indexes:
        index = {}
        for row in candidates:
            fields = ((row.get("subject") or None) if match_subject else None,
                      row["evidence"] if evidence else None)
            index.setdefault(fields, []).append(row)
        indexes[key] = index
    return indexes[key].get((subject or None, evidence or None), ())


def _review_preview(candidates, matches, item, site, indexes, *, expected=None, global_target=None):
    preferred = matches
    # Evidence may have changed while the ID or target still identifies
    # the row. Use these hints only for display after strict matching failed.
    if not preferred and candidates and (expected or global_target):
        if expected:
            key = ("review_id", site, None, None, False)
            if key not in indexes:
                by_id = {}
                for row in candidates:
                    by_id.setdefault(_key(row), []).append(row)
                indexes[key] = by_id
            preferred = indexes[key].get(expected, ())
        if global_target:
            if preferred:
                preferred = [r for r in preferred if r.get("global_ea") == global_target]
            if not preferred:
                key = ("preview_global", site)
                if key not in indexes:
                    targets = {}
                    for row in candidates:
                        targets.setdefault(row.get("global_ea"), []).append(row)
                    indexes[key] = targets
                preferred = indexes[key].get(global_target, ())
    if not preferred and item.get("subject"):
        preferred = _review_matches(candidates, {"subject": item["subject"]}, site, indexes)
    if not preferred:
        return candidates[:3]
    preview = list(preferred[:3])
    if len(preview) < 3:
        chosen = {id(row) for row in preview}
        for row in candidates:
            if id(row) not in chosen:
                preview.append(row)
                if len(preview) == 3:
                    break
    return preview


def _saved_matches(candidates, item, site, indexes):
    """Use the ordinary exact lookup first. Index legacy extensions only on a miss."""
    matches = _review_matches(candidates, item, site, indexes, exact_subject=True)
    scope = _scope(item)
    exact = [row for row in matches if _scope(row) == scope]
    if exact or not candidates:
        return exact
    suffix = _extension_suffix(item["rule"])
    if not suffix or not item.get("evidence"):
        return []
    if site is not None and len(candidates) >= 8:
        key = ("legacy", site)
        if key not in indexes:
            buckets = {}
            for row in candidates:
                prefix, marker, _ = row["evidence"].partition(suffix)
                if marker:
                    buckets.setdefault((_scope(row), prefix), []).append(row)
            indexes[key] = buckets
        # The suffix may also occur inside the original evidence. Always
        # recheck the complete prefix and boundary, including duplicate hits.
        prefix = item["evidence"].partition(suffix)[0]
        candidates = indexes[key].get((scope, prefix), ())
    return [row for row in candidates if _extended(item, row)]


def _record_many(items, records, *, persist=True, use_cache=False, partial=False, reconfirm_ids=None, single_function=False, exact_entries=False, expected_ids=None, summary_only=False, compact_success=False):
    from .api_decomp_scan import (Inspection, RULES, DATA_AUDIT, _code_spans, _global_row,
                                  _unnamed_global, _data_audit_rows, _hidden_rows)

    grouped, prepared, cache = {}, [], {"batch_owners": {}, "batch_ranges": {}}
    missing = set()
    functions, mapped = {}, set()
    scanned, global_targets = {}, {}
    required_entry = None
    expected_ids = dict(expected_ids or {})
    resolved = {}

    def address(value, index, field):
        if type(value) not in (str, int) or (isinstance(value, str) and not value.strip()):
            raise IDAError(f"Item {index} requires a valid {field} address")
        if value not in resolved:
            resolved[value] = parse_address(value)
        return resolved[value]

    def validate_links(related, index):
        for a in related:
            if a not in mapped:
                if not ida_bytes.is_mapped(a):
                    raise IDAError(f"A related address in item {index} is outside the database")
                mapped.add(a)

    for i, item in enumerate(items):
        if not isinstance(item, dict):
            raise IDAError(f"Item {i} must be an object")
        rule = item.get("rule")
        note = item.get("note")
        if not isinstance(rule, str) or not rule:
            raise IDAError(f"Item {i} requires a rule name")
        if not isinstance(note, str) or not note.strip():
            raise IDAError(f"Item {i} requires a review note")
        for field in ("subject", "evidence"):
            if item.get(field) is not None and not isinstance(item[field], str):
                raise IDAError(f"Item {i} requires text for {field}")
        ea = address(item.get("ea", item.get("addr")), i, "evidence")
        if "ea" in item and "addr" in item and address(item["addr"], i, "addr") != ea:
            raise IDAError(f"Item {i} has conflicting ea and addr")
        if item.get("review_id") is not None:
            supplied = item["review_id"]
            if not isinstance(supplied, str) or not supplied.strip():
                raise IDAError(f"Item {i} requires a nonempty review ID")
            if expected_ids.setdefault(i, supplied) != supplied:
                raise IDAError(f"Item {i} has conflicting review IDs")
        if "local_id" in item and (rule not in ("local_name", "argument_name")
                                   or not isinstance(item["local_id"], str) or not item["local_id"].strip()):
            raise IDAError(f"Item {i} requires a nonempty local_id on a local_name or argument_name finding")
        if item.get("global_ea") is not None:
            global_targets[i] = hex(address(item["global_ea"], i, "global_ea"))
        function = item.get("function")
        explicit = function is not None and function != ""
        if single_function and not explicit:
            raise IDAError("Each function_items row requires a function entry")
        entry = bucket = None
        if rule in RULES and (explicit or rule != "global_name"):
            target = address(function, i, "function") if explicit else ea
            if target not in functions:
                func = ida_funcs.get_func(target)
                functions[target] = func.start_ea if func else None
            entry = functions[target]
            if (single_function or exact_entries) and entry != target:
                raise IDAError("Expected an existing function entry")
            if single_function:
                if required_entry is not None and entry != required_entry:
                    raise IDAError("function_items requires the same function entry throughout")
                required_entry = entry
            if entry is None:
                if not partial:
                    raise IDAError(f"No containing function for item {i} at {ea:#x}. Nothing saved.")
                missing.add(i)
            else:
                if entry not in grouped:
                    grouped[entry] = set()
                    scanned[entry] = {}
                grouped[entry].add(rule)
                bucket = scanned[entry].setdefault((hex(ea), rule), [])
        elif explicit or rule not in DATA_AUDIT | {"global_name", "hidden_function", "unowned_code", "raw_code_pointer"}:
            raise IDAError(f"Unknown or incompatible rule for item {i}")
        links = item.get("related_addrs")
        if links is not None and not isinstance(links, list):
            raise IDAError(f"Item {i} requires a list for related_addrs")
        related = sorted({address(a, i, "related") for a in links or ()})
        validate_links(related, i)
        prepared.append((entry, ea, rule, item, note.strip(), related, bucket))

    # Compute this across the entire batch before processing related functions.
    # Only name signatures consume the second pass over ctree object bindings.
    cache["name_entries"] = {entry for entry, rules in grouped.items()
                             if rules & {"local_name", "argument_name"}}
    for entry, rules in grouped.items():
        scan = Inspection(ida_funcs.get_func(entry), rules, rules)
        scan.inspect(use_cache=use_cache)
        # Keep every candidate at requested sites, including ambiguous matches.
        # Other findings can be released with this inspection.
        index = scanned[entry]
        for finding in scan.rows.values():
            bucket = index.get((finding["ea"], finding["rule"]))
            if bucket is not None:
                bucket.append(finding)
        if getattr(scan, "cf", None):
            _bind_ctree(cache, entry, scan.cf)
        elif use_cache:
            # Metadata-only inspections still fingerprint the function below.
            # Related functions outside this request always get fresh ctrees.
            cache["allow_cached_ctree", entry] = True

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
    replaced = set()
    indexes = {}
    standalone = {}

    def local_key(entry, row):
        from .utils import local_id
        key = ("local_key", entry, row["subject"])
        if key not in indexes:
            variables = cache["cf", entry].get_lvars()
            indexes[key] = local_id(entry, variables[int(row["subject"].split()[1])])
        return indexes[key]

    def locals_at_site(site, candidates, wanted):
        lookup = ("by_local", site)
        if lookup not in indexes:
            by_local = {}
            for row in candidates:
                by_local.setdefault(local_key(site[0], row), []).append(row)
            indexes[lookup] = by_local
        return indexes[lookup].get(wanted, ())

    for i, (entry, ea, rule, item, note, related, bucket) in enumerate(prepared):
        site = None if i in missing else (entry, ea, rule)
        if i in missing:
            rows = []
        elif entry is not None:
            rows = bucket
        elif site in standalone:
            rows = standalone[site]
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
        # Share only the site scan within this call, including empty results.
        # Each item still matches its own evidence and computes its own dependencies.
        if site is not None and entry is None and site not in standalone:
            standalone[site] = [r for r in rows if r["ea"] == hex(ea) and r["rule"] == rule]
        candidates = rows if entry is not None or site is None else standalone[site]
        if reconfirm_ids:
            matches = _saved_matches(candidates, item, site, indexes)
        else:
            matches = _review_matches(candidates, item, site, indexes, exact_subject=exact_entries)
        if i in expected_ids:
            # Several hundred locals can share a site. Index the already
            # filtered candidates once per selector within this request.
            # Keep all collisions so ambiguous IDs cannot select a winner.
            expected = expected_ids[i]
            if site is not None and len(matches) >= 8 and not reconfirm_ids:
                lookup = ("review_id", site, item.get("subject") or None, item.get("evidence") or None, exact_entries)
                if lookup not in indexes:
                    by_id = {}
                    for candidate in matches:
                        by_id.setdefault(_key(candidate), []).append(candidate)
                    indexes[lookup] = by_id
                matches = indexes[lookup].get(expected, ())
            else:
                matches = [r for r in matches if _key(r) == expected]
        if "local_id" in item and matches:
            if matches is candidates and len(matches) >= 8:
                matches = locals_at_site(site, candidates, item["local_id"])
            else:
                matches = [r for r in matches if local_key(entry, r) == item["local_id"]]
        if global_targets and i in global_targets:
            matches = [r for r in matches if r.get("global_ea") == global_targets[i]]
        if len(matches) != 1:
            if not partial:
                hint = ""
                if not matches and candidates:
                    hint = f"{len(candidates)} candidate(s) at this site. "
                    if reconfirm_ids and len(candidates) == 1 and _scope(candidates[0]) == _scope(item):
                        if candidates[0].get("evidence") != item.get("evidence"):
                            hint = "Evidence changed for the sole same-scope candidate. Inspect it before recording a new review. "
                raise IDAError(f"Matched {len(matches)} current findings for item {i} ({rule} at {ea:#x}, "
                               f"function {item.get('function')}, subject {item.get('subject')}). "
                               f"{hint}Nothing saved. Use partial=true to record remaining items.")
            # Rank suggestions only after the strict decision. A crowded site
            # can have hundreds of locals sharing one instruction address.
            if summary_only:
                result.append(dict(index=i, status="stale" if not matches else "ambiguous"))
                continue
            preferred = matches
            if "local_id" in item and candidates and not matches:
                # A changed lvar index must never redirect a write. Rank the
                # same storage first for diagnostics only, keeping collisions.
                preferred = locals_at_site(site, candidates, item["local_id"])
            current = _review_preview(candidates, preferred, item, site, indexes,
                                      expected=expected_ids.get(i), global_target=global_targets.get(i))
            if "local_id" in item:
                current = [dict(row, local_id=local_key(entry, row)) for row in current]
            result.append(dict(index=i, status="stale" if not matches else "ambiguous",
                               ea=hex(ea), rule=rule, function=item.get("function"),
                               current=current, current_total=len(candidates)))
            continue
        row = matches[0]
        key = expected_ids[i] if i in expected_ids else _key(row)
        if key in seen:
            if not partial:
                raise IDAError(f"Duplicate review in item {i} at {ea:#x}")
            result.append(dict(index=i, status="duplicate") if summary_only else
                          dict(index=i, status="duplicate", ea=hex(ea), rule=rule))
            continue
        seen.add(key)
        if persist:
            if reconfirm_ids and reconfirm_ids[i] != key:
                if key in records:
                    raise IDAError(f"Item {i} already has a newer review. Inspect it before reconfirming.")
                records.pop(reconfirm_ids[i])
            previous = records.get(key)
            if previous is not None and previous["finding"] != row and _key(previous["finding"]) != key:
                raise IDAError(f"Item {i}: saved review ID no longer matches its finding. Inspect before replacing.")
            # A note-only edit must not silently narrow the evidence fingerprint.
            # Resolve inherited links only after matching the exact current finding.
            if previous is not None and item.get("related_addrs") is None:
                related = _saved_links(previous)
                validate_links(related, i)
            from .rpc import MCP_SERVER
            candidate = {"finding": row, "note": note, "related": related,
                         "components": _components(row, related, cache), "rules_version": MCP_SERVER.version}
            signature = _name_signature(row, candidate["components"], cache)
            if signature:
                candidate["name_signature"] = signature
            if ("diagnostic", entry) in cache:
                candidate["diagnostic"] = cache["diagnostic", entry]
            # Compare only after rebuilding every fingerprint and diagnostic.
            # Keep verified record identities so mixed retries can reuse whole
            # blocks even when an earlier row changed.
            if previous != candidate:
                records[key] = candidate
                replaced.add(key)
        # Compact only after validating and fingerprinting the complete record.
        if summary_only or compact_success:
            result.append({"review_id": key})
        else:
            result.append(dict(review_id=key, finding=row, note=note, related_addrs=[hex(a) for a in related]))
    if persist and seen and (replaced or not ida_netnode.netnode(_NODE).altval(0)):
        _save_batch(records, replaced=replaced)
    return result


def _saved_links(record):
    # _record_many validates and copies these integers into a sorted list.
    # Do not let a malformed stored string resolve to a symbol or a new ID.
    links = record["related"]
    if not isinstance(links, list) or any(type(a) is not int for a in links):
        raise IDAError("Invalid saved review addresses")
    return links


def _reconfirm(ids, records, *, fresh=None, **options):
    items = list(fresh or ())
    expected = {}
    for key in ids:
        if not isinstance(key, str) or key not in records:
            raise IDAError("Unknown review ID")
        old = records[key]
        if _key(old["finding"]) != key:
            raise IDAError("Saved review ID no longer matches its finding")
        if fresh is not None:
            expected[len(items)] = key
        items.append(dict(old["finding"], note=old["note"], related_addrs=_saved_links(old)))
    if fresh is not None:
        return _record_many(items, records, expected_ids=expected, **options)
    return _record_many(items, records, reconfirm_ids=ids, **options)


def _expand_groups(groups, records, expected_ids):
    if not isinstance(groups, list) or not 1 <= len(groups) <= 100:
        raise IDAError("Expected 1..100 review groups")
    items = []
    used_ids = set()
    for index, group in enumerate(groups):
        if isinstance(group, dict) and set(group) == {"function", "rule", "review_ids"}:
            ids = group["review_ids"]
            if not isinstance(ids, list) or not ids or len(items) + len(ids) > 500:
                raise IDAError("Expected nonempty groups with at most 500 total rows")
            entry = group["function"]
            if type(entry) not in (int, str) or (isinstance(entry, str) and not entry.strip()):
                raise IDAError(f"Group {index} requires a function entry")
            entry = parse_address(entry)
            for rid in ids:
                if not isinstance(rid, str) or rid not in records or rid in used_ids:
                    raise IDAError(f"Group {index} contains an unknown or duplicate review ID")
                saved = records[rid]
                row = saved["finding"]
                if (row.get("rule") != group["rule"] or not row.get("function")
                        or parse_address(row["function"]) != entry or not row.get("evidence")
                        or _key(row) != rid):
                    raise IDAError(f"Group {index} does not match the saved finding")
                used_ids.add(rid)
                expected_ids[len(items)] = rid
                items.append(dict(row, note=saved["note"],
                                  related_addrs=_saved_links(saved)))
            continue
        keys = set(group) - {"note_prefix"} if isinstance(group, dict) else set()
        if keys not in ({"function", "rule", "rows"}, {"site", "rule", "rows"},
                        {"function", "rule", "match", "rows"}):
            raise IDAError(f"Group {index} requires rule, rows, either function or site, and optionally note_prefix")
        prefix = group.get("note_prefix", "")
        if not isinstance(prefix, str) or len(prefix) > 1024 or (prefix and not prefix.strip()):
            raise IDAError(f"Group {index} note_prefix must be text of at most 1024 characters")
        rows = group["rows"]
        if not isinstance(rows, list) or not rows or len(items) + len(rows) > 500:
            raise IDAError("Expected nonempty groups with at most 500 total rows")
        if "match" in keys:
            match = group["match"]
            if not isinstance(match, list) or len(match) != 2:
                raise IDAError(f"Group {index} match requires [subject, evidence]")
        shared = "site" in keys
        if shared:
            site = group["site"]
            if not isinstance(site, list) or len(site) != 3:
                raise IDAError(f"Group {index} site requires [ea, subject, evidence]")
        for row in rows:
            if shared:
                if not isinstance(row, list) or len(row) not in (2, 3):
                    raise IDAError(f"Item {len(items)} requires [function, note, optional related_addrs]")
                function = row[0]
                row = [*site, *row[1:]]
            else:
                function = group["function"]
                if "match" in keys:
                    if not isinstance(row, list) or len(row) not in (2, 3):
                        raise IDAError(f"Item {len(items)} requires [ea, note, optional related_addrs]")
                    row = [row[0], *match, *row[1:]]
            if function in (None, ""):
                raise IDAError(f"Item {len(items)} requires an explicit function entry")
            if (not isinstance(row, list) or len(row) not in (4, 5)
                    or not isinstance(row[1], str) or not isinstance(row[2], str)
                    or not row[2].strip() or (len(row) == 5 and not isinstance(row[4], list))):
                raise IDAError(f"Item {len(items)} requires [ea, subject, evidence, note, optional related_addrs]")
            if not isinstance(row[3], str) or not row[3].strip():
                raise IDAError(f"Item {len(items)} requires a nonempty individual note")
            items.append(dict(function=function, rule=group["rule"], ea=row[0],
                              subject=row[1], evidence=row[2], note=prefix + row[3],
                              related_addrs=row[4] if len(row) == 5 else None))
    return items


@tool
@idasync
def review_batch(items: Annotated[list[dict] | None, {"minItems": 1, "maxItems": 100}, "1..100 current decomp_scan findings, each with a nonempty note. Accepts ea or addr, rule, function, subject, evidence and related_addrs."] = None,
                 reconfirm: Annotated[list[str] | None, {"minItems": 1, "maxItems": 100}, "Revalidate IDs with saved notes. May follow items in one call (100 rows total, exact ID matches in mixed mode)."] = None,
                 partial: Annotated[bool, "Skip stale, ambiguous or duplicate findings and save valid rows. Default is atomic."] = False,
                 verbose: Annotated[bool, "Include full findings and notes instead of compact per-item outcomes"] = False,
                 timeout_sec: Annotated[int, "Execution budget in seconds (1..900). Increase for large functions."] = 120,
                 use_cache: Annotated[bool, "Allow cached ctrees. Leave off after edits."] = False,
                 function_items: Annotated[list[dict] | None, {"minItems": 1, "maxItems": 500}, "1..500 findings for one explicit function entry. Same fields as items. Mutually exclusive with items and reconfirm."] = None,
                 failures_only: Annotated[bool, "Return totals and only skipped rows with original indexes. Omits successful review IDs. Incompatible with verbose."] = False,
                 forget: Annotated[list[str] | None, {"minItems": 1, "maxItems": 500}, "Remove 1..500 distinct saved review IDs in a single write. Use alone. An unknown ID aborts the request."] = None,
                 groups: Annotated[list[dict] | None, {"minItems": 1, "maxItems": 100}, "Use alone for 1..100 groups. {function,rule,rows} takes [ea,subject,evidence,note] rows. For repeated evidence use {function,rule,match:[subject,evidence],rows} with [ea,note] rows. For identical findings across functions use {site:[ea,subject,evidence],rule,rows} with [function,note] rows. Each row may append related_addrs. Exact entries, empty subject if absent. Optional group note_prefix (1..1024 chars) precedes each required note literally. Mix in {function,rule,review_ids} to recheck exact saved findings with their original notes and links. No note_prefix on IDs. 500 rows total, flat indexes."] = None,
                 summary_only: Annotated[bool, "Return totals and skipped_indices grouped by reason instead of reviews. No IDs or evidence. Validation is unchanged. Incompatible with verbose and failures_only."] = False) -> dict:
    """Revalidate by function and save in one write. Use function_items to avoid repeated decompilation across pages of one function. Returns saved count and indexed decisions. partial=true includes current evidence for stale entries unless summary_only=true. Omitted related_addrs retain saved links, [] clears them. Invalid requests abort before writing."""
    if groups is not None and any(x is not None for x in (items, function_items, reconfirm, forget)):
        raise IDAError("Provide groups alone")
    if forget is not None:
        if any(x is not None for x in (items, function_items, reconfirm)) or partial or verbose or use_cache or failures_only or summary_only:
            raise IDAError("Use forget alone with optional timeout_sec")
        if (not isinstance(forget, list) or not 1 <= len(forget) <= 500
                or any(not isinstance(key, str) or not key for key in forget)
                or len(set(forget)) != len(forget)):
            raise IDAError("Expected 1..500 distinct review IDs")
        records = _records()
        for i, key in enumerate(forget):
            if key not in records:
                raise IDAError(f"Unknown review ID at index {i}. Nothing removed.")
        for key in forget:
            del records[key]
        _save_batch(records, replaced=set())
        if _records() != records:
            raise IDAError("Review deletion readback failed. Verify saved reviews before retrying.")
        return dict(forgotten=len(forget), remaining=len(records))
    if failures_only and verbose:
        raise IDAError("Choose either verbose or failures_only")
    if summary_only and (verbose or failures_only):
        raise IDAError("Use summary_only without verbose or failures_only")
    options = dict(partial=partial, use_cache=use_cache, summary_only=summary_only, compact_success=not verbose)
    if groups is not None:
        records, expected_ids = _records(), {}
        expanded = _expand_groups(groups, records, expected_ids)
        rows = _record_many(expanded, records, exact_entries=True, expected_ids=expected_ids, **options)
    elif function_items is not None:
        if items is not None or reconfirm is not None or not 1 <= len(function_items) <= 500:
            raise IDAError("Provide 1..500 function_items alone")
        rows = _record_many(function_items, _records(), single_function=True, **options)
    elif reconfirm is not None:
        count = len(reconfirm) + len(items or ())
        if not reconfirm or (items is not None and not items) or count > 100:
            raise IDAError(f"Provide nonempty lists of up to 100 total items and reconfirm IDs (got {count}).")
        rows = _reconfirm(reconfirm, _records(), fresh=items, **options)
    else:
        if not items or not 1 <= len(items) <= 100:
            raise IDAError("Expected 1..100 reviews")
        rows = _record_many(items, _records(), **options)
    if summary_only:
        indices = {}
        for row in rows:
            if "review_id" not in row:
                indices.setdefault(row["status"], []).append(row["index"])
        count = sum(map(len, indices.values()))
        return dict(saved=len(rows)-count, skipped=count, total=len(rows), skipped_indices=indices)
    if failures_only:
        skipped = [row for row in rows if "review_id" not in row]
        return dict(saved=len(rows)-len(skipped), skipped=len(skipped), total=len(rows), reviews=skipped)
    saved = 0
    for i, row in enumerate(rows):
        if "review_id" not in row:
            continue
        saved += 1
        row.update(index=i, status="recorded")
    return dict(saved=saved, skipped=len(rows)-saved, total=len(rows), reviews=rows)
