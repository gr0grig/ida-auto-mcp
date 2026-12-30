"""Persist decompiler finding reviews in the open IDB and check their evidence."""
import copy
import functools
import time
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
import ida_xref
import ida_netnode
import idautils
import idc

from .rpc import tool
from .sync import IDAError, idasync, operation_progress
from .utils import iter_function_entries, parse_address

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
    # An opaque identity cannot alias a live page even after eviction. It
    # retains neither the large blob nor mutable native objects in page keys.
    return records, {"review_blob": blob, "page_identity": object()}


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
        return (records, {"review_blob": blob}) if indexed else records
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
    if len(records) < 64:
        _save(records)
        return
    # A small edit should not encode and then decode hundreds of unchanged
    # reviews. Keep existing interior boundaries when crossing either size.
    block_size = 32 if len(records) < 512 else 128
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
        chunks.extend(keys[i:i + block_size] for i in range(start, len(keys), block_size))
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
        _decoded_reviews.saved = payload, normalized, blocks, {"review_blob": payload, "page_identity": object()}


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
    variables = cf.get_lvars()
    for record in records:
        row = record["finding"]
        index = re.fullmatch(r"lvar (\d+)", row.get("subject", ""))
        if not index or int(index[1]) >= len(variables):
            continue
        var = variables[int(index[1])]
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
        cache.get("failed_ctrees", {}).pop(start, None)
        cache["cf", start] = cf


class _ReviewTiming:
    """Count only direct SDK calls, including failures, within this verification."""
    def __init__(self):
        self.started = time.perf_counter_ns()
        self.total = self.calls = self.peak = 0
        self.slowest = None

    def __call__(self, ea, *args):
        start = time.perf_counter_ns()
        try:
            return hx.decompile(ea, *args)
        finally:
            elapsed = time.perf_counter_ns() - start
            self.total += elapsed
            self.calls += 1
            if self.slowest is None or elapsed > self.peak:
                self.peak, self.slowest = elapsed, hex(ea)

    def report(self):
        return dict(calls=self.calls, decompile_ms=self.total // 1000000,
                    slowest_ea=self.slowest, slowest_ms=self.peak // 1000000,
                    elapsed_ms=(time.perf_counter_ns() - self.started) // 1000000)


def _review_ctree(start, cache):
    current = cache.get(("cf", start))
    if current is not None:
        return current
    progress = cache.get("review_progress")
    if progress:
        progress(start, phase="review_decompile", completed=cache.get("review_index", 0))
    flags = 0 if ("allow_cached_ctree", start) in cache else hx.DECOMP_NO_CACHE
    return cache.get("timed_decompile", hx.decompile)(start, None, flags)


def _rva_state(start):
    # A linked array can acquire extra edges without changing the incoming
    # references at any of the original case destinations.
    if not ida_bytes.is_off(ida_bytes.get_flags(start), 0):
        return None
    ri = ida_nalt.refinfo_t()
    if not ida_nalt.get_refinfo(ri, start, 0):
        return None
    if not ri.flags & ida_nalt.REFINFO_RVAOFF:
        # IDA also renders DWORD jump tables using an explicit image base
        # and a pointer-width reference. Keep scalar and unrelated offsets
        # outside this fingerprint. Do not normalize the stored encoding.
        if (ri.base != ida_nalt.get_imagebase()
                or not ida_bytes.is_dword(ida_bytes.get_flags(start))
                or ida_bytes.get_item_size(start) <= 4):
            return None
    return ["rva", ri.flags, ri.base, ri.target, ri.tdelta, sorted(set(idautils.DataRefsFrom(start)))]


def _entity(ea, detailed, cache, legacy=False):
    owners = cache.get("batch_owners")
    if owners is not None and ea in owners:
        start, func = owners[ea]
    else:
        # On large shared call sites this lookup runs once per incoming
        # edge. Avoid constructing a native func_t just to read its start.
        if hasattr(ida_funcs, "get_func_start"):
            start = ida_funcs.get_func_start(ea)
            func = start != idc.BADADDR
        else:
            owner = ida_funcs.get_func(ea)
            func = bool(owner)
            start = owner.start_ea if func else None
        if not func:
            start = ida_bytes.get_item_head(ea)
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
        if not legacy:
            rva = _rva_state(start)
            if rva is not None:
                state.append(rva)
    if detailed and func:
        from .api_analysis import _snapshot_function

        failures = cache.get("failed_ctrees")
        try:
            cf = None if failures and start in failures else _review_ctree(start, cache)
        except hx.DecompilationFailure as exc:
            if failures is not None:
                failures[start] = str(exc)[:240] or "No ctree returned"
            cf = None
        if cf:
            cf.get_pseudocode()
            diagnostics = not legacy and not cache.get("verify_only")
            need_names = not legacy and ("name_entries" not in cache or start in cache["name_entries"])
            objects = {} if need_names else None
            locals_ = [] if diagnostics or need_names else None
            layouts = {None: cache.get("batch_layouts")}
            sections = _snapshot_function(cf, layouts, explicit_callees=not legacy,
                                          review_locals=locals_, review_objects=objects)
            if diagnostics:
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
            if failures is not None:
                failures.setdefault(start, "No ctree returned")
            state.append("decompilation unavailable")
    digest = hashlib.sha256(json.dumps(state, sort_keys=True).encode()).hexdigest()
    cache[key] = digest
    return digest


def _incoming_references(ea):
    # XrefsTo creates a separate Python class for each edge in IDA 9.5.
    # Copy the two scalar fields before moving the SDK cursor. Keep normal
    # flow, data edges and repeated references, exactly like XrefsTo(ea, 0).
    cursor = ida_xref.xrefblk_t()
    more = cursor.first_to(ea, 0)
    while more:
        yield cursor.frm, cursor.type
        more = cursor.next_to()


def _components(row, related, cache, legacy=False):
    addresses = {int(row[k], 16) for k in ("function", "ea", "global_ea") if row.get(k)}
    addresses.update(related)
    evidence = [row["evidence"], row["status"]]
    if row["rule"] in {"unowned_code", "hidden_function"}:
        evidence.append(_range_digest(int(row["ea"], 16), int(row["end_ea"], 16)))
    parts = {"evidence": hashlib.sha256(json.dumps(evidence).encode()).hexdigest()}
    # Only _record_many binds all inspected ctrees before fingerprinting.
    # A streaming ReviewFilter can still replace a related ctree mid-page.
    shared = None if legacy else cache.get("batch_components")
    for ea in sorted(addresses):
        if shared is not None and ea in shared:
            parts.update(shared[ea])
            continue
        if not legacy and ("refs", ea) in cache:
            parts[f"entity:{ea:#x}"] = _entity(ea, True, cache)
            parts[f"references:{ea:#x}"] = cache["refs", ea]
            continue
        refs = sorted((source, kind, _entity(source, False, cache, legacy))
                      for source, kind in _incoming_references(ea))
        entity = _entity(ea, True, cache, legacy)
        if legacy:
            evidence.append((ea, entity, refs))
            continue
        digest = hashlib.sha256(json.dumps(refs).encode()).hexdigest()
        if shared is None:
            cache["refs", ea] = digest
            parts[f"entity:{ea:#x}"] = entity
            parts[f"references:{ea:#x}"] = digest
        else:
            shared[ea] = {f"entity:{ea:#x}": entity, f"references:{ea:#x}": digest}
            parts.update(shared[ea])
    return hashlib.sha256(json.dumps(evidence).encode()).hexdigest() if legacy else parts


def _scope(row):
    return (row.get("function") or None, row.get("rule") or None, row.get("ea") or None,
            row.get("global_ea") or None, row.get("subject") or None)


def _extension_suffix(rule):
    return {"warning": ". Reaching comparisons and input writes",
            "call_signature": ". Target "}.get(rule)


def _extended(old, row):
    # A mere text prefix such as "passes 1" vs "passes 10" is not a match.
    suffix = _extension_suffix(row["rule"])
    return bool(suffix and old.get("evidence") and _scope(old) == _scope(row)
                and row["evidence"].startswith(old["evidence"] + suffix))


def _failed_owner(row, related, cache):
    # Shared components may have been built for a different row. Check
    # every detailed owner, including interior addresses.
    failures = cache["failed_ctrees"]
    addresses = [int(row[k], 16) for k in ("function", "ea", "global_ea") if row.get(k)]
    for address in addresses + related:
        owner, is_func = cache["batch_owners"][address]
        if not is_func or owner not in failures:
            continue
        if row["rule"] == "decompile_failed" and row.get("function") and owner == int(row["function"], 16):
            continue
        return owner
    return None


class ReviewFilter:
    from contextlib import contextmanager
    from contextvars import ContextVar

    _snapshot = ContextVar("whole_stats_reviews", default=None)

    @classmethod
    @contextmanager
    def read_snapshot(cls):
        # A synchronous whole scan reads one set of decisions. Release it
        # on every exit, including cancellation, before any resume request.
        token = cls._snapshot.set({})
        try:
            yield
        finally:
            cls._snapshot.reset(token)

    def __init__(self, include_reviewed):
        snapshot = self._snapshot.get()
        if snapshot is None:
            self.records, self._indexes = _records(indexed=True)
        else:
            if "source" not in snapshot:
                snapshot["source"] = _records(indexed=True)
            self.records, self._indexes = snapshot["source"]
        self.include_reviewed = include_reviewed
        # A related function can be fingerprinted before its own finding.
        # Index every saved name signature before visiting any ctree.
        name_entries = set()
        # Repeated evidence sites and xrefs share address ownership and
        # exact byte ranges only for the lifetime of this scan.
        self.cache = {"name_entries": name_entries, "batch_owners": {}, "batch_ranges": {}}
        self.cache["failed_ctrees"] = {}
        self.review_errors = {}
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
            key: tuple(group) for key, group in self.cache.items()
            if isinstance(key, tuple) and key[0] == "prior_arrays"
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
            if self.cache.get("failed_ctrees"):
                failed = _failed_owner(row, record["related"], self.cache)
                if failed is not None:
                    # An earlier incomplete fingerprint can match exactly.
                    # Never omit this row or offer it for bulk reconfirmation.
                    self.review_errors[hex(failed)] = self.cache["failed_ctrees"][failed]
                    row.update(review_id=key, review_state="unverified", failed_function=hex(failed),
                               review_note=record["note"], related_addrs=[hex(a) for a in record["related"]])
                    return True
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


def _literal_shape(text):
    # Diagnostic only. Do not feed this into review identity or evidence matching.
    if not isinstance(text, str) or '"' in text or "'" in text:
        return None
    pattern = (r"(?<![\w.])(0[xX][0-9a-fA-F]{1,16}|0|[1-9][0-9]{0,19})"
               r"(?:[uU](?:ll|LL|[lL])?|(?:ll|LL|[lL])[uU]?)?(?![\w.])")
    parts = []
    end = 0
    for m in re.finditer(pattern, text):
        value = int(m[1], 0)
        if value >= 1 << 64:
            return None
        parts.extend((text[end:m.start()], value))
        end = m.end()
    return (*parts, text[end:]) if parts else None


def _review_audit(records, indexes, *, repeats=False, literals=False):
    # The indexes belong to a byte-identical snapshot. No evidence decisions
    # or SDK objects survive the request. A cluster of N yields N-1 pairs.
    name = "literal_ids" if literals else "repeat_ids" if repeats else "invalid_ids"
    if name in indexes:
        return indexes[name]
    conflicts, first, pairs = [], {}, []
    for key, record in records.items():
        try:
            expected = _key(record["finding"])
        except (KeyError, TypeError, AttributeError):
            expected = None
        if key != expected:
            conflicts.append((key, expected))
        elif repeats:
            try:
                finding = record["finding"]
                note = record["note"]
                if not isinstance(note, str) or not note.strip():
                    continue
                links = tuple(_saved_links(record))
                if literals:
                    shape = _literal_shape(finding["evidence"])
                    if shape is None:
                        continue
                    group = (_scope(finding), finding["status"], shape)
                else:
                    group = (_scope(finding), finding["status"], note, links)
                base = first.setdefault(group, key)
            except (KeyError, TypeError, IDAError):
                continue
            if key != base and (not literals or finding["evidence"] != records[base]["finding"]["evidence"]):
                pairs.append((key, base))
    indexes["invalid_ids"] = sorted(conflicts)
    if repeats:
        indexes[name] = sorted(pairs)
    return indexes[name]


def _audit_refs(records, offset, count, *, compact=False, details=False, related=False, across_functions=False):
    # Source metadata can change while the review blob stays byte-identical.
    # Cache only within this call and never treat a match as proof of validity.
    cache = {"batch_ranges": {}, "batch_owners": {}}
    prefix = "entity" if related else "references"
    extra = {"unlinked": 0} if related else {}
    if related:
        cache["name_entries"] = set()
    digests, groups = {}, {}
    skipped = changed = 0
    changes = []
    # Keep pagination stable when the underlying blob is reloaded or rewritten.
    keys = sorted(records) if across_functions else records
    for key in keys:
        record = records[key]
        parts = record.get("components") if isinstance(record, dict) else None
        row = record.get("finding") if isinstance(record, dict) else None
        if not isinstance(parts, dict) or not isinstance(row, dict):
            skipped += 1
            continue
        if details and not isinstance(row.get("rule"), str):
            skipped += 1
            continue
        try:
            addresses = set(_saved_links(record))
            if related:
                if not addresses:
                    extra["unlinked"] += 1
                    continue
                if not isinstance(row.get("rule"), str):
                    raise ValueError
            else:
                addresses.update(int(row[k], 16) for k in ("function", "ea", "global_ea") if row.get(k))
            if not addresses or any(not 0 <= ea < idc.BADADDR or
                                    not isinstance(parts.get(f"{prefix}:{ea:#x}"), str)
                                    for ea in addresses):
                skipped += 1
                continue
        except (ValueError, KeyError, TypeError, IDAError):
            skipped += 1
            continue
        # Outside the requested page, the first changed address is sufficient
        # to count a decision. Do not fetch other addresses just to discard them.
        collect = details and offset <= changed < offset + count
        mismatches = [] if collect else None
        for ea in addresses:
            if related and ea not in digests:
                digests[ea] = _entity(ea, True, cache)
            if ea not in digests:
                refs = sorted((source, kind, _entity(source, False, cache))
                              for source, kind in _incoming_references(ea))
                digests[ea] = hashlib.sha256(json.dumps(refs).encode()).hexdigest()
            if digests[ea] != parts[f"{prefix}:{ea:#x}"]:
                if collect:
                    mismatches.append(ea)
                    continue
                if not details:
                    entry = row.get("function") or None
                    groups[entry] = groups.get(entry, 0) + 1
                changed += 1
                break
        if mismatches:
            addresses_changed = [hex(ea) for ea in sorted(mismatches)]
            entry = row.get("function") or None
            if compact:
                item = [key, row["rule"], addresses_changed]
                if across_functions:
                    item.insert(0, entry)
            else:
                item = dict(review_id=key, rule=row["rule"])
                item["related_addrs" if related else "references"] = addresses_changed
                if across_functions:
                    item["function"] = entry
            changes.append(item)
            changed += 1
    checked = len(records) - skipped - extra.get("unlinked", 0)
    if details:
        return dict(**extra, checked=checked, skipped=skipped, changed=changed,
                    total=changed, changes=changes,
                    next_offset=offset+count if offset+count < changed else None)
    ordered = sorted(groups, key=lambda entry: (-groups[entry], entry or ""))
    entries = ordered[offset:offset+count]
    page = ([[entry, groups[entry]] for entry in entries] if compact else
            [dict(function=entry, changed=groups[entry]) for entry in entries])
    return dict(**extra, checked=checked, skipped=skipped, changed=changed,
                total=len(groups), groups=page,
                next_offset=offset+count if offset+count < len(groups) else None)


def _review_page_digest(records, keys):
    # Include the exact stored notes, dependencies and fingerprints. An ID
    # alone can survive edits to these fields. Do not retain native objects.
    data = [(key, records[key]) for key in keys]
    raw = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _scan_review_groups(rows, records, indexes):
    """Cover only visible, unchanged saved evidence awaiting revalidation."""
    scopes = {}
    for row in rows:
        if row.get("review_state") != "reopened" or not row.get("function"):
            continue
        key = row.get("review_id")
        if not key or key not in records:
            continue
        old = records[key]
        saved = old["finding"]
        if any(saved.get(field) != row.get(field) for field in
               ("function", "ea", "rule", "subject", "global_ea", "evidence", "status")):
            continue
        if (row.get("review_note") != old["note"] or
                row.get("related_addrs") != [hex(ea) for ea in _saved_links(old)]):
            continue
        scopes.setdefault((row["function"], row["rule"]), set()).add(key)
    groups = []
    for (entry, rule), wanted in scopes.items():
        keys = _review_scope_keys(records, indexes, entry, rule)
        i = 0
        while i < len(keys):
            if keys[i] not in wanted:
                i += 1
                continue
            start = i
            while i < len(keys) and i - start < 100 and keys[i] in wanted:
                i += 1
            groups.append(dict(function=entry, rule=rule,
                               review_page=[start, i - start, _review_page_digest(records, keys[start:i])]))
    return groups


def _review_scope_keys(records, indexes, entry, rule):
    if "function_rules" not in indexes:
        groups = {}
        for key, record in records.items():
            row = record.get("finding") if isinstance(record, dict) else None
            if isinstance(row, dict):
                addr, kind = row.get("function"), row.get("rule")
                if isinstance(addr, str) and isinstance(kind, str):
                    groups.setdefault((addr, kind), []).append(key)
        indexes["function_rules"] = {k: sorted(ids) for k, ids in groups.items()}
    if not rule:
        return sorted(k for (addr, _), ids in indexes["function_rules"].items()
                      if addr == entry for k in ids)
    return indexes["function_rules"].get((entry, rule), [])


@tool
@idasync
def review_finding(
    action: Annotated[str, "record, list, audit_ids, audit_repeats, audit_literals, audit_refs, audit_related, reconfirm or forget"],
    rule: Annotated[str, "Exact rule from decomp_scan"] = "",
    addr: Annotated[str, "Evidence address (ea) of the finding"] = "",
    function: Annotated[str, "Containing function from decomp_scan; omit for standalone database findings"] = "",
    note: Annotated[str, "Reason for the review decision"] = "",
    related_addrs: Annotated[list[str] | None, "Additional evidence addresses in this IDB. Omit to preserve existing links, pass [] to clear."] = None,
    subject: Annotated[str | None, "Optional exact subject to distinguish findings at the same address"] = None,
    evidence: Annotated[str, "Optional exact finding text to guard against a stale decision"] = "",
    review_id: Annotated[str, "Saved review ID for forget or reconfirm. Exact filter for list or identity guard when recording."] = "",
    offset: Annotated[int, "First saved review or audit result"] = 0,
    count: Annotated[int, "Maximum rows (1..100, or 1..500 for audit_refs or audit_related)"] = 25,
    timeout_sec: Annotated[int, "Execution budget in seconds (1..900). Increase for large functions."] = 120,
    use_cache: Annotated[bool, "Allow cached ctrees. Leave off after edits."] = False,
    include_batch_group: Annotated[bool, "For list with function and rule only, return batch_group covering exactly this nonempty page. Inspect its rows before passing batch_group to review_batch groups."] = False,
    compact: Annotated[bool, "For list, return arrays with review_columns and unchanged finding objects. For audit_refs or audit_related, return groups as [function, changed] or, with function and optional rule, changes as [review_id, rule, changed addresses]."] = False,
    audit_details: Annotated[bool, "For audit_refs or audit_related without function, page changed decisions by ID in one pass. Compact changes are [function, review_id, rule, changed addresses]."] = False,
) -> dict:
    """Record a reason for accepting one current finding. Ordinary scans omit it while the evidence matches. An edit to the examined function, its incoming references or related code can reopen the finding. List filters stored notes by review_id, rule, function entry and evidence addr before paging. audit_ids checks stored IDs and pages only conflicts. audit_repeats pairs distinct valid IDs sharing scope, status, note and links. audit_literals finds same-scope integer spelling variants even if notes or links differ. Inspect both records. Never assume equivalent types or delete automatically. audit_refs groups changed incoming reference fingerprints by function, largest first. Supply function to page individual changed IDs, optionally filtered by rule. Only audit_related decompiles linked functions to compare saved related objects. It uses the same filters and paging as audit_refs. Audits leave decisions unchanged. Use decomp_scan(include_reviewed=true, include_remnants=true) to verify current evidence. Forget removes one decision. Save the IDB to persist records across sessions."""
    if audit_details and (action not in ("audit_refs", "audit_related") or function):
        raise IDAError("audit_details requires audit_refs or audit_related without function")
    if compact and action not in ("audit_refs", "audit_related", "list"):
        raise IDAError("compact requires audit_refs, audit_related or list")
    if include_batch_group and (action != "list" or not function or not rule or addr or review_id):
        raise IDAError("include_batch_group requires list with a function and rule, without addr or review_id")
    if action in ("list", "audit_ids", "audit_repeats", "audit_literals", "audit_refs", "audit_related"):
        records, indexes = _records(indexed=True)
        limit = 500 if action in ("audit_refs", "audit_related") else 100
        if type(offset) is not int or type(count) is not int or offset < 0 or not 1 <= count <= limit:
            raise IDAError(f"Expected offset >= 0 and count in 1..{limit}")
        if action in ("audit_refs", "audit_related"):
            if addr or review_id or (rule and not function):
                raise IDAError(f"{action} accepts function with optional rule. Omit addr and review_id.")
            if function:
                entry = hex(parse_address(function))
                keys = _review_scope_keys(records, indexes, entry, rule)
                selected = {key: records[key] for key in keys}
                return _audit_refs(selected, offset, count, compact=compact, details=True, related=action == "audit_related")
            return _audit_refs(records, offset, count, compact=compact, related=action == "audit_related",
                               details=audit_details, across_functions=audit_details)
        if action in ("audit_repeats", "audit_literals"):
            pairs = _review_audit(records, indexes, repeats=True, literals=action == "audit_literals")
            page = [dict(review_id=k, same_scope_id=v) for k, v in pairs[offset:offset+count]]
            return dict(checked=len(records), candidates=len(pairs), pairs=page,
                        next_offset=offset+count if offset+count < len(pairs) else None)
        if action == "audit_ids":
            conflicts = _review_audit(records, indexes)
            page = [dict(review_id=k, expected_id=v) for k, v in conflicts[offset:offset+count]]
            return dict(checked=len(records), mismatches=len(conflicts), conflicts=page,
                        next_offset=offset+count if offset+count < len(conflicts) else None)
        # Keep one ordered index per exact blob. Avoid a full sort for
        # individual IDs and narrow queries, including after a batch write.
        if review_id:
            keys = [review_id] if review_id in records else []
        elif not (function or addr or rule):
            keys = indexes.get("ordered_ids")
            if keys is None:
                keys = indexes["ordered_ids"] = sorted(records)
        else:
            keys = records.keys()
        if function and rule and not addr and not review_id:
            entry = hex(parse_address(function))
            keys = _review_scope_keys(records, indexes, entry, rule)
        elif function or addr or rule:
            entry = hex(parse_address(function)) if function else None
            site = hex(parse_address(addr)) if addr else None
            def matches(row):
                return ((entry is None or row.get("function") == entry)
                        and (site is None or row.get("ea") == site)
                        and (not rule or row.get("rule") == rule))
            keys = sorted(k for k in keys if matches(records[k]["finding"]))
        columns = ["review_id", "finding", "note", "rules_version", "legacy", "related_addrs"]
        rows = []
        for key in keys[offset:offset+count]:
            record = records[key]
            row = [key, copy.deepcopy(record["finding"]), record["note"], record.get("rules_version"),
                   "components" not in record, [hex(a) for a in record["related"]]]
            rows.append(row if compact else dict(zip(columns, row)))
        result = {"reviews": rows, "total": len(keys), "next_offset": offset+count if offset+count < len(keys) else None}
        if compact:
            result["review_columns"] = columns
        if include_batch_group and rows:
            digest = _review_page_digest(records, keys[offset:offset+count])
            result["batch_group"] = dict(function=entry, rule=rule, review_page=[offset, len(rows), digest])
        return result
    records = _records()
    if action == "reconfirm":
        return _reconfirm([review_id], records, use_cache=use_cache)[0]
    if action == "forget":
        if review_id not in records:
            raise IDAError("Unknown review ID")
        del records[review_id]
        _save_batch(records, replaced=set())
        return {"forgotten": review_id}
    if action != "record":
        raise IDAError("Expected record, list, audit_ids, audit_repeats, audit_literals, audit_refs, audit_related, reconfirm or forget")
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


def _global_matches(candidates, site, indexes, target):
    key = ("by_global", site)
    if key not in indexes:
        targets = {}
        for row in candidates:
            targets.setdefault(row.get("global_ea"), []).append(row)
        indexes[key] = targets
    return indexes[key].get(target, ())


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
                preferred = _global_matches(candidates, site, indexes, global_target)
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
    if site is not None and len(matches) >= 8:
        # Reconfirming shared evidence must still distinguish global targets.
        # Build once per exact subject/evidence selection, including collisions.
        lookup = ("saved_scope", site, item.get("subject") or None, item.get("evidence") or None)
        if lookup not in indexes:
            by_scope = {}
            for row in matches:
                by_scope.setdefault(_scope(row), []).append(row)
            indexes[lookup] = by_scope
        exact = indexes[lookup].get(scope, [])
    else:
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


def _record_many(items, records, *, persist=True, verify_only=False, use_cache=False, partial=False, reconfirm_ids=None, single_function=False, exact_entries=False, expected_ids=None, summary_only=False, compact_success=False, progress=None, extend_related_addrs=None, component_changes=None, timing=None):
    from .api_decomp_scan import (Inspection, RULES, DATA_AUDIT, _code_spans, _global_row,
                                  _unnamed_global, _data_audit_rows, _hidden_rows)

    grouped, prepared, cache = {}, [], {"batch_owners": {}, "batch_ranges": {}}
    missing = set()
    functions, mapped = {}, set()
    scanned, global_targets, failed_scans = {}, {}, {}
    required_entry = None
    expected_ids = dict(expected_ids or {})
    resolved = {}
    last_links = last_related = None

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

    additions, extended = set(), {}
    per_item = None
    if isinstance(extend_related_addrs, dict):
        per_item = [set() for _ in items]
        for value, positions in extend_related_addrs.items():
            if (not isinstance(positions, list) or not 1 <= len(positions) <= len(items)
                    or any(type(i) is not int or not 0 <= i < len(items) for i in positions)
                    or len(set(positions)) != len(positions)):
                raise IDAError("Expected distinct zero-based reconfirm indices per address")
            target = address(value, positions[0], "related")
            validate_links([target], positions[0])
            for i in positions:
                per_item[i].add(target)
        if not all(per_item):
            raise IDAError("Address map must cover every reconfirm ID")
    elif extend_related_addrs is not None:
        additions = {address(a, 0, "related") for a in extend_related_addrs}
        validate_links(additions, 0)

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
                if hasattr(ida_funcs, "get_func_start"):
                    start = ida_funcs.get_func_start(target)
                    functions[target] = None if start == idc.BADADDR else start
                else:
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
        if links and links is last_links:
            related = last_related.copy()
        else:
            related = sorted({address(a, i, "related") for a in links or ()})
            validate_links(related, i)
            if links:
                last_links, last_related = links, related
        prepared.append((entry, ea, rule, item, note.strip(), related, bucket))

    # Compute this across the entire batch before processing related functions.
    # Only name signatures consume the second pass over ctree object bindings.
    if timing is not None:
        cache["timed_decompile"] = timing
    cache["name_entries"] = {entry for entry, rules in grouped.items()
                             if rules & {"local_name", "argument_name"}}
    if progress:
        cache["review_progress"] = progress
    for pos, (entry, rules) in enumerate(grouped.items()):
        if progress:
            progress(entry, phase="review_inspect", completed=0, total=len(prepared),
                     function_index=pos, function_count=len(grouped))
        scan = Inspection(ida_funcs.get_func(entry), rules, rules)
        if timing is not None:
            scan.timed_decompile = timing
        failure = scan.inspect(use_cache=use_cache)
        if failure is not None:
            # Even metadata findings in a mixed scan require a complete
            # function fingerprint. Only a failure finding expects no ctree.
            failed_scans[entry] = str(failure)[:240] or "No ctree returned"
            if not partial and rules - {"decompile_failed"}:
                raise IDAError(f"Decompilation failed at {entry:#x}: {failed_scans[entry]}. Nothing saved.")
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
    if (persist or verify_only) and len(grouped)>1:
        for entry in grouped:
            if entry not in failed_scans and ("cf",entry) not in cache and not idc.get_type(entry):
                if progress:
                    progress(entry, phase="review_prototype", function_index=None)
                try:
                    (timing or hx.decompile)(entry)
                except hx.DecompilationFailure:
                    pass

    # A failed inspection must not be retried implicitly while hashing
    # another row. Limit this failure map to the current request.
    cache["failed_ctrees"] = failed_scans.copy()
    if verify_only:
        cache["verify_only"] = True
        if len(grouped) > 1:
            cache["batch_layouts"] = {}
    if len(prepared) > 1:
        cache["batch_components"] = {}
    result, seen = [], set()
    replaced = set()
    indexes = {}
    standalone = {}
    # Inspections are complete. Keep one lvar vector per inspected ctree
    # only until this batch finishes, including stale-match diagnostics.
    variables = {}

    def local_key(entry, row):
        key = ("local_key", entry, row["subject"])
        if key not in indexes:
            from .utils import local_id
            if entry not in variables:
                variables[entry] = cache["cf", entry].get_lvars()
            indexes[key] = local_id(entry, variables[entry][int(row["subject"].split()[1])])
        return indexes[key]

    def locals_at_site(site, candidates, wanted, selector=None):
        lookup = ("by_local", site, selector)
        if lookup not in indexes:
            by_local = {}
            for row in candidates:
                by_local.setdefault(local_key(site[0], row), []).append(row)
            indexes[lookup] = by_local
        return indexes[lookup].get(wanted, ())

    def checked_components(row, related, index):
        parts = _components(row, related, cache)
        failures = cache["failed_ctrees"]
        if failures:
            owner = _failed_owner(row, related, cache)
            if owner is not None:
                if not partial:
                    raise IDAError(f"Decompilation failed at {owner:#x}: {failures[owner]}. Nothing saved.")
                skipped = dict(index=index, status="decompile_failed")
                if not summary_only:
                    skipped.update(ea=row["ea"], rule=row["rule"], function=row.get("function"),
                                   failed_function=hex(owner), error=failures[owner])
                result.append(skipped)
                return None
        return parts

    for i, (entry, ea, rule, item, note, related, bucket) in enumerate(prepared):
        if progress:
            cache["review_index"] = i
            if i % 32 == 0 or entry != prepared[i - 1][0]:
                progress(ea, phase="review_match", completed=i, total=len(prepared), function_index=None)
        if entry in failed_scans and rule != "decompile_failed":
            skipped = dict(index=i, status="decompile_failed")
            if not summary_only:
                skipped.update(ea=hex(ea), rule=rule, function=hex(entry), error=failed_scans[entry])
            result.append(skipped)
            continue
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
            if len(matches) >= 8 and i not in expected_ids and not reconfirm_ids:
                # A shared evidence string can still select hundreds of rows.
                # Never reuse a broader site index for a filtered selection.
                selector = None if matches is candidates else (
                    item.get("subject") or None, item.get("evidence") or None, exact_entries)
                matches = locals_at_site(site, matches, item["local_id"], selector)
            else:
                matches = [r for r in matches if local_key(entry, r) == item["local_id"]]
        if i in global_targets and matches:
            if matches is candidates and len(matches) >= 8:
                matches = _global_matches(candidates, site, indexes, global_targets[i])
            else:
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
        if verify_only:
            # No migration, refresh, writes or automatic acceptance of a changed
            # local view. The caller selected only existing IDs or guarded pages.
            old = records[key]
            if old["finding"] != row or old["related"] != related or old["note"] != note:
                result.append(dict(index=i, status="changed_record"))
                continue
            current = checked_components(row, related, i)
            if current is None:
                continue
            if old.get("components") != current:
                if component_changes is not None:
                    # Reuse the fresh comparison, without another ctree or IDB read.
                    prior = old.get("components")
                    if not isinstance(prior, dict):
                        component_changes.setdefault("legacy", []).append(i)
                    else:
                        for part in prior.keys() | current.keys():
                            if part not in prior or part not in current or prior[part] != current[part]:
                                component_changes.setdefault(part, []).append(i)
                result.append(dict(index=i, status="changed_components"))
                continue
            if old.get("name_signature") != _name_signature(row, current, cache):
                result.append(dict(index=i, status="changed_bindings"))
                continue
        elif persist:
            if reconfirm_ids and reconfirm_ids[i] != key:
                if key in records:
                    raise IDAError(f"Item {i} already has a newer review. Inspect it before reconfirming.")
            previous = records.get(key)
            if previous is not None and previous["finding"] != row and _key(previous["finding"]) != key:
                raise IDAError(f"Item {i}: saved review ID no longer matches its finding. Inspect before replacing.")
            # A note-only edit must not silently narrow the evidence fingerprint.
            # Resolve inherited links only after matching the exact current finding.
            if previous is not None and item.get("related_addrs") is None:
                related = _saved_links(previous)
                validate_links(related, i)
            if per_item is not None:
                additions = per_item[i]
            if additions:
                # The caller supplies only IDs. Never refresh stale evidence
                # implicitly while adding a new dependency to those IDs.
                if (previous is None or previous["finding"] != row or previous["related"] != related
                        or previous["note"] != note):
                    raise IDAError(f"Item {i}: saved record changed. Nothing saved.")
                original = checked_components(row, related, i)
                if (previous.get("components") != original or
                        previous.get("name_signature") != _name_signature(row, original, cache)):
                    raise IDAError(f"Item {i}: saved dependencies changed. Nothing saved.")
                related = sorted(additions.union(related))
            current = (original if additions and previous["related"] == related
                       else checked_components(row, related, i))
            if current is None:
                seen.discard(key)
                continue
            if reconfirm_ids and reconfirm_ids[i] != key:
                records.pop(reconfirm_ids[i])
            from .rpc import MCP_SERVER
            candidate = {"finding": row, "note": note, "related": related,
                         "components": current, "rules_version": MCP_SERVER.version}
            signature = _name_signature(row, candidate["components"], cache)
            if signature:
                candidate["name_signature"] = signature
            if ("diagnostic", entry) in cache:
                candidate["diagnostic"] = cache["diagnostic", entry]
            # Compare only after rebuilding every fingerprint and diagnostic.
            # Keep verified record identities so mixed retries can reuse whole
            # blocks even when an earlier row changed.
            if additions and previous["related"] == related:
                candidate = previous
            if previous != candidate:
                if additions:
                    extended[key] = candidate
                else:
                    records[key] = candidate
                replaced.add(key)
        # Compact only after validating and fingerprinting the complete record.
        if summary_only or compact_success:
            result.append({"review_id": key})
        else:
            result.append(dict(review_id=key, finding=row, note=note, related_addrs=[hex(a) for a in related]))
    if extended:
        records.update(extended)
    if persist and not verify_only and seen and (replaced or not ida_netnode.netnode(_NODE).altval(0)):
        if progress:
            progress(phase="review_save", completed=len(result), total=len(prepared))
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
    for index, key in enumerate(ids):
        if not isinstance(key, str) or key not in records:
            raise IDAError(f"Unknown review ID at reconfirm[{index}] (item {len(items)})")
        old = records[key]
        if _key(old["finding"]) != key:
            raise IDAError(f"Saved review ID no longer matches its finding at reconfirm[{index}] (item {len(items)})")
        if fresh is not None:
            expected[len(items)] = key
        items.append(dict(old["finding"], note=old["note"], related_addrs=_saved_links(old)))
    if fresh is not None:
        return _record_many(items, records, expected_ids=expected, **options)
    return _record_many(items, records, reconfirm_ids=ids, **options)


def _expand_groups(groups, records, expected_ids, *, page_indexes=None):
    if not isinstance(groups, list) or not 1 <= len(groups) <= 100:
        raise IDAError("Expected 1..100 review groups")
    items = []
    used_ids = set()
    # Resolve each spelling once per request. Never retain IDB addresses across calls.
    entries = {}

    def entry_address(value, index):
        if type(value) not in (int, str) or (isinstance(value, str) and not value.strip()):
            raise IDAError(f"Group {index} requires a function entry")
        if value not in entries:
            entries[value] = parse_address(value)
        return entries[value]

    if page_indexes is None:
        page_indexes = {}
    for index, group in enumerate(groups):
        if isinstance(group, dict) and set(group) == {"function", "rule", "review_page"}:
            page = group["review_page"]
            if (not isinstance(page, list) or len(page) != 3 or type(page[0]) is not int or page[0] < 0
                    or type(page[1]) is not int or not 1 <= page[1] <= 100
                    or not isinstance(page[2], str) or not re.fullmatch("[0-9a-f]{64}", page[2])
                    or not isinstance(group["rule"], str) or not group["rule"]):
                raise IDAError(f"Group {index} requires review_page [offset, count, digest]")
            start, size, expected = page
            addr = hex(entry_address(group["function"], index))
            keys = _review_scope_keys(records, page_indexes, addr, group["rule"])
            selected = keys[start:start+size]
            if len(selected) != size or _review_page_digest(records, selected) != expected:
                raise IDAError(f"Group {index} saved review page changed. List it again before confirming.")
            group = dict(function=group["function"], rule=group["rule"], review_ids=selected)
        if isinstance(group, dict) and set(group) == {"function", "rule", "review_ids"}:
            ids = group["review_ids"]
            if not isinstance(ids, list) or not ids or len(items) + len(ids) > 500:
                raise IDAError("Expected nonempty groups with at most 500 total rows")
            entry = entry_address(group["function"], index)
            for offset, rid in enumerate(ids):
                if not isinstance(rid, str) or rid not in records or rid in used_ids:
                    reason = "duplicate" if isinstance(rid, str) and rid in used_ids else "unknown"
                    raise IDAError(f"Group {index} review_ids[{offset}] (item {len(items)}) has {reason} review ID")
                saved = records[rid]
                row = saved["finding"]
                if (row.get("rule") != group["rule"]
                        or entry_address(row.get("function"), index) != entry or not row.get("evidence")
                        or _key(row) != rid):
                    raise IDAError(f"Group {index} review_ids[{offset}] (item {len(items)}) does not match the saved finding")
                used_ids.add(rid)
                expected_ids[len(items)] = rid
                items.append(dict(row, note=saved["note"],
                                  related_addrs=_saved_links(saved)))
            continue
        keys = set(group) - {"note_prefix", "evidence_wrap"} if isinstance(group, dict) else set()
        if keys not in ({"function", "rule", "rows"}, {"site", "rule", "rows"},
                        {"function", "rule", "match", "rows"}):
            raise IDAError(f"Group {index} requires rule, rows, either function or site, and optionally note_prefix")
        left = right = ""
        if "evidence_wrap" in group:
            wrap = group["evidence_wrap"]
            if (keys != {"function", "rule", "rows"} or not isinstance(wrap, list)
                    or len(wrap) != 2 or not all(isinstance(s, str) and len(s) <= 1024 for s in wrap)
                    or not any(wrap)):
                raise IDAError(f"Group {index} evidence_wrap requires [prefix, suffix] on ordinary function rows")
            left, right = wrap
        prefix = group.get("note_prefix", "")
        if not isinstance(prefix, str) or len(prefix) > 1024 or (prefix and not prefix.strip()):
            raise IDAError(f"Group {index} note_prefix must be text of at most 1024 characters")
        rows = group["rows"]
        if not isinstance(rows, list) or not rows or len(items) + len(rows) > 500:
            raise IDAError("Expected nonempty groups with at most 500 total rows")
        # Decode shared selectors once. Do not copy the shared columns into
        # a synthetic list for each row before building the validated item.
        shared_site = "site" in keys
        shared_match = "match" in keys
        if shared_site:
            site = group["site"]
            if not isinstance(site, list) or len(site) != 3:
                raise IDAError(f"Group {index} site requires [ea, subject, evidence]")
            ea, subject, evidence = site
        elif shared_match:
            match = group["match"]
            if not isinstance(match, list) or len(match) != 2:
                raise IDAError(f"Group {index} match requires [subject, evidence]")
            subject, evidence = match
        if shared_site or shared_match:
            if not isinstance(subject, str) or not isinstance(evidence, str) or not evidence.strip():
                raise IDAError(f"Group {index} requires a text subject and nonempty evidence")
            width = 2
            shape = "function, note" if shared_site else "ea, note"
        else:
            width = 4
            shape = "ea, subject, evidence, note"
        function = group.get("function")
        rule = group["rule"]
        for row in rows:
            if (not isinstance(row, list) or len(row) not in (width, width + 1)
                    or (len(row) > width and not isinstance(row[width], list))):
                raise IDAError(f"Item {len(items)} requires [{shape}, optional related_addrs]")
            if shared_site:
                function = row[0]
            elif shared_match:
                ea = row[0]
            else:
                ea, subject, evidence = row[0], row[1], row[2]
                if not isinstance(subject, str) or not isinstance(evidence, str) or not evidence.strip():
                    raise IDAError(f"Item {len(items)} requires a text subject and nonempty evidence")
                if left or right:
                    evidence = left + evidence + right
            if function in (None, ""):
                raise IDAError(f"Item {len(items)} requires an explicit function entry")
            note = row[width - 1]
            if not isinstance(note, str) or not note.strip():
                raise IDAError(f"Item {len(items)} requires a nonempty individual note")
            items.append({"function": function, "rule": rule, "ea": ea,
                          "subject": subject, "evidence": evidence, "note": prefix + note,
                          "related_addrs": row[width] if len(row) > width else None})
    return items


def _share_review_links(rows, links, saved=None):
    if links is None:
        return rows
    if not isinstance(links, list) or not links:
        raise IDAError("shared_related_addrs requires a nonempty address list")
    result = []
    applied = False
    for i, row in enumerate(rows):
        if saved and i in saved:
            result.append(row)
            continue
        if not isinstance(row, dict) or row.get("related_addrs") is not None:
            raise IDAError(f"Item {i} requires an object without individual related_addrs")
        result.append(dict(row, related_addrs=links))
        applied = True
    if not applied:
        raise IDAError("shared_related_addrs requires at least one fresh review")
    return result


def _verification_chunks(entries):
    ranges = set()
    for entry in sorted(entries):
        if hasattr(ida_funcs, "get_func_start"):
            start = ida_funcs.get_func_start(entry)
        else:
            func = ida_funcs.get_func(entry)
            start = func.start_ea if func else None
        if start != entry or entry == idc.BADADDR:
            raise IDAError(f"Expected a function entry for include_chunks at {entry:#x}")
        chunks = sorted(idautils.Chunks(entry))
        if not any(a == entry and b > a for a, b in chunks):
            raise IDAError(f"Missing function chunks at {entry:#x}")
        ranges.update(chunks)
    # Half-open intervals, including scattered and shared tails. An address
    # falls inside the union iff it follows an odd number of boundaries.
    boundaries = []
    for a, b in sorted(ranges):
        if b <= a:
            raise IDAError("Invalid function chunk")
        if boundaries and a <= boundaries[-1]:
            boundaries[-1] = max(b, boundaries[-1])
        else:
            boundaries.extend((a, b))
    return tuple(boundaries)


def _verification_items(addresses):
    # Keep adjacent data items separate in the cursor. A resized item must
    # invalidate a continuation even when the covered byte union is equal.
    items = set()
    for ea in sorted(addresses):
        head = ida_bytes.get_item_head(ea)
        if head == idc.BADADDR or not ida_bytes.is_data(ida_bytes.get_flags(head)):
            raise IDAError(f"Expected a defined data item for include_items at {ea:#x}")
        end = head + ida_bytes.get_item_size(head)
        if not head <= ea < end <= idc.BADADDR:
            raise IDAError(f"Invalid data extent at {ea:#x}")
        items.add((head, end))
    return tuple(bound for pair in sorted(items) for bound in pair)


def _verification_referrers(bounds):
    """Snapshot direct data xrefs, including item interiors and shared tails."""
    owners = {}
    links = []
    for head, end in zip(bounds[::2], bounds[1::2]):
        target = head
        while target != idc.BADADDR:
            for source in sorted(set(idautils.DataRefsTo(target))):
                if source not in owners:
                    owners[source] = tuple(sorted(set(iter_function_entries(source))))
                links.append((target, source, owners[source]))
            target = ida_bytes.next_that(target, end, ida_bytes.has_xref)
    return tuple(links)


def _failure_runs(indices):
    """Keep isolated page indices as integers and encode contiguous runs."""
    result = {}
    for reason, offsets in indices.items():
        runs = result[reason] = []
        first = last = None
        for offset in sorted(offsets):
            if first is None:
                first = offset
            elif offset != last + 1:
                runs.append(first if first == last else [first, last - first + 1])
                first = offset
            last = offset
        if first is not None:
            runs.append(first if first == last else [first, last - first + 1])
    return result


def _component_report(changes, limit):
    # Shared changes first, with deterministic tie breaking across processes.
    sample = sorted(changes, key=lambda k: (-len(changes[k]), k))[:limit]
    return dict(component_total=len(changes),
                component_runs=_failure_runs({k: changes[k] for k in sample}))


def _brief_verified(count, page_info):
    result = dict(verified=count, next_offset=page_info["next_offset"])
    if "timing" in page_info:
        result["timing"] = page_info["timing"]
    if page_info["offset"] == 0:
        result.update(digest=page_info["digest"], records_total=page_info["records_total"])
    return result


def _verification_plan(selected, records, page_info, brief):
    """Describe the page without claiming that any stored evidence is current."""
    owners, rules = {}, {}
    standalone = 0
    for key in selected:
        finding = records[key]["finding"]
        owner = finding.get("function")
        if owner:
            owners[owner] = owners.get(owner, 0) + 1
        else:
            standalone += 1
        rule = finding["rule"]
        rules[rule] = rules.get(rule, 0) + 1
    result = dict(page_info, plan_only=True, selected=len(selected), by_rule=rules,
                  functions=len(owners), standalone=standalone)
    if not brief:
        result["by_function"] = owners
    return result


def _verification_page(page, records, indexes):
    if not isinstance(page, dict) or set(page) - {"offset", "count", "digest", "touching", "include_chunks", "include_items", "include_targets", "include_referrers", "keep_functions", "compact_failures", "component_limit", "brief", "isolate_bytes", "blob_digest", "timing", "plan_only"}:
        raise IDAError("verify_page accepts only offset, count, digest, touching, include_items, include_targets, include_referrers, include_chunks, keep_functions, compact_failures, component_limit, brief, isolate_bytes, blob_digest, timing and plan_only")
    if type(page.get("plan_only", False)) is not bool:
        raise IDAError("plan_only must be a boolean")
    if type(page.get("timing", False)) is not bool:
        raise IDAError("timing must be a boolean")
    if type(page.get("blob_digest", False)) is not bool:
        raise IDAError("blob_digest must be a boolean")
    isolate = page.get("isolate_bytes", 0)
    if type(isolate) is not int or not 0 <= isolate < 1 << 64:
        raise IDAError("isolate_bytes must be a nonnegative 64-bit integer")
    if type(page.get("brief", False)) is not bool:
        raise IDAError("brief must be a boolean")
    limit = page.get("component_limit", 0)
    if type(limit) is not int or not 0 <= limit <= 100:
        raise IDAError("component_limit must be an integer in 0..100")
    if type(page.get("compact_failures", False)) is not bool:
        raise IDAError("compact_failures must be a boolean")
    keep = page.get("keep_functions", False)
    if type(keep) is not bool:
        raise IDAError("keep_functions must be a boolean")
    expand = page.get("include_chunks", False)
    if type(expand) is not bool or (expand and "touching" not in page):
        raise IDAError("include_chunks requires touching with function entries and a boolean flag")
    items = page.get("include_items", False)
    if type(items) is not bool or (items and ("touching" not in page or expand)):
        raise IDAError("include_items requires touching with data addresses and excludes include_chunks")
    follow = page.get("include_targets", False)
    if type(follow) is not bool or (follow and not items):
        raise IDAError("include_targets requires include_items and a boolean flag")
    incoming = page.get("include_referrers", False)
    if type(incoming) is not bool or (incoming and not items):
        raise IDAError("include_referrers requires include_items and a boolean flag")
    scope = page.get("touching")
    if "touching" in page:
        values = scope if isinstance(scope, list) else [scope]
        if not 1 <= len(values) <= 100:
            raise IDAError("Expected 1..100 touching entries")
        addresses = []
        for value in values:
            count, stride = 1, 1
            if items and isinstance(value, list):
                if len(value) != 3:
                    raise IDAError("Expected [first, count, byte_stride] for data items")
                value, count, stride = value
                if (type(count) is not int or not 1 <= count <= 500
                        or type(stride) is not int or not 1 <= stride < 1 << 64):
                    raise IDAError("Expected count 1..500 and positive byte_stride")
            if not isinstance(value, str) or not re.fullmatch(r"0[xX][0-9a-fA-F]{1,16}", value):
                raise IDAError("Expected hexadecimal touching addresses with 0x prefix")
            first = int(value, 16)
            if len(addresses) + count > 500 or first + (count - 1) * stride >= 1 << 64:
                raise IDAError("Expected at most 500 expanded addresses within 64 bits")
            addresses.extend(first + i * stride for i in range(count))
        scope = frozenset(addresses)
    start, size, expected = page.get("offset", 0), page.get("count", 500), page.get("digest")
    if type(start) is not int or type(size) is not int or not 0 <= start <= len(records) or not 1 <= size <= 500:
        raise IDAError("Expected verify_page offset within saved decisions and count in 1..500")
    if (start or "digest" in page) and (not isinstance(expected, str) or not re.fullmatch("[0-9a-f]{64}", expected)):
        raise IDAError("Pass the previous verify_page digest to continue")
    if "verification_order" not in indexes:
        # Keep a function's decisions together. Only the exact immutable review
        # blob can reuse the index. Every call rechecks the selected ctrees.
        keys = sorted(records, key=lambda k: (records[k]["finding"].get("function") or "", k))
        indexes["verification_order"] = keys
    keys = indexes["verification_order"]
    # A merged legacy store has no single authoritative blob. Retain the
    # canonical digest for it, including all records from both stores.
    blob = indexes.get("review_blob") if page.get("blob_digest") else None
    if isinstance(blob, bytes):
        if "verification_blob_digest" not in indexes:
            h = hashlib.sha256(b"review-page-blob-v1\0")
            h.update(blob)
            indexes["verification_blob_digest"] = h.hexdigest()
        digest = indexes["verification_blob_digest"]
    else:
        if "verification_digest" not in indexes:
            indexes["verification_digest"] = _review_page_digest(records, keys)
        digest = indexes["verification_digest"]
    if scope is not None:
        # Keep one filtered view per immutable blob, never a cache of live checks.
        from bisect import bisect_left
        bounds = _verification_items(scope) if items else _verification_chunks(scope) if expand else ()
        expand = expand or items
        # Read live edges before consulting the cached selection. Preserve
        # source ownership in the cursor even if the target union is unchanged.
        edges = None
        if follow:
            edges = tuple((head, tuple(sorted(set(idautils.DataRefsFrom(head)))))
                          for head in bounds[::2])
        links = _verification_referrers(bounds) if incoming else None
        view = (scope, bounds, edges, links)
        cached = indexes.get("verification_scope")
        if cached is None or cached[0] != view:
            # Index only saved addresses. Positions preserve verification order
            # when several live ranges and links select the same review.
            if "verification_addresses" not in indexes:
                by_address = {}
                for pos, key in enumerate(keys):
                    record = records[key]
                    finding = record["finding"]
                    saved = set(_saved_links(record))
                    saved.update(int(finding[field], 16) for field in
                                 ("function", "ea", "global_ea") if finding.get(field))
                    for ea in saved:
                        by_address.setdefault(ea, []).append(pos)
                indexes["verification_addresses"] = by_address, sorted(by_address)
            by_address, ordered = indexes["verification_addresses"]
            positions = set()
            if expand:
                for lo, hi in zip(bounds[::2], bounds[1::2]):
                    for ea in ordered[bisect_left(ordered, lo):bisect_left(ordered, hi)]:
                        positions.update(by_address[ea])
            else:
                for ea in scope:
                    positions.update(by_address.get(ea, ()))
            if follow:
                for _, refs in edges:
                    for ea in refs:
                        positions.update(by_address.get(ea, ()))
            if incoming:
                for _, source, owners in links:
                    positions.update(by_address.get(source, ()))
                    for entry in owners:
                        positions.update(by_address.get(entry, ()))
            selected = [keys[pos] for pos in sorted(positions)]
            cached = indexes["verification_scope"] = view, selected
        keys = cached[1]
        # Canonicalize duplicates and order while preserving single-address cursors.
        addresses = ",".join(hex(ea) for ea in sorted(scope))
        if expand:
            addresses += (":items:" if items else ":chunks:") + ",".join(map(hex, bounds))
        if follow:
            addresses += ":targets:" + hashlib.sha256(repr(edges).encode("ascii")).hexdigest()
        if incoming:
            addresses += ":referrers:" + hashlib.sha256(repr(links).encode("ascii")).hexdigest()
        digest = hashlib.sha256(f"{digest}:{addresses}".encode()).hexdigest()
    if expected is not None and digest != expected:
        raise IDAError("Saved decisions or selection changed. Restart verify_page at offset zero without digest.")
    if start > len(keys):
        raise IDAError("Expected offset within matching saved decisions")
    end = min(start + size, len(keys))
    # Auto pages keep functions together unless the group itself exceeds
    # the cap. Explicit counts retain 75% fill unless keep_functions is set.
    if end < len(keys):
        function = records[keys[end]]["finding"].get("function")
        boundary = end
        minimum = end - size // 4 if "count" in page and not keep else start
        while function and boundary > minimum and records[keys[boundary - 1]]["finding"].get("function") == function:
            boundary -= 1
        if function and boundary > start and records[keys[boundary - 1]]["finding"].get("function") != function:
            end = boundary
    if isolate:
        # Page boundaries are hints only. Never filter decisions, trust old
        # extents or change the digest when retrying with a different limit.
        previous = None
        isolated = False
        for pos in range(start, end):
            owner = records[keys[pos]]["finding"].get("function")
            if owner == previous:
                continue
            if isolated:
                end = pos
                break
            previous = owner
            if owner:
                extent = sum(b - a for a, b in idautils.Chunks(int(owner, 16)))
                if extent >= isolate:
                    if pos > start:
                        end = pos
                        break
                    isolated = True
    selected = keys[start:end]
    return selected, dict(offset=start, records_total=len(keys), digest=digest,
                          next_offset=end if end < len(keys) else None)


@tool
@idasync
def review_batch(items: Annotated[list[dict] | None, {"minItems": 1, "maxItems": 100}, "1..100 current decomp_scan findings, each with a nonempty note. Accepts ea or addr, rule, function, subject, evidence and related_addrs."] = None,
                 reconfirm: Annotated[list[str] | None, {"minItems": 1, "maxItems": 500}, "Revalidate 1..500 IDs with saved notes. With items, 100 rows total and exact ID matches."] = None,
                 partial: Annotated[bool, "Skip stale, ambiguous, duplicate or uninspectable findings and save valid rows. Default is atomic."] = False,
                 verbose: Annotated[bool, "Include full findings and notes instead of compact per-item outcomes"] = False,
                 timeout_sec: Annotated[int, "Execution budget in seconds (1..900). Increase for large functions."] = 120,
                 use_cache: Annotated[bool, "Allow cached ctrees. Leave off after edits."] = False,
                 function_items: Annotated[list[dict] | None, {"minItems": 1, "maxItems": 500}, "1..500 findings for one explicit function entry. Same fields as items. Mutually exclusive with items and reconfirm."] = None,
                 failures_only: Annotated[bool, "Return totals and only skipped rows with original indexes. Omits successful review IDs. Incompatible with verbose."] = False,
                 forget: Annotated[list[str] | None, {"minItems": 1, "maxItems": 500}, "Remove 1..500 distinct saved review IDs in a single write. Use alone. An unknown ID aborts the request."] = None,
                 groups: Annotated[list[dict] | None, {"minItems": 1, "maxItems": 100}, "Use alone for 1..100 groups. {function,rule,rows} takes [ea,subject,evidence,note] rows. Only this form allows evidence_wrap:[prefix,suffix] (up to 1024 chars each) to match prefix + nonblank evidence + suffix literally. For repeated evidence use {function,rule,match:[subject,evidence],rows} with [ea,note] rows. For identical findings across functions use {site:[ea,subject,evidence],rule,rows} with [function,note] rows. Each row may append related_addrs. Exact entries, empty subject if absent. Optional group note_prefix (1..1024 chars) precedes each required note literally. Mix in {function,rule,review_ids} to recheck exact saved findings with their original notes and links. Or pass batch_group from review_finding list to recheck one exact page. Changed pages abort the batch. No note_prefix on IDs or pages. 500 rows total, flat indexes."] = None,
                 summary_only: Annotated[bool, "Return totals and skipped_indices grouped by reason instead of reviews. No IDs or evidence. Validation is unchanged. Incompatible with verbose and failures_only."] = False,
                 shared_related_addrs: Annotated[list[str] | None, "One nonempty evidence address list for all fresh rows. Replaces their links. No per-row lists. Saved IDs in reconfirm or groups retain their own links."] = None,
                 extend_related_addrs: Annotated[list[str] | dict[str, list[int]] | None, "With reconfirm alone, atomically add 1..100 addresses to all IDs or map addresses to distinct zero-based indices covering all IDs. Verifies and retains prior links and notes."] = None,
                 verify_only: Annotated[bool, "Read-only exact verification of reconfirm IDs or saved groups. Fresh scans only. Returns verified, skipped and skipped_indices without saving. Use review_page groups to check saved notes and links against a previous digest."] = False,
                 verify_page: Annotated[dict | None, "With verify_only, inspect saved decisions in function and ID order. Start with {} for automatic grouping up to 500. plan_only:true counts selected records by rule and function on this page without decompilation or evidence checks. brief:true omits by_function. To verify, repeat the same page and digest without plan_only. Optional touching (0x address or list of 1..100) selects each review once if any address matches its function, site, global or explicit link. Use include_chunks:true for functions with tails or include_items:true for whole data items containing the supplied addresses. With include_items, list entries can also be [first_hex,count,byte_stride], up to 500 expanded addresses. Add include_targets:true to also match current data references from item heads (one hop). With include_items, include_referrers:true adds direct data xref sources anywhere in those items and every owning function entry. Repeat scope with offset=next_offset and digest. Count caps pages at 1..500. Set keep_functions:true with count to allow less than 75% fill to avoid splitting functions. Failures include IDs by default. compact_failures:true replaces IDs and indices with skipped_runs by reason, each a list of zero-based page indices or [first,count] pairs. component_limit (1..100) adds component_total and component_runs for changed_components, most frequent first, same index format. Zero omits details. brief:true on clean pages returns verified and next_offset, plus digest and records_total at offset 0. Keep that digest for all continuations. isolate_bytes>0 pages large owner functions separately by total live chunk size, still capped by count. blob_digest:true hashes exact stored bytes for faster cold cursors (canonical for merged legacy stores). Repeat on every page. timing:true adds elapsed_ms, direct decompile calls, decompile_ms, slowest_ea and slowest_ms."] = None) -> dict:
    """Revalidate by function and save in one write. Use function_items to avoid repeated decompilation across pages of one function. Returns saved count and indexed decisions. partial=true includes current evidence for stale entries unless summary_only=true. Omitted related_addrs retain links, [] clears them. Use forget alone. Invalid requests abort before writing."""
    if extend_related_addrs is not None:
        if (not isinstance(extend_related_addrs, (list, dict)) or not 1 <= len(extend_related_addrs) <= 100
                or any(not isinstance(a, str) or not a.strip() for a in extend_related_addrs)
                or not isinstance(reconfirm, list) or not 1 <= len(reconfirm) <= 500
                or any(x is not None for x in (items, function_items, groups, forget, shared_related_addrs, verify_page))
                or verify_only or partial or use_cache):
            raise IDAError("extend_related_addrs requires 1..100 addresses and only reconfirm IDs with fresh atomic checks")
    if verify_page is not None:
        if (not verify_only or any(x is not None for x in
                (groups, items, reconfirm, function_items, shared_related_addrs, forget))
                or use_cache or partial or verbose or failures_only):
            raise IDAError("Use verify_page with verify_only and no other selection")
        timing = _ReviewTiming() if isinstance(verify_page, dict) and verify_page.get("timing") is True else None
        records, indexes = _records(indexed=True)
        reconfirm, page_info = _verification_page(verify_page, records, indexes)
        if verify_page.get("plan_only"):
            result = _verification_plan(reconfirm, records, page_info, verify_page.get("brief"))
            if timing is not None:
                result["timing"] = timing.report()
            return result
        if verify_page.get("component_limit"):
            component_changes = {}
            if not reconfirm:
                page_info.update(_component_report(component_changes, verify_page["component_limit"]))
        if not reconfirm:
            if timing is not None:
                page_info["timing"] = timing.report()
            if verify_page.get("brief"):
                return _brief_verified(0, page_info)
            if verify_page.get("compact_failures"):
                return dict(verified=0, skipped=0, total=0, skipped_runs={}, **page_info)
            return dict(verified=0, skipped=0, total=0, skipped_indices={}, skipped_ids={}, **page_info)
    if verify_only:
        if ((groups is None) == (reconfirm is None)
                or any(x is not None for x in (items, function_items, forget, shared_related_addrs))
                or use_cache or partial or verbose or failures_only):
            raise IDAError("verify_only requires only reconfirm or saved groups with fresh scans")
        if groups is not None and (not isinstance(groups, list) or any(
                not isinstance(g, dict) or set(g) not in ({"function", "rule", "review_page"},
                                                         {"function", "rule", "review_ids"}) for g in groups)):
            raise IDAError("verify_only groups require review_page or review_ids")
        if reconfirm is not None and (not isinstance(reconfirm, list) or not 1 <= len(reconfirm) <= 500):
            raise IDAError("verify_only requires 1..500 saved IDs")
        summary_only = True
    if groups is not None and any(x is not None for x in (items, function_items, reconfirm, forget)):
        raise IDAError("Provide groups alone")
    if forget is not None:
        if any(x is not None for x in (items, function_items, reconfirm, shared_related_addrs)) or partial or verbose or use_cache or failures_only or summary_only:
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
    options = dict(partial=partial, use_cache=use_cache, summary_only=summary_only,
                   compact_success=not verbose, progress=operation_progress)
    if verify_only:
        options.update(verify_only=True, persist=False, partial=True)
    if groups is not None:
        records, indexes = _records(indexed=True)
        expected_ids = {}
        expanded = _expand_groups(groups, records, expected_ids, page_indexes=indexes)
        expanded = _share_review_links(expanded, shared_related_addrs, expected_ids)
        rows = _record_many(expanded, records, exact_entries=True, expected_ids=expected_ids, **options)
    elif function_items is not None:
        if items is not None or reconfirm is not None or not 1 <= len(function_items) <= 500:
            raise IDAError("Provide 1..500 function_items alone")
        function_items = _share_review_links(function_items, shared_related_addrs)
        rows = _record_many(function_items, _records(), single_function=True, **options)
    elif reconfirm is not None:
        count = len(reconfirm) + len(items or ())
        limit = 500 if items is None else 100
        if not reconfirm or (items is not None and not items) or count > limit:
            raise IDAError(f"Provide nonempty lists of up to {limit} total items and reconfirm IDs (got {count}).")
        if shared_related_addrs is not None:
            items = _share_review_links(items or [], shared_related_addrs)
        source = records if verify_page is not None else _records()
        if verify_page is not None and timing is not None:
            options["timing"] = timing
        if verify_page and verify_page.get("component_limit"):
            options["component_changes"] = component_changes
        if extend_related_addrs is not None:
            options["extend_related_addrs"] = extend_related_addrs
        rows = _reconfirm(reconfirm, source, fresh=[] if verify_only or extend_related_addrs else items, **options)
        if verify_page is not None and timing is not None:
            page_info["timing"] = timing.report()
    else:
        if not items or not 1 <= len(items) <= 100:
            raise IDAError("Expected 1..100 reviews")
        items = _share_review_links(items, shared_related_addrs)
        rows = _record_many(items, _records(), **options)
    if summary_only:
        indices = {}
        for row in rows:
            if "review_id" not in row:
                indices.setdefault(row["status"], []).append(row["index"])
        count = sum(map(len, indices.values()))
        if verify_only:
            if not count and verify_page and verify_page.get("brief") and len(rows) == len(reconfirm):
                return _brief_verified(len(rows), page_info)
            report = dict(verified=len(rows)-count, skipped=count, total=len(rows), skipped_indices=indices)
            if verify_page is not None:
                if verify_page.get("component_limit"):
                    report.update(_component_report(component_changes, verify_page["component_limit"]))
                if verify_page.get("compact_failures"):
                    report.pop("skipped_indices")
                    return dict(report, skipped_runs=_failure_runs(indices), **page_info)
                report.update(page_info, skipped_ids={reason: [reconfirm[i] for i in offsets]
                                                     for reason, offsets in indices.items()})
            return report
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
