"""IMPRINT. Local, opt-in recognition of reviewed functions across IDBs."""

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
import ida_name
import ida_nalt
import ida_ua
import idautils
import idc

from .. import knowledge as kb
from ..identity import read_input_digest
from ..reuse_store import digest
from . import api_recovery, api_workflow, api_similarity, api_bulk, compat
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
    platform = [
        api_similarity._arch(),
        ida_ida.inf_get_procname(),
        ida_ida.inf_is_be(),
        ida_ida.inf_get_filetype(),
        ida_ida.inf_get_cc_id(),
        ida_ida.inf_get_cc_cm(),
        ida_ida.inf_get_cc_size_i(),
        ida_ida.inf_get_cc_size_l(),
    ]
    return source, platform


def _name(ea):
    name = ida_name.get_ea_name(ea)
    return (
        "" if not name or AUTO.fullmatch(name) or ida_bytes.has_dummy_name(ida_bytes.get_flags(ea)) else name
    )


def _evidence(check, ea, platform, retain=True):
    fn = api_recovery._entry(ea)
    ranges = sorted(idautils.Chunks(ea))
    exact, normalized, refs, masks = [], [], [], []
    count = 0
    unsafe = bool(fn.flags & ida_funcs.FUNC_THUNK)
    for index, (start, end) in enumerate(ranges):
        check()
        if end - start > 4 << 20 or not (raw := ida_bytes.get_bytes(start, end - start)):
            raise ValueError(f"Unreadable or oversized chunk at {start:#x}")
        owners = len(list(iter_function_entries(start)))
        frame = [start == ea, end - start, owners]
        unsafe |= owners != 1
        exact.append([frame, raw.hex()])
        masked = bytearray(raw)
        pos = start
        while pos < end:
            check()
            insn = ida_ua.insn_t()
            size = ida_ua.decode_insn(insn, pos)
            if not size or pos + size > end or not ida_bytes.is_code(ida_bytes.get_flags(pos)):
                unsafe = True
                pos += 1
                continue
            count += 1
            targets = [("code", a) for a in idautils.CodeRefsFrom(pos, False)]
            targets += [("data", a) for a in idautils.DataRefsFrom(pos)]
            for kind, target in sorted(set(targets)):
                dest = next(([j, target - a] for j, (a, b) in enumerate(ranges) if a <= target < b), None)
                label = _name(target) if dest is None else ""
                if kind == "data" and dest is None:
                    # Distinguish references with different literal contents.
                    code = ida_bytes.get_flags(target)
                    if ida_bytes.is_strlit(code):
                        value = ida_bytes.get_strlit_contents(target, -1, ida_nalt.get_str_type(target))
                        if value:
                            label = "literal:" + hashlib.sha256(value).hexdigest()
                proof = ""
                if dest is None:
                    if kind == "code":
                        dependency = ida_funcs.get_func(target)
                        dependency_size = (
                            min(256, dependency.end_ea - target)
                            if dependency and dependency.start_ea == target
                            else 0
                        )
                    else:
                        dependency_size = ida_bytes.get_item_size(target)
                    if 0 < dependency_size <= 65536 and (
                        data := ida_bytes.get_bytes(target, dependency_size)
                    ):
                        proof = digest([kind, dependency_size, data.hex()])
                refs.append([index, pos - start, kind, dest, label, hex(target), proof])
                if dest is not None or not platform[0].startswith("x86"):
                    continue
                for op in insn.ops:
                    if op.type == ida_ua.o_void:
                        break
                    off = op.offb
                    if not off or off >= size or idc.get_operand_value(pos, op.n) != target:
                        continue
                    width = 0
                    if op.type == ida_ua.o_near and size - off in (1, 4):
                        # Only mask a proven PC-relative displacement.
                        displacement = int.from_bytes(
                            raw[pos - start + off : pos - start + size], "little", signed=True
                        )
                        if pos + size + displacement == target:
                            width = size - off
                    else:
                        fix = ida_fixup.fixup_data_t()
                        if ida_fixup.get_fixup(fix, pos + off):
                            width = {ida_fixup.FIXUP_OFF32: 4, ida_fixup.FIXUP_OFF64: 8}.get(
                                fix.get_type(), 0
                            )
                            if (
                                off + width > size
                                or int.from_bytes(
                                    raw[pos - start + off : pos - start + off + width], "little"
                                )
                                != target
                            ):
                                width = 0
                    if width:
                        where = pos - start + off
                        masked[where : where + width] = bytes(width)
                        masks.append([index, where, width, kind, op.n, op.type])
                        break
            pos += size
        normalized.append([frame, masked.hex()])
    if not exact:
        raise ValueError("Missing chunks")
    prints = {
        level: kb.fingerprint(level, platform, data, retain)
        for level, data in (("exact", exact), ("normalized", [normalized, masks]))
    }
    return dict(
        prints=prints,
        refs=refs,
        masks=masks,
        unsafe=bool(unsafe or count < 5),
        length=sum(b - a for a, b in ranges),
        instructions=count,
    )


def _scan(check, entries, platform, retain=True):
    rows, errors = {}, []
    for ea in entries:
        check()
        try:
            rows[hex(ea)] = _evidence(check, ea, platform, retain)
        except (CancelledError, IDASyncError):
            raise
        except (ValueError, RuntimeError) as exc:
            errors.append(dict(addr=hex(ea), error=str(exc)))
    return rows, errors


def _rank_features(check, ea, platform, mode, retain):
    import ida_gdl
    import ida_hexrays as hx
    from .transfer_metadata import _shape

    chart = ida_gdl.FlowChart(api_recovery._entry(ea))
    blocks = []
    features = {}
    for block in chart:
        check()
        ops = []
        for site in idautils.Heads(block.start_ea, block.end_ea):
            check()
            if ida_bytes.is_code(ida_bytes.get_flags(site)):
                ops.append(_shape(site))
        blocks.append([block.type, sorted(s.id - block.id for s in block.succs()), ops])
    features["structural"] = blocks
    if mode == "semantic":

        def project(check, cf, plain):
            tree = []
            for item in cf.treeitems:
                check()
                if item.is_expr():
                    expr = item.cexpr
                    tree.append(
                        [item.op, expr.type.get_size(), expr.numval() if item.op == hx.cot_num else None]
                    )
                else:
                    tree.append([item.op])
            return tree

        a = api_bulk.api_pseudocode._read(ea, project)
        b = api_bulk.api_pseudocode._read(ea, project)
        if a != b or "error" in a:
            raise IDAError(f"Unstable semantic evidence at {ea:#x}")
        features["semantic"] = a["projection"]
    prints, grams = {}, {}
    for level, items in features.items():
        prints[level] = kb.fingerprint(level, platform, items, retain)
        sequence = (
            items if level == "semantic" else [x for t, edges, ops in items for x in [[t, edges], *ops]]
        )
        grams[level] = sorted({digest(sequence[i : i + 3])[:16] for i in range(len(sequence))})[:128]
    return prints, grams


def _rank(ea, platform, mode, records, limit=5):
    prints, grams = scan_loop(_rank_features, ea, platform, mode, False)
    scores = []
    for key, record in records.items():
        if record["platform"] != platform or not record.get("grams"):
            continue
        parts = {}
        for level, left in grams.items():
            right = record["grams"].get(level)
            if right:
                common = len(set(left).intersection(right))
                parts[level] = round(2 * common / (len(left) + len(right)), 5)
        if parts and max(parts.values()) > 0:
            scores.append(
                dict(
                    evidence=key,
                    name=record["name"],
                    score=round(sum(parts.values()) / len(parts), 5),
                    overlap=parts,
                    identical=[k for k in parts if prints[k]["key"] == record["prints"][k]["key"]],
                )
            )
    return sorted(scores, key=lambda r: (-r["score"], r["evidence"]))[:limit]


def _page(addrs, offset, count):
    if addrs == [] or addrs == "":
        raise IDAError("Omit addrs to select all entries")
    entries, following = api_workflow._entries(addrs, offset, count)
    if len(set(entries)) != len(entries) or (offset and not entries):
        raise IDAError("Invalid page or duplicate entries")
    return entries, following


def _learning_scope():
    import ida_loader

    path = ida_loader.get_path(ida_loader.PATH_TYPE_IDB)
    source = read_input_digest("sha256")
    if not path or not source:
        raise IDAError("Learning requires a database path and input SHA-256")
    return kb.learning_scope(path, source)


def _notes(ea, cf):
    notes = {}
    for index, (start, end) in enumerate(sorted(idautils.Chunks(ea))):
        for head in idautils.Heads(start, end):
            if ida_bytes.has_cmt(ida_bytes.get_flags(head)):
                comments = [ida_bytes.get_cmt(head, repeat) or "" for repeat in (False, True)]
                if any(comments):
                    notes[f"{index}+{head - start:#x}"] = comments
    if cf.user_cmts:
        for loc, comment in cf.user_cmts.items():
            text = comment.c_str()
            if text:
                notes[f"tree:{loc.ea:#x}:{loc.itp}"] = [text]
    from .utils import local_id

    for v in cf.get_lvars():
        if getattr(v, "cmt", None):
            notes[f"local:{local_id(ea, v)}"] = [v.cmt]
    return notes


def _observation(ea, cf, cache):
    """Snapshot native layouts for review. Never feed these to the transfer importer."""
    import ida_typeinf as ti
    from .transfer_metadata import _layout, _source_inventory, _type_export

    packet, declarations = _source_inventory(ea, OPTIONS, cf)
    roots, header = _type_export((), declarations)
    # IDA emits ordinal markers for dependencies, including nested anonymous
    # unions whose qualified names do not round-trip through the C parser.
    library = ti.get_idati()
    ordinals = {ti.get_type_ordinal(None, name) for name in roots}
    ordinals.update(int(i) for i in re.findall(r"(?m)^/\* ([0-9]{1,9}) \*/\s*$", header))
    observed = {}
    for ordinal in sorted(ordinals):
        if ordinal not in cache:
            t = library.get_numbered_type(ordinal)
            if not t or not t.get_type_name():
                continue
            layout = _hint_layout(t, "source")
            layout.pop("state")
            cache[ordinal] = (t.get_type_name(), dict(shape=_layout(t), layout=layout))
        name, item = cache[ordinal]
        observed[name] = item
    if not roots <= observed.keys():
        raise ValueError("Missing source type layout")
    packet["observed_types"] = observed
    return packet


class LearningPage:
    """Collect annotations from the already inspected second pass. Never authorize a write."""

    def __init__(self):
        self.policy = None
        self.errors = []
        self.rows = []
        self.layouts = {}
        self.size = 0
        try:
            self.scope = _learning_scope()
            policy = kb.learning(self.scope, "ensure")
            if policy:
                self.source, self.platform = _identity()
                self.generation = ida_ida.inf_get_database_change_count()
                self.policy = policy
        except (CancelledError, IDASyncError):
            raise
        except Exception as exc:
            self.errors.append(dict(error=str(exc)))

    def collect(self, ea, cf):
        try:
            if self.size >= kb.LIMIT:
                raise ValueError("Observation budget reached. Use a smaller page.")
            name = _name(ea)
            fn = api_recovery._entry(ea)
            comments = [ida_funcs.get_func_cmt(fn, r) or "" for r in (False, True)]
            packet = _observation(ea, cf, self.layouts)
            row = _evidence(lambda: None, ea, self.platform, bool(self.policy[1]))
            row.update(
                entry=hex(ea),
                name=name or "<unnamed>",
                unnamed=not name,
                comments=comments,
                notes=_notes(ea, cf),
                metadata=packet,
                source=self.source,
                platform=self.platform,
                reviewer="automatic",
                automatic=True,
                unsafe=True,
                library="",
                ida=compat.SDK.kernel,
            )
            kb.validate(row)
            size = len(kb.encode(row))
            if self.size + size > kb.LIMIT:
                raise ValueError("Observation budget reached. Use a smaller page.")
            self.size += size
            self.rows.append(row)
        except (CancelledError, IDASyncError):
            raise
        except Exception as exc:
            self.errors.append(dict(addr=hex(ea), error=str(exc)))

    def finish(self, result):
        if not self.policy and not self.errors:
            return
        stats = result["imprint"] = dict(stored=0, errors=self.errors)
        if not self.policy:
            return
        stats.update(collection=self.policy[0], review_only=True)
        if "page_digest" not in result or (result["issues"] and not self.rows):
            stats.update(skipped_reason="page_not_clean", skipped=result["checked"], unchanged=0, conflicts=[])
            return
        try:
            if (
                not ida_auto.auto_is_ok()
                or self.scope != _learning_scope()
                or self.generation != ida_ida.inf_get_database_change_count()
            ):
                raise IDAError("Database changed during inspection")
            stats.update(kb.learn_records(self.scope, self.policy, self.rows))
            stats["skipped"] += len(result["issues"])
        except (CancelledError, IDASyncError):
            raise
        except Exception as exc:
            self.errors.append(dict(error=str(exc)))


@tool
@idasync
def knowledge_control(
    action: str,
    collection: str = "",
    filename: str = "",
    include_material: bool = False,
    confirm: str = "",
    timeout_sec: int = 120,
) -> dict:
    """Manage IMPRINT signature packs. list, export, validate, import, trust, disable, enable, revoke or delete.
    Use simple filenames. Export omits canonical bytes by default. Import starts untrusted. Inspect the file
    before confirming trust with the displayed collection checksum. Delete requires confirm=collection.
    Clean pseudocode_check pages collect review-only hints in imprint_auto by default without code bytes.
    learning reports this IDB's policy. pause stops capture persistently. learn selects a collection or resumes it.
    Only explicit include_material opts into storing canonical bytes."""
    if action in ("learn", "learning", "pause"):
        config = kb.learning(_learning_scope(), action, collection, include_material)
        return dict(
            enabled=bool(config),
            collection=config[0] if config else None,
            include_material=bool(config and config[1]),
        )
    return kb.control(action, collection, filename, include_material, confirm)


@tool
@idasync
def knowledge_store(
    collection: str,
    reviewer: str,
    addrs: list[str] | str,
    retain_material: bool = False,
    metadata: bool = True,
    external_library: str = "",
    version: str = "",
    compiler: str = "",
    legacy: str = "",
    ranking: str = "",
    supersede: bool = False,
    types: list[str] | None = None,
    offset: int = 0,
    count: int = 100,
    timeout_sec: int = 120,
) -> dict:
    """IMPRINT. Capture explicitly reviewed functions into one local collection. Specify external_library only for
    confirmed third-party code. Opt into retain_material for later verified transfers. Generated names skip.
    legacy requires the matching name_library name and SHA-256 entry. Metadata includes user types, globals and locals. Optional ranking: structural or semantic (paired trees)."""
    kb.identifier(collection)
    if ranking not in ("", "structural", "semantic"):
        raise IDAError("Select structural or semantic ranking")
    if not reviewer.strip() or not addrs or (types and not metadata):
        raise IDAError("Supply reviewer and explicit entries. Types require metadata.")
    source, platform = _identity()
    entries, following = _page(addrs, offset, count)
    rows, errors = api_bulk._stable_walk(_scan, entries, platform, retain_material)
    stored, skipped = [], []
    parents = defaultdict(set)
    with kb.store() as db:
        history = db.execute("SELECT result FROM history WHERE target=?", (source,)).fetchall()
    for (body,) in history:
        event = json.loads(body)
        if event["state"] in ("pending", "applied", "unresolved"):
            for addr, key in event["evidence"].items():
                parents[addr].add(key)
    for address, row in rows.items():
        ea = int(address, 16)
        name = _name(ea)
        if not name or (
            legacy and kb.legacy(legacy, platform[0], api_workflow._library_key(ea)[0]) != [name]
        ):
            skipped.append(address)
            continue
        fn = api_recovery._entry(ea)
        comments = [ida_funcs.get_func_cmt(fn, r) or "" for r in (False, True)]
        packet, notes = None, {}
        if metadata:
            from .utils import decompile_checked

            cf = decompile_checked(ea, fresh=True)
            packet = transfer_metadata(ea, dict(OPTIONS, types=types or []), None, False, cf=cf)["metadata"]
            notes = _notes(ea, cf)
            del cf
        if ranking:
            extra, row["grams"] = scan_loop(_rank_features, ea, platform, ranking, retain_material)
            row["prints"].update(extra)
        if parents[address]:
            # Transferred facts are provenance, never independent anchors for future writes.
            row["unsafe"] = True
        stored.append(
            dict(
                row,
                name=name,
                entry=address,
                source=source,
                platform=platform,
                reviewer=reviewer,
                parents=sorted(parents[address]),
                legacy=legacy,
                library=external_library,
                version=version,
                compiler=compiler,
                metadata=packet,
                ida=compat.SDK.kernel,
                comments=comments,
                notes=notes,
            )
        )
    if (source, platform) != _identity():
        raise IDAError("Source changed")
    return dict(
        stored=kb.save(collection, stored, supersede=supersede),
        skipped=skipped,
        errors=errors,
        next_offset=following,
    )


@tool
@idasync
def knowledge_stats(collection: str) -> dict:
    """Show IMPRINT pack state, retained material, indexed targets and application history."""
    revision, rows = kb.load(collection, active=False)
    with kb.store() as db:
        state = db.execute("SELECT state FROM packs WHERE name=?", (collection,)).fetchone()[0]
        indexed = db.execute("SELECT COUNT(*) FROM inventory WHERE pack=?", (collection,)).fetchone()[0]
        history = [
            json.loads(body)
            for (body,) in db.execute(
                "SELECT result FROM history WHERE pack=? ORDER BY created DESC LIMIT 50", (collection,)
            )
        ]
    return dict(
        state=state,
        revision=revision,
        records=len(rows),
        recent_outcomes=dict(Counter(r["state"] for r in history)),
        duplicate_signatures=sum(
            n > 1 for n in Counter(tuple(r["prints"]["exact"]["key"]) for r in rows.values()).values()
        ),
        derived=sum(bool(r.get("parents")) for r in rows.values()),
        automatic=sum(bool(r.get("automatic")) for r in rows.values()),
        indexed=indexed,
        applications=history,
        retained=sum("material" in r["prints"]["exact"] for r in rows.values()),
    )


@tool
@idasync
def knowledge_index(
    collection: str,
    addrs: list[str] | str | None = None,
    offset: int = 0,
    count: int = 100,
    timeout_sec: int = 120,
) -> dict:
    """IMPRINT. Inventory function fingerprints without publishing annotations. Page by next_offset.
    Removed entries are reconciled on the final whole-IDB page."""
    kb.identifier(collection)
    source, platform = _identity()
    entries, following = _page(addrs, offset, count)
    rows, errors = api_bulk._stable_walk(_scan, entries, platform, False)
    present = {hex(a) for a in idautils.Functions()} if not following and addrs is None else None
    with kb.store(write=True) as db:
        old = dict(
            db.execute("SELECT entry,revision FROM inventory WHERE pack=? AND source=?", (collection, source))
        )
        changed = [a for a, r in rows.items() if old.get(a) != digest(r)]
        removed = sorted(old.keys() - present) if present is not None else []
        db.executemany(
            "INSERT OR REPLACE INTO inventory VALUES(?,?,?,?)",
            [(collection, source, a, digest(rows[a])) for a in changed],
        )
        db.executemany(
            "DELETE FROM inventory WHERE pack=? AND source=? AND entry=?",
            [(collection, source, a) for a in removed],
        )
    return dict(
        checked=len(rows),
        changed=changed,
        unchanged=len(rows) - len(changed),
        removed=removed,
        errors=errors,
        next_offset=following,
    )


def _bindings(source, target, resolved):
    if len(source["refs"]) != len(target["refs"]):
        return False
    for a, b in zip(source["refs"], target["refs"]):
        if a[:4] != b[:4]:
            return False
        if a[3] is not None:
            continue
        if (
            source["source"] == target.get("source")
            and a[5] == b[5]
            and len(a) > 6
            and a[6]
            and a[6] == b[6]
            and source["prints"]["exact"]["key"] == target["prints"]["exact"]["key"]
        ):
            # Two IDBs of the same original module. Relative site, operand and target are unchanged.
            continue
        if a[4] and a[4] == b[4] and len(a) > 6 and a[6] == b[6]:
            continue
        if a[2] == "code" and resolved.get(b[5]) == (source["source"], a[5]):
            continue
        return False
    return True


def _recognize(rows, records):
    buckets = defaultdict(list)
    for key, row in records.items():
        for level in ("exact", "normalized"):
            buckets[level, tuple(row["prints"][level]["key"][:2])].append(key)
    matches, resolved = {}, {}
    for address, target in rows.items():
        found = {}
        for level in ("exact", "normalized"):
            fp = target["prints"][level]
            for key in buckets[level, tuple(fp["key"][:2])]:
                outcome = kb.compare(records[key]["prints"][level], fp)
                found.setdefault(key, (level, outcome))
        matches[address] = found

    def choose(addr):
        target, found = rows[addr], matches[addr]
        if not found:
            return dict(status="unknown")
        if any(outcome == "collision" for _, outcome in found.values()):
            return dict(status="conflict", reason="hash collision")
        verified = [k for k in found if _bindings(records[k], target, resolved)]
        if len(verified) != 1:
            return dict(
                status="conflict" if len(found) > 1 else "review",
                reason="ambiguous or unresolved references",
                candidates=sorted(found)[:10],
            )
        (key,) = verified
        record = records[key]
        level, status = found[key]
        out = dict(status=level, evidence=key, name=record["name"])
        if record.get("automatic"):
            if record.get("unnamed"):
                out.pop("name", None)
            out.update(status="review", reason="automatic observation")
        elif status != "verified" or target["unsafe"] or record["unsafe"]:
            out.update(status="review", reason="missing material, short, shared or uncertain function")
        return out

    # Resolve reference chains from independent anchors. Cycles without anchors never converge to verified.
    for _ in range(16):
        proposals = {addr: choose(addr) for addr in rows}
        counts = Counter(r["name"] for r in proposals.values() if r.get("name"))
        updated = {}
        for addr, item in proposals.items():
            if item["status"] in ("exact", "normalized"):
                if counts[item["name"]] > 1:
                    item.update(status="conflict", reason="duplicate target")
                else:
                    record = records[item["evidence"]]
                    updated[addr] = record["source"], record["entry"]
        if updated == resolved:
            return proposals
        resolved = updated
    raise IDAError("Reference chain did not converge. Narrow the scope.")


def _survey(collection, addrs, legacy, offset, count, summary):
    source, platform = _identity()
    entries = (
        [api_recovery._entry(parse_address(a)).start_ea for a in api_bulk._entries(addrs)]
        if addrs is not None
        else [ida_funcs.getn_func(i).start_ea for i in range(ida_funcs.get_func_qty())]
    )
    if len(set(entries)) != len(entries):
        raise IDAError("Duplicate entries")
    indices, following = api_bulk._page(len(entries), offset, count, 500)
    rows, errors = api_bulk._stable_walk(_scan, entries, platform)
    if legacy:
        proposals = {}
        for addr in rows:
            names = kb.legacy(collection, platform[0], api_workflow._library_key(int(addr, 16))[0])
            proposals[addr] = dict(status="review" if names else "unknown", legacy_names=names)
        revision, records = 0, {}
    else:
        selectors = [(level, *fp["key"][:2]) for r in rows.values() for level, fp in r["prints"].items()]
        revision, records = kb.load(collection, selectors=selectors)
        for target in rows.values():
            target["source"] = source
        proposals = _recognize(rows, records)
    for e in errors:
        proposals[e["addr"]] = dict(status="error", error=e["error"])
    totals = Counter(r["status"] for r in proposals.values())
    result = dict(revision=revision, checked=len(rows), errors=errors, totals=dict(totals))
    if not summary:
        result.update(
            rows={hex(entries[i]): proposals[hex(entries[i])] for i in indices}, next_offset=following
        )
    return result, records, rows


@tool
@idasync
def knowledge_restore(
    collection: str,
    addrs: list[str] | str | None = None,
    summary: bool = False,
    legacy: bool = False,
    compact: bool = False,
    offset: int = 0,
    count: int = 100,
    timeout_sec: int = 120,
) -> dict:
    """IMPRINT read-only library recognition. Omit addrs to search every function. Resolve ambiguity over the whole scope.
    summary returns counts only. compact lists [entry,name,level] and separate unresolved rows. legacy reads a name_library for review only. Follow next_offset."""
    result = _survey(collection, addrs, legacy, offset, count, summary)[0]
    if compact and not summary:
        result["matches"] = [
            [a, v["name"], v["status"]]
            for a, v in result["rows"].items()
            if v["status"] in ("exact", "normalized")
        ]
        result["rows"] = {
            a: v for a, v in result["rows"].items() if v["status"] not in ("exact", "normalized")
        }
    return result


def _hint_value(value, current, bound=True):
    state = (
        "unbound" if not bound else ("missing" if not current else "same" if value == current else "conflict")
    )
    out = dict(source=value, state=state)
    if current and current != value:
        out["current"] = current
    return out


def _hint_layouts(bundle):
    # Reconstruct the verified transitive closure in a temporary TIL, never
    # importing it into the target database. Works with existing v1 records.
    from contextlib import ExitStack
    from .transfer_metadata import _merge_types

    with ExitStack() as stack:
        states, library = _merge_types(bundle, False, stack)
        return {
            t.get_type_name(): _hint_layout(t, states[t.get_type_name()]) for t in library.numbered_types()
        }


def _hint_layout(t, state):
    row = dict(
        size=t.get_size(),
        alignment=t.get_alignment(),
        state="missing" if state == "pending" else "same" if state == "unchanged" else state,
    )
    if t.is_udt():
        row["kind"] = "union" if t.is_union() else "struct"
        row["fields"] = [
            dict(
                name=m.name,
                offset_bits=m.offset,
                size_bits=m.size,
                type=str(m.type),
                **({"comment": m.cmt} if m.cmt else {}),
            )
            for m in t.iter_udt()
        ]
    elif t.is_enum():
        row.update(kind="enum", members=[dict(name=m.name, value=m.value) for m in t.iter_enum()])
    else:
        import ida_typeinf

        row.update(kind="type", declaration=t._print("", ida_typeinf.PRTYPE_DEF))
    return row


def _hint_variables(rows, targets, sites):
    from .transfer_metadata import _bindings

    links = _bindings(rows, targets, True)
    values = {row["id"]: row["values"] for row in targets}
    result = []
    for row in rows:
        if not row["values"]:
            continue
        target = links.get(row["id"])
        current = values.get(target, {})
        out = dict(source_id=row["id"], target_id=target)
        for key in row["keys"]:
            if key.startswith("argument/"):
                out["argument_index"] = int(key.split("/")[1])
        for name, value in row["values"].items():
            out[name] = _hint_value(value, current.get(name), target is not None)
        if target in sites:
            addresses = sorted(sites[target])
            out["uses"] = [hex(a) for a in addresses[:16]]
            if len(addresses) > 16:
                out["omitted_uses"] = len(addresses) - 16
        result.append(out)
    return result


def _code_hints(ea, keys, records):
    from .transfer_metadata import _globals, _type_at, _decl, _locals, _sites

    hints = {}
    packets = [records[k].get("metadata") or {} for k in keys]
    uses = defaultdict(set)
    target = {}
    local_error = None
    if any(packets):
        sites = _sites(ea)
        if prototype := _type_at(ea):
            target["prototype"] = _decl(prototype)
        target["globals"] = _globals(sites, True, "target", use_sites=uses)
        if any(any(r["values"] for r in p.get("locals", [])) for p in packets):
            try:
                target["locals"] = _locals(ea, sites, "target", use_sites=uses)
            except (CancelledError, IDASyncError):
                raise
            except (ValueError, RuntimeError, IDAError) as exc:
                local_error = str(exc)
    for key, packet in zip(keys, packets):
        source = records[key]
        hint = dict(
            review_only=True,
            source_entry=source["entry"],
            reviewer=source["reviewer"],
            source_sha256=source["source"],
            automatic=bool(source.get("automatic")),
            metadata=bool(packet),
        )
        if not source.get("unnamed"):
            hint["name"] = _hint_value(source["name"], _name(ea))
        if source.get("notes"):
            hint["source_notes"] = source["notes"]
        hints[key] = hint
        for field in ("library", "version", "compiler"):
            if source.get(field):
                hint[field] = source[field]
        for field, text in zip(("comment", "repeatable_comment"), source.get("comments", [])):
            if text:
                current = ida_funcs.get_func_cmt(api_recovery._entry(ea), field == "repeatable_comment")
                hint[field] = _hint_value(text, current)
        refs = [
            dict(chunk=chunk, offset=offset, kind=kind, name=label, source_id=addr)
            for chunk, offset, kind, internal, label, addr, *_ in source.get("refs", [])
            if internal is None and label and not label.startswith("literal:")
        ]
        if refs:
            hint["source_refs"] = refs[:32]
            if len(refs) > 32:
                hint["omitted_refs"] = len(refs) - 32
        if packet.get("prototype"):
            hint["prototype"] = _hint_value(packet["prototype"], target.get("prototype"))
        for category in ("globals", "locals"):
            if category in packet:
                hint[category] = _hint_variables(packet[category], target.get(category, []), uses)
        if local_error and hint.get("locals"):
            hint["local_error"] = local_error
        if observed := packet.get("observed_types"):
            import ida_typeinf as ti
            from .transfer_metadata import _layout

            hint["types"] = {}
            for name, item in observed.items():
                target_type = ti.get_idati().get_named_type(name)
                state = ("missing" if not target_type else
                         "same" if _layout(target_type) == item["shape"] else "conflict")
                hint["types"][name] = dict(item["layout"], state=state)
        if bundle := packet.get("types"):
            try:
                hint["types"] = _hint_layouts(bundle)
            except (CancelledError, IDASyncError):
                raise
            except (ValueError, RuntimeError, IDAError) as exc:
                hint.update(type_error=str(exc), declarations=bundle["header"])
    return hints


@tool
@idasync
def knowledge_lookup(
    collection: str,
    addrs: list[str] | str,
    details: bool = False,
    ranking: str = "",
    offset: int = 0,
    count: int = 50,
    timeout_sec: int = 120,
    hints: bool = False,
) -> dict:
    """IMPRINT. Read-only lookup. Set hints=true for reviewed code hints by evidence ID on up to 16 entries per page.
    Compare prototypes, comments, globals, arguments and locals with target names, types and use sites. Inspect nested layouts, bit offsets, enums and source references.
    Candidate bindings are advisory. Review conflicts and unbound variables before knowledge_apply. ranking=structural or semantic adds five review-only suggestions for unresolved entries. details returns raw annotations without bytes."""
    if hints:
        if not 1 <= count <= 500:
            raise IDAError("Expected count 1..500")
        count = min(count, 16)
        generation = ida_ida.inf_get_database_change_count()
    result, records, _ = _survey(collection, addrs, False, offset, count, False)
    if ranking:
        if ranking not in ("structural", "semantic") or len(result["rows"]) > 32:
            raise IDAError("Select structural or semantic for up to 32 entries")
        revision, records = kb.load(collection)
        if revision != result["revision"]:
            raise IDAError("Collection changed")
        _, platform = _identity()
        for addr, item in result["rows"].items():
            if item["status"] in ("unknown", "review", "conflict"):
                item["ranking"] = _rank(int(addr, 16), platform, ranking, records)
                if item["ranking"] and item["status"] == "unknown":
                    item.update(status="review", reason="similarity only")
        result["page_totals"] = dict(Counter(item["status"] for item in result["rows"].values()))
    if details or hints:
        for addr, item in result["rows"].items():
            keys = [item["evidence"]] if "evidence" in item else item.get("candidates", [])
            keys = keys + [r["evidence"] for r in item.get("ranking", [])]
            if hints:
                item["hints"] = _code_hints(int(addr, 16), list(dict.fromkeys(keys)), records)
            if not details:
                continue
            item["sources"] = {
                k: {name: value for name, value in records[k].items() if name not in ("prints", "grams")}
                for k in keys
            }
    if hints:
        if not ida_auto.auto_is_ok() or generation != ida_ida.inf_get_database_change_count():
            raise IDAError("Target changed during hint lookup. Retry after analysis_wait.")
        if kb.load(collection, selectors=[])[0] != result["revision"]:
            raise IDAError("Collection changed during hint lookup. Retry.")
    return result


_FIELDS = {"name", "comments", "library", "prototype", "types", "globals", "locals", "local_names"}
_PLANS = {}


def _metadata_ok(status, done=False):
    if status.get("blocked"):
        return False
    values = list(status.get("types", {}).values())
    if "prototype" in status:
        values.append(status["prototype"])
    for kind in ("globals", "locals"):
        for edit in status.get(kind, []):
            if edit.get("status") == "unresolved":
                return False
            values.extend(edit["fields"].values())
    return all(v in (("unchanged",) if done else ("unchanged", "pending", "applied")) for v in values)


def _prepare(ea, record, fields):
    addr = hex(ea)
    fn = api_recovery._entry(ea)
    current = ida_name.get_ea_name(ea)
    before = dict(
        name=current, flags=fn.flags, comments=[ida_funcs.get_func_cmt(fn, r) or "" for r in (False, True)]
    )
    item = dict(addr=addr)
    if "name" in fields and current != record["name"]:
        if _name(ea) or ida_bytes.has_user_name(ida_bytes.get_flags(ea)):
            raise IDAError(f"Existing target name at {addr}")
        item["name"] = record["name"]
    if "library" in fields:
        if not record["library"]:
            raise IDAError("An external library origin is required for FUNC_LIB")
        if not fn.flags & ida_funcs.FUNC_LIB:
            item["library"] = True
    comments = {}
    if "comments" in fields:
        for i, value in enumerate(record["comments"]):
            if value and value != before["comments"][i]:
                if before["comments"][i]:
                    raise IDAError(f"Existing comment at {addr}")
                comments[str(i)] = value
    plan = dict(before=before, item=item, comments=comments)
    if len(item) > 1:
        if not api_recovery._annotation(item, True, "skip", set())["ok"]:
            raise IDAError(f"Protected annotation at {addr}")
    if fields & {"types", "globals", "locals", "prototype"}:
        packet = record["metadata"]
        if not packet:
            raise IDAError("No reviewed metadata in this record")
        packet = json.loads(json.dumps(packet))
        for kind in ("globals", "locals", "prototype"):
            if kind not in fields:
                packet.pop(kind, None)
        for row in packet.get("locals", []):
            if record["library"] and "local_names" not in fields:
                row["values"].pop("name", None)
        status = transfer_metadata(ea, OPTIONS, packet, False)["metadata"]
        if "types" not in fields and "pending" in status["types"].values():
            raise IDAError("Select types to include required definitions")
        plan.update(metadata=status, packet=packet)
    return plan


def _complete(plan):
    return len(plan["item"]) == 1 and not plan["comments"] and _metadata_ok(plan.get("metadata", {}), True)


def _verify(entries):
    from . import api_pseudocode

    if not ida_auto.auto_wait():
        raise IDAError("Analysis interrupted")
    scope = set(entries)
    for ea in entries:
        for ref in idautils.CodeRefsTo(ea, False):
            scope.update(iter_function_entries(ref))
    verified = {}
    for ea in sorted(scope):
        left = api_pseudocode._read(ea)
        right = api_pseudocode._read(ea)
        if "error" in left or left != right:
            raise IDAError(f"Failed paired verification at {ea:#x}")
        verified[hex(ea)] = {k: left[k] for k in ("warnings", "red", "overlaps") if k in left}
    if not ida_auto.auto_is_ok():
        raise IDAError("Analysis changed during verification")
    return verified


def _apply(collection, entries, plans, records, fields, revision):
    from . import api_types
    from .data_guard import protect_records
    from .api_formats import _undoable

    before = _verify(entries)
    result = {}

    def perform():
        applied = {}
        for address, plan in plans.items():
            ea = int(address, 16)
            if _complete(plan):
                applied[address] = "unchanged"
                continue
            if "packet" in plan:
                status = transfer_metadata(ea, OPTIONS, plan["packet"], True)["metadata"]
                if not _metadata_ok(status):
                    raise IDAError(f"Metadata conflict at {address}")
            if (
                len(plan["item"]) > 1
                and not api_recovery._annotation(plan["item"], False, "skip", set())["ok"]
            ):
                raise IDAError(f"Annotation conflict at {address}")
            for repeatable, value in plan["comments"].items():
                if not ida_funcs.set_func_cmt(api_recovery._entry(ea), value, bool(int(repeatable))):
                    raise IDAError(f"Comment rejected at {address}")
            applied[address] = "applied"
        api_types._invalidate_type_users()
        after = _verify(entries)
        # A newly explicit type can resolve an existing "guessed type" diagnostic.
        # Compare complete observations inside each pair, then reject every new diagnostic.
        if set(after) != set(before):
            raise IDAError("Caller scope changed during transfer")
        for addr, issues in after.items():
            for kind, values in issues.items():
                if Counter(map(digest, values)) - Counter(map(digest, before[addr].get(kind, []))):
                    raise IDAError(f"New {kind} at {addr}")
        for addr, record in records.items():
            if not _complete(_prepare(int(addr, 16), record, fields)):
                raise IDAError(f"Readback mismatch at {addr}")
        if kb.load(collection, selectors=[])[0] != revision:
            raise IDAError("Pack changed during transfer")
        return dict(rows=applied, verified=len(after), issues={k: v for k, v in after.items() if v})

    def guarded():
        outcome = protect_records(perform)
        integrity = outcome.get("data_integrity", {})
        if integrity.get("mismatches") or integrity.get("complete") is False:
            raise IDAError("Record integrity check failed")
        result.update(outcome)

    if all(_complete(p) for p in plans.values()):
        return dict(applied=False, unchanged=True, verified=len(before))
    response = _undoable(result, guarded)
    if response.get("rolled_back"):
        response["rollback_verified"] = all(
            _prepare(int(a, 16), records[a], fields) == p for a, p in plans.items()
        )
    return response


@tool
@idasync
def knowledge_apply(
    collection: str, addrs: list[str] | str, fields: list[str], token: str = "", timeout_sec: int = 180
) -> dict:
    """IMPRINT. Preview 1..32 exact or normalized matches. Fields: name, comments, library, prototype, types,
    globals, locals. External library local names also require local_names. Repeat identical selections with
    the five-minute token for guarded application. Check applied, rows, rollback and verification results."""
    import ida_loader
    from .rpc import MCP_SERVER
    from .api_core import _observe_cache_changes

    _observe_cache_changes()
    if not getattr(MCP_SERVER, "_metadata_watch", None):
        raise IDAError("Cannot guard IDB lifetime on this worker")
    MCP_SERVER._knowledge_plans = _PLANS
    selected = set(fields)
    if not selected or selected - _FIELDS or ("local_names" in selected and "locals" not in selected):
        raise IDAError("Select supported annotation fields")
    addresses = api_bulk._entries(addrs)
    if len(addresses) > 32:
        raise IDAError("Select up to 32 entries")
    source, platform = _identity()
    args = [
        SESSION,
        ida_loader.get_path(ida_loader.PATH_TYPE_IDB),
        source,
        platform,
        collection,
        addresses,
        sorted(selected),
    ]
    now = time.monotonic()
    if token:
        if token not in _PLANS:
            raise IDAError("Expired, unknown or consumed plan. Preview again.")
        deadline, expected = _PLANS.pop(token)
        if deadline < now:
            raise IDAError("Expired plan")
    survey, evidence, raw = _survey(collection, addresses, False, 0, 32, False)
    plans, records = {}, {}
    for addr, item in survey["rows"].items():
        if item["status"] not in ("exact", "normalized"):
            raise IDAError(f"Review required at {addr}: {item['status']}")
        records[addr] = evidence[item["evidence"]]
        plans[addr] = _prepare(int(addr, 16), records[addr], selected)
    revision = survey["revision"]
    identity = digest([args, revision, survey, raw, plans, ida_ida.inf_get_database_change_count()])
    if not token:
        preview = {a: {k: v for k, v in p.items() if k != "packet"} for a, p in plans.items()}
        if not all(_metadata_ok(p.get("metadata", {})) for p in plans.values()):
            return dict(preview=preview, blocked=True)
        for k in list(_PLANS):
            if _PLANS[k][0] < now or len(_PLANS) >= 32:
                _PLANS.pop(k)
        token = uuid.uuid4().hex
        _PLANS[token] = (now + 300, identity)
        return dict(preview=preview, token=token, expires_sec=300)
    if identity != expected or time.monotonic() > deadline:
        raise IDAError("Stale knowledge plan. Preview again.")
    # A durable intent precedes IDB edits. Never replay an interrupted intent automatically.
    intent = dict(
        token=token,
        entries=list(plans),
        state="pending",
        revision=revision,
        fields=sorted(selected),
        evidence={a: item["evidence"] for a, item in survey["rows"].items()},
    )
    with kb.store(write=True) as db:
        state = db.execute("SELECT state,revision FROM packs WHERE name=?", (collection,)).fetchone()
        if state != ("enabled", revision):
            raise IDAError("Collection changed before application")
        db.execute(
            "INSERT INTO history VALUES(?,?,?,?,?)",
            (token, collection, source, time.time(), kb.encode(intent)),
        )
    result = _apply(collection, [int(a, 16) for a in plans], plans, records, selected, revision)
    state = (
        "applied"
        if result.get("applied")
        else "unchanged"
        if result.get("unchanged")
        else "rolled_back"
        if result.get("rollback_verified")
        else "unresolved"
    )
    with kb.store(write=True) as db:
        db.execute("UPDATE history SET result=? WHERE token=?", (kb.encode(dict(intent, state=state)), token))
    return dict(result, token=token, state=state)
