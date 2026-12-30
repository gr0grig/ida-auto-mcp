"""MCP server for ida-auto-mcp.

Aggregates tools from multiple IDA instances and routes requests.
"""

import os
import copy
import hashlib
import re
import sys
import json
import threading
import time
from pathlib import Path
from typing import Any

from .vendor.zeromcp import McpServer
from .vendor.zeromcp.jsonrpc import (
    get_current_request_id, register_pending_request, unregister_pending_request,
    RequestCancelledError,
)
from .registry import InstanceRegistry
from .router import InstanceRouter
from .health import cleanup_stale_instances, rediscover_instances
from . import __version__
from .central import Central, STATUS, UPDATE

CENTRAL_ABI = 1
from .idalib_manager import IdalibManager
from .tools import management, idalib as idalib_tools, similarity, database, debug_logs
from .cache import get_cache, DEFAULT_MAX_OUTPUT_CHARS

# Last readable installed catalogue, retained across incomplete updates.
_STATIC_IDA_TOOLS_PATH = Path(__file__).parent / "ida_tool_schemas.json"
_STATIC_IDA_TOOLS: list[dict] | None = None


def _script_arguments(arguments, header=False, *, c_source=False):
    """Read opted-in local inputs in the stdio process, never inside IDA."""
    if not ({"script_file", "data_file"} & arguments.keys()):
        return arguments
    directory = os.getenv("IDA_AUTO_MCP_SCRIPT_DIR")
    if not directory:
        key = "data_file" if "data_file" in arguments else "script_file"
        raise ValueError(f"Unknown argument '{key}' (file inputs disabled)")
    if not Path(directory).is_absolute():
        raise ValueError("Configure an absolute IDA_AUTO_MCP_SCRIPT_DIR on the MCP server")
    base = Path(directory).resolve(strict=True)
    args = arguments.copy()
    for key, field, suffix in (("script_file", "code", ".h" if header else ".py"), ("data_file", "data", ".json")):
        if key not in args:
            continue
        name = args.pop(key)
        if field in args:
            raise ValueError(f"Pass either {key} or {field}")
        if header and c_source and key == "script_file" and isinstance(name, str) and name.lower().endswith(".c"):
            suffix = ".c"
        if (not isinstance(name, str) or any(c in name for c in "/\\:\0")
                or Path(name).suffix.lower() != suffix):
            raise ValueError(f"Expected a single {suffix} filename in the configured directory")
        path = (base / name).resolve(strict=True)
        if path.parent != base or not path.is_file():
            raise ValueError("Expected a regular file in the configured directory")
        with path.open("rb") as f:
            raw = f.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise ValueError(f"{key} exceeds 1 MiB")
        text = raw.decode("utf-8-sig")
        args[field] = json.loads(text) if field == "data" else text
        if field == "data" and not isinstance(args[field], (dict, list)):
            raise ValueError("Expected a JSON object or array")
    return args


_INPUT_FIELDS = {"saved_local_names": "snapshot", "rename": "batch", "apply_annotations": "items", "set_type": "edits",
                 "review_batch": "items", "declare_type": "decls", "apply_header": "header"}


def _diagnostic(*args, **kwargs):
    try:
        if sys.stderr is not None:
            print(*args, **kwargs)
    except (OSError, ValueError):
        pass


def _batch_file(name, args):
    field = _INPUT_FIELDS[name]
    if field in args:
        raise ValueError(f"Pass either {field} or input_file")
    args = args.copy()
    filename = args.pop("input_file")
    if name in ("declare_type", "apply_header"):
        args[field] = _script_arguments({"script_file": filename}, header=True, c_source=name == "apply_header")["code"]
    else:
        args[field] = _script_arguments({"data_file": filename})["data"]
    return args


def _file_schema(schema):
    name = schema["name"]
    if name not in _INPUT_FIELDS or not os.getenv("IDA_AUTO_MCP_SCRIPT_DIR"):
        return
    field = _INPUT_FIELDS[name]
    inputs = schema["inputSchema"]
    if field not in inputs["properties"]:
        return
    if field in inputs["required"]:
        inputs["required"].remove(field)
        inputs["oneOf"] = [{"required": [field]}, {"required": ["input_file"]}]
    suffix = {"apply_header": ".h or preprocessed .c", "declare_type": ".h"}.get(name, ".json")
    inputs["properties"]["input_file"] = dict(type="string", description=f"UTF-8 {suffix} filename in IDA_AUTO_MCP_SCRIPT_DIR instead of {field}. Max 1 MiB.")


def _script_schema(schema):
    if not os.getenv("IDA_AUTO_MCP_SCRIPT_DIR"):
        return
    inputs = schema["inputSchema"]
    inputs["required"] = [key for key in inputs.get("required", []) if key != "code"]
    inputs["oneOf"] = [{"required": ["code"]}, {"required": ["script_file"]}]
    inputs["properties"]["script_file"] = dict(type="string", description="UTF-8 .py filename under IDA_AUTO_MCP_SCRIPT_DIR instead of code. Max 1 MiB.")
    inputs["properties"]["data_file"] = dict(type="string", description="UTF-8 .json object or array filename in the same folder instead of data. Max 1 MiB.")


def _load_static_ida_tools() -> list[dict]:
    """Read the installed catalogue when rebuilding the tools/list cache."""
    global _STATIC_IDA_TOOLS
    try:
        with open(_STATIC_IDA_TOOLS_PATH, "r", encoding="utf-8") as f:
            schemas = json.load(f)
        if not isinstance(schemas, list) or not schemas:
            raise ValueError("Expected a nonempty list of tool schemas")
        for schema in schemas:
            if not isinstance(schema, dict) or not isinstance(schema.get("name"), str) or not schema["name"]:
                raise ValueError("Expected a named tool")
            inputs = schema.get("inputSchema")
            if (not isinstance(inputs, dict) or not isinstance(inputs.get("properties", {}), dict)
                    or not isinstance(inputs.get("required", []), list)):
                raise ValueError(f"Invalid inputSchema for {schema['name']}")
        _STATIC_IDA_TOOLS = schemas
    except (OSError, ValueError) as exc:
        _diagnostic(f"[ida-auto-mcp] Warning: failed to load static tool schemas: {exc}", file=sys.stderr)
    return _STATIC_IDA_TOOLS or []


def _read_guide():
    for delay in (.1, .3, None):
        try:
            return Path(__file__).with_name("recovery-guide.md").read_text(encoding="utf-8")
        except OSError as exc:
            _diagnostic(f"[ida-auto-mcp] startup guide read failed: {exc}", file=sys.stderr, flush=True)
            if delay is None:
                raise
            time.sleep(delay)


_SERVER_INSTRUCTIONS = _read_guide()
_GUIDE_PAGE_SIZE = 3500


def _instruction_page(arguments: dict) -> dict:
    """Keep continuation metadata visible even to text-only clients."""
    offset = arguments.get("offset", 0)
    size = arguments.get("size", _GUIDE_PAGE_SIZE)
    total = len(_SERVER_INSTRUCTIONS)
    if type(offset) is not int or not 0 <= offset <= total:
        return {"error": f"offset must be an integer from 0 to {total}"}
    if type(size) is not int or not 1 <= size <= _GUIDE_PAGE_SIZE:
        return {"error": f"size must be an integer from 1 to {_GUIDE_PAGE_SIZE}"}

    # Take the digest from the same in-memory guide that supplies this page.
    known = arguments.get("guide_sha256")
    metadata = {}
    if "guide_sha256" in arguments or offset == 0:
        digest = hashlib.sha256(_SERVER_INSTRUCTIONS.encode("utf-8")).hexdigest()
        if "guide_sha256" in arguments:
            if not isinstance(known, str) or len(known) != 64 or any(
                    ch not in "0123456789abcdefABCDEF" for ch in known):
                return {"error": "guide_sha256 must contain 64 hexadecimal characters"}
            if offset and known.lower() != digest:
                return {"error": "Guide changed during pagination. Restart at offset 0 without guide_sha256."}
            if not offset and known.lower() == digest:
                return dict(offset=0, next_offset=None, total_chars=total, text="",
                            guide_sha256=digest, not_modified=True)
        if not offset:
            metadata["guide_sha256"] = digest
    end = min(offset + size, total)
    if end < total:
        # Prefer complete lines while still making progress on long paragraphs.
        newline = _SERVER_INSTRUCTIONS.rfind("\n", offset + size // 2, end)
        if newline >= 0:
            end = newline + 1
    return {
        "offset": offset, "next_offset": end if end < total else None,
        "total_chars": total, "text": _SERVER_INSTRUCTIONS[offset:end], **metadata,
    }


# Tools whose results are silently wrong on a partially analysed IDB.
# Deliberately not every tool: the warning has to stay rare enough to be read.
_ANALYSIS_SENSITIVE_TOOLS = frozenset({
    "list_funcs", "func_query", "func_profile", "classify_functions",
    "lookup_funcs", "export_funcs", "list_globals", "survey_binary",
    "callgraph", "callees", "xrefs_to", "xrefs_from", "xrefs_to_field",
    "analyze_component", "analyze_batch", "decomp_scan", "pseudocode_check", "local_evidence", "metadata_snapshot", "function_scope", "global_audit", "stack_field_audit", "type_catalog", "function_observation", "name_audit", "index_functions", "similar_functions",
})
_ANALYSIS_STATE_TTL_SEC = 10.0


def _json_text(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _review_summary(value, limit, cache_id, offset):
    """Keep complete review rows and resume after the last visible one."""
    field = next(k for k in ("reviews", "pairs", "conflicts", "groups", "changes") if k in value)
    rows = value[field]
    result = dict(value, truncated=True, partial=True, cache_id=cache_id)
    # A digest covers the complete original page, never the displayed prefix.
    result.pop("batch_group", None)
    result[field] = []
    # A final null cursor may be wider than a one-digit resume position.
    result["next_offset"] = max((value["next_offset"], offset + len(rows)),
                                key=lambda v: len(_json_text(v)))
    remaining = limit - len(_json_text(result))
    for row in rows:
        cost = len(_json_text(row)) + bool(result[field])
        if cost > remaining:
            break
        result[field].append(row)
        remaining -= cost
    n = len(result[field])
    if not n:
        result.update(next_offset=None, coverage_warning="Read cache_id from offset 0 or use max_output_chars=0.")
    elif n < len(rows):
        result["next_offset"] = offset + n
    else:
        result["next_offset"] = value["next_offset"]
    return result


def _scan_summary(value, limit, cache_id, offset):
    """Truncate only between complete rows. Keep original totals and cursors."""
    rows = value["findings"]
    result = dict(value, partial=True, truncated=True, cache_id=cache_id, findings=[])
    # A group can include findings beyond the truncated prefix.
    result.pop("batch_groups", None)
    size = len(_json_text(result))
    if size + 160 > limit and "ctree_digests" in result:
        # Keep the digest of the *whole* page, never a prefix of a hash.
        result.pop("ctree_digests", None)
        size = len(_json_text(result))
    if size + 160 > limit:
        for key in ("errors", "unstable_functions", "changed_ctrees", "changed_findings"):
            if result.get(key):
                result[key + "_total"] = len(result[key])
                result[key] = []
        size = len(_json_text(result))
    if size + 160 > limit:
        result.pop("unreviewed_by_rule", None)
        if result.get("counts"):
            result.update(counts={}, counts_omitted=True)
        size = len(_json_text(result))
    if size + 125 > limit:
        for key in ("cache_mode", "primed_functions", "reviewed_omitted", "legacy_reopened",
                    "unstable_functions", "changed_ctrees", "changed_findings", "rules_version"):
            result.pop(key, None)
        size = len(_json_text(result))
    remaining = limit - size - 125
    for row in rows:
        cost = len(_json_text(row)) + 1
        if remaining < cost:
            break
        result["findings"].append(row)
        remaining -= cost
    n = len(result["findings"])
    if n < len(rows):
        if n:
            result.update(next_finding_offset=offset+n,
                          coverage_warning="Resume at next_finding_offset on this page or read cache_id from offset 0.")
        else:
            # No encoded row is visible. A large dictionary need not consume
            # the entire budget when the caller must read the cached page.
            result.pop("finding_columns", None)
            result.pop("finding_values", None)
            result.update(next_finding_offset=None, next_offset=None,
                          coverage_warning="No row fits. Retry with max_output_chars=0 or read cache_id from offset 0.")
            for key in ("next_code_start", "next_global_start"):
                if key in result:
                    result[key] = None
    else:
        result["coverage_warning"] = (value.get("coverage_warning", "") + " Read cache_id from offset 0 for complete page metadata.").strip()
    return result


def _index_ranges(indices, max_pairs=None):
    """Coalesce adjacent positions. Return None if the full set cannot fit."""
    ranges = []
    for index in indices:
        if ranges and index == ranges[-1][1] + 1:
            ranges[-1][1] = index
        else:
            if max_pairs is not None and len(ranges) >= max_pairs:
                return None
            ranges.append([index, index])
    return ranges


def _add_skipped_summary(summary, skipped, limit):
    if not skipped:
        return
    # Lower bounds for compact JSON: at least two characters per
    # position or six per inclusive pair, including separators.
    if 2 * sum(map(len, skipped.values())) <= limit:
        summary["skipped_indices"] = skipped
        if len(_json_text(summary)) <= limit:
            return
        del summary["skipped_indices"]
    remaining = limit // 6
    ranges = {}
    for status, indices in skipped.items():
        pairs = _index_ranges(indices, remaining)
        if pairs is None:
            break
        ranges[status] = pairs
        remaining -= len(pairs)
    else:
        summary["skipped_ranges"] = ranges
        if len(_json_text(summary)) <= limit:
            return
        del summary["skipped_ranges"]
    summary["skipped_counts"] = {s: len(ii) for s, ii in skipped.items()}
    if len(_json_text(summary)) > limit:
        del summary["skipped_counts"]


_CALLSITE_DIAGNOSTICS = (
    "pointer_return_mismatch", "pointer_argument_mismatches",
    "enum_argument_mismatches", "discarded_return_type",
)


def _write_summary(name, value, limit, cache_id):
    """Keep write outcomes parseable even when a single detail exceeds the budget."""
    rows = value.get("result") if isinstance(value, dict) else value
    meta = dict(truncated=True, cache_id=cache_id)
    inferred = name == "apply_call_types" and isinstance(value, dict)
    if inferred:
        rows = value.get("results")
        meta.update({k: value[k] for k in (
            "preview", "confirmed", "applied", "rolled_back", "undo_token", "reason",
            "timed_out", "partial", "ok", "error", "status"
        ) if k in value})
    if (name == "set_type" or inferred) and isinstance(rows, list):
        counts = {}
        for row in rows:
            if isinstance(row, dict):
                for key in _CALLSITE_DIAGNOSTICS:
                    if row.get(key):
                        counts[key] = counts.get(key, 0) + 1
        if counts:
            meta["callsite_diagnostics"] = counts
    for row in [value] + (rows if isinstance(rows, list) else []):
        if not isinstance(row, dict) or not isinstance(row.get("data_integrity"), dict):
            continue
        report = row["data_integrity"]
        failure = report.get("mismatches") or report.get("complete") is False
        if not failure and not report.get("affected"):
            continue
        brief = {k: report[k] for k in ("complete", "checked", "affected", "protected", "mismatches",
                                            "explained", "unresolved", "categories") if k in report}
        brief["examples"] = [{k: ex[k] for k in ("addr", "declared", "physical", "restored", "declaration_lost", "category") if k in ex}
                             for ex in report.get("examples", [])[:1]]
        if report.get("error"):
            brief["error"] = str(report["error"])[:100]
        if report.get("guard_errors"):
            brief["guard_errors"] = [report["guard_errors"][0][:100]]
        if report.get("propagation_error"):
            brief["propagation_error"] = report["propagation_error"][:100]
        if not failure and name in {"set_type", "apply_annotations", "rename", "apply_call_types"}:
            meta["data_integrity"] = brief
            break
        item = {k: row[k] for k in ("ok", "status", "partial", "timed_out", "timeout_at", "rolled_back",
                                     "rolled_back_by", "applied", "applied_count", "operation_id") if k in row}
        if row.get("integrity_warning"):
            item["integrity_warning"] = row["integrity_warning"]
        if name == "idb_save":
            verification = row.get("verification")
            if isinstance(verification, dict) and type(verification.get("ok")) is bool:
                item["verification"] = {"ok": verification["ok"]}
                decomp = verification.get("decompilation")
                if isinstance(decomp, dict) and type(decomp.get("ok")) is bool:
                    item["verification"]["decompilation"] = {"ok": decomp["ok"]}
            if row.get("error"):
                item["error"] = str(row["error"])[:100]
        item.update(meta, data_integrity=brief)
        if row is value or inferred:
            return item
        item["total"] = len(rows)
        return {"result": [item]} if isinstance(value, dict) else [item]
    if inferred and isinstance(rows, list) and all(isinstance(r, dict) and "ok" in r for r in rows):
        summary = dict(meta, evidence_total=len(value.get("evidence") or []), results_total=len(rows),
                       failed=sum(not r["ok"] for r in rows))
        if summary["failed"]:
            summary["first_failed_index"] = next(i for i, r in enumerate(rows) if not r["ok"])
        return summary
    if name not in {"set_type", "review_batch", "apply_annotations", "rename"}:
        return None
    if name == "set_type":
        rows = value.get("result") if isinstance(value, dict) else value
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
            return None
        summary = []
        previews = {}
        for i, row in enumerate(rows):
            edit = row.get("edit") or {}
            item = dict(index=i, ok=bool(row.get("ok")), addr=row.get("addr", edit.get("addr")))
            for k in ("stored_signature", "error", "name", "rolled_back", "rolled_back_by", "applied", "local_id", "observed_type", "observed_at", "observed_name", "name_after", "prototype_synced", "name_changed",
                      "status", "partial", "timed_out", "timeout_at"):
                if row.get(k) is not None:
                    item[k] = row[k]
            # A global preview can contain thousands of xrefs. Its ok flag only
            # confirms inspection, even when the expected size forbids applying.
            if row.get("applied") is False and "requested_size" in row and "items" in row:
                previews[i] = {k: row[k] for k in (
                    "applied", "physical_size", "declared_size", "requested_size",
                    "expected_size", "size_matches", "type_matches", "current_type", "requested_type",
                    "can_apply", "warning", "next_offset"
                ) if k in row}
                item.update(previews[i])
            if "local_comparison" in row:
                changes = row["local_comparison"]
                item["local_comparison"] = dict(checked=len(changes),
                    changed=sum(x.get("changes_total", 0) for x in changes), errors=sum("error" in x for x in changes))
            summary.append(item)
        if summary:
            if all(row.get("local_batch") for row in rows):
                meta["local_batch"] = True
                token = rows[0].get("undo_token")
                if token and all(row.get("ok") and row.get("undo_token") == token for row in rows):
                    meta["undo_token"] = token
            if all(row.get("preview") and row.get("rolled_back") and row.get("applied") is False for row in rows):
                meta.update(preview=True, applied=False, rolled_back=True)
            cause = next((r["rolled_back_by"] for r in rows if r.get("rolled_back_by") is not None), None)
            if cause is not None:
                meta.update(rolled_back=True, rolled_back_by=cause)
            if rows[0].get("timed_out"):
                meta.update({k: rows[0][k] for k in ("applied_count", "operation_id") if k in rows[0]})
                meta.update(timed_out=True, timeout_at=rows[0].get("timeout_at"),
                            rolled_back=rows[0].get("rolled_back", False))
            unsynced = sum(r.get("prototype_synced") is False for r in rows)
            if unsynced:
                meta["unsynced"] = unsynced
            summary[0].update(meta, total=len(rows))
            if len(_json_text(summary)) > limit:
                conflicts = [{k: v[k] for k in ("index", "local_id", "observed_type", "observed_at", "observed_name") if k in v}
                             for v in summary if not v["ok"] and all(
                                 k in v for k in ("local_id", "observed_type", "observed_at"))]
                summary = [dict(index=i, ok=v["ok"], **(dict(meta, total=len(rows)) if not i else {}),
                                **({"error": str(v["error"])[:100]} if v.get("error") else {}),
                                **({"prototype_synced": False} if v.get("prototype_synced") is False else {}),
                                **({"rolled_back_by": v["rolled_back_by"]} if i and "rolled_back_by" in v else {}))
                           for i, v in enumerate(summary)]
                if len(_json_text(summary)) > limit:
                    summary = [dict(meta, total=len(rows), succeeded=sum(v["ok"] for v in summary),
                                    failed_indices=[v["index"] for v in summary if not v["ok"]][:20],
                                    first_error=next((v["error"] for v in summary if v.get("error")), None))]
                if conflicts and len(_json_text(summary)) + len(_json_text(conflicts)) + 24 <= limit:
                    summary[0]["type_conflicts"] = conflicts
                if previews:
                    if len(rows) == 1:
                        summary[0].update(previews[0])
                    else:
                        blocked = [i for i, p in previews.items() if p.get("size_matches") is False]
                        stale = [i for i, p in previews.items() if p.get("type_matches") is False]
                        summary[0]["global_previews"] = len(previews)
                        if len(previews) == len(rows):
                            summary[0]["applied"] = False
                        if blocked:
                            summary[0].update(size_mismatches=len(blocked), size_mismatch_indices=blocked[:20])
                        if stale:
                            summary[0].update(type_mismatches=len(stale), type_mismatch_indices=stale[:20])
        return {"result": summary} if isinstance(value, dict) else summary
    if not isinstance(value, dict):
        return None
    summary = {k: v for k, v in value.items() if isinstance(v, (bool, int)) or k in ("status", "undo_token")}
    summary.update(meta)
    if name == "review_batch" and isinstance(value.get("skipped_indices"), dict):
        _add_skipped_summary(summary, value["skipped_indices"], limit)
    for k, rows in value.items():
        if isinstance(rows, list):
            summary[k + "_total"] = len(rows)
            if name == "review_batch" and k == "reviews" and value.get("skipped"):
                # A prefix can contain only successes. Preserve original input
                # positions even when failures_only has already filtered rows.
                skipped = {}
                for row in rows:
                    if (isinstance(row, dict) and isinstance(row.get("index"), int)
                            and row.get("status") in ("stale", "ambiguous", "duplicate")):
                        skipped.setdefault(row["status"], []).append(row["index"])
                _add_skipped_summary(summary, skipped, limit)
            if k == "local":
                summary["unsynced"] = sum(isinstance(r, dict) and r.get("prototype_synced") is False for r in rows)
            budget = max(0, limit - len(_json_text(summary)) - len(k) - 6)
            if budget <= 2:
                continue
            # Inspect all outcomes above, but only project details that can fit.
            fields = ("index", "status", "review_id", "ok", "addr", "error",
                      "prototype_synced", "ea", "rule", "current_total")
            # With room for most rows a single JSON encoding is faster.
            if budget >= 48 * len(rows):
                reduced = [{key: r[key] for key in fields if key in r}
                           for r in rows if isinstance(r, dict)]
                page = _schema_preserving_preview(reduced, budget)
            else:
                reduced = ({key: r[key] for key in fields if key in r}
                           for r in rows if isinstance(r, dict))
                page = _list_prefix(reduced, budget)
            if page:
                summary[k] = page
    return summary


def _list_prefix(items, max_chars):
    """Consume only complete JSON rows and at most one row beyond the budget."""
    out = []
    remaining = max_chars - 2
    for item in items:
        try:
            remaining -= len(_json_text(item)) + bool(out)
        except Exception:
            break
        if remaining < 0:
            break
        out.append(item)
    return out


def _schema_preserving_preview(value: Any, max_chars: int) -> Any:
    """Return a smaller value of the same JSON type (str/list/dict) when huge."""
    if max_chars <= 0:
        return value
    try:
        if len(_json_text(value)) <= max_chars:
            return value
    except Exception:
        return value

    if isinstance(value, str):
        return value[:max_chars]

    if isinstance(value, list):
        return _list_prefix(value, max_chars)

    if isinstance(value, dict):
        # Keep object keys and scalar types even when the schema itself
        # consumes more than the requested budget. Reserve that minimum
        # before admitting any variable-length field.
        def empty_preview(item: Any) -> Any:
            if isinstance(item, str):
                return ""
            if isinstance(item, list):
                return []
            if isinstance(item, dict):
                return {key: empty_preview(child) for key, child in item.items()}
            return item

        out = empty_preview(value)
        remaining = max_chars - len(_json_text(out))
        for key, item in value.items():
            if remaining <= 0:
                break
            if not isinstance(item, (dict, list, str)):
                continue
            minimum = len(_json_text(out[key]))
            budget = minimum + remaining
            if isinstance(item, str):
                # JSON escapes can cost more than one character each.
                low, high = 0, min(len(item), remaining)
                while low < high:
                    mid = (low + high + 1) // 2
                    if len(_json_text(item[:mid])) <= budget:
                        low = mid
                    else:
                        high = mid - 1
                field = item[:low]
            else:
                field = _schema_preserving_preview(item, budget)
            out[key] = field
            remaining -= len(_json_text(field)) - minimum
        return out

    return value


class IdaAutoMcpServer:
    """MCP server that aggregates multiple IDA Pro instances.

    Discovers tools dynamically from registered IDA instances and routes
    tool calls to the appropriate instance.
    """

    def __init__(
        self,
        registry_path: str | None = None,
        idalib_python: str | None = None,
        *, _central=None,
    ):
        """Initialize the multi-instance MCP server.

        Args:
            registry_path: Path to registry JSON file (default: ~/.ida-mcp/instances.json)
            idalib_python: Python executable with idapro installed (for headless sessions)
        """
        old = _central.owner if _central else None
        self.registry = old.registry if old else InstanceRegistry(registry_path)
        self.router = InstanceRouter(self.registry)
        from .read_cache import Views
        self.read_views = old.read_views if old else Views()
        self.debug_logs = debug_logs.DebugLogs(self.registry)
        self.router.central_logging = True
        self.server = McpServer(
            "ida-auto-mcp", version=__version__, instructions=_SERVER_INSTRUCTIONS
        )

        self.server.notify_tool_changes = True
        if old:
            # One process owns the transport and child processes throughout its lifetime.
            self.server.stdio_client = old.server.stdio_client
            self.debug_logs.fallback = old.debug_logs.fallback
            self.idalib_manager = old.idalib_manager
            previous = sys.modules[type(old).__module__]
            similarity._jobs = previous.similarity._jobs
            similarity._gen_counter = previous.similarity._gen_counter
            similarity.build_match._plans = previous.similarity.build_match._plans
            database._pending = previous.database._pending
            database._opening = previous.database._opening
        else:
            self.idalib_manager = IdalibManager(self.registry, python_executable=idalib_python)

        # Tool cache. Rebound wholesale by _refresh_tools rather than mutated,
        # so concurrent readers on stdio worker threads always see a complete map.
        self._tool_cache: dict[str, dict] = {}
        self._cache_valid = False
        self._refresh_lock = threading.Lock()
        # instance_id -> (analysis_incomplete, monotonic timestamp)
        self._analysis_state_cache: dict[str, tuple[bool, float]] = {}
        self._analysis_state_lock = threading.Lock()

        # Set up management tools
        management.set_registry(self.registry)
        management.set_refresh_callback(self._refresh_tools)
        management.set_router(self.router)
        idalib_tools.set_manager(self.idalib_manager)
        similarity.set_registry(self.registry)
        similarity.set_router(self.router)

        self._extension_names = set()
        self.central = _central or Central(self)
        self._register_handlers()
        if not old:
            self.central.attach()

    def _register_handlers(self):
        """Register MCP protocol handlers."""

        def discover(_meta: dict | None = None) -> dict:
            # Advertise the initialize-based protocol we actually serve.
            info = self.server._mcp_initialize("2025-06-18", {}, {})
            return dict(
                supportedVersions=["2025-06-18"], capabilities=info["capabilities"],
                instructions=info.get("instructions", ""), ttlMs=0, cacheScope="private",
                resultType="complete", _meta={"io.modelcontextprotocol/serverInfo": info["serverInfo"]},
            )

        self.server.registry.methods["server/discover"] = discover

        @self.server.resource("ida-auto-mcp://recovery-guide")
        def recovery_guide() -> dict:
            """Full server instructions in Markdown. Use get_instructions for smaller pages."""
            return {"instructions": _SERVER_INSTRUCTIONS}

        def _is_result_wrapper_schema(schema: Any) -> bool:
            if not isinstance(schema, dict):
                return False
            if schema.get("type") != "object":
                return False
            props = schema.get("properties")
            if not isinstance(props, dict) or "result" not in props:
                return False
            # Treat {result: <T>} as wrapper only when it is the ONLY property
            return set(props.keys()) == {"result"}

        def _coerce_structured_for_schema(tool_name: str, structured: Any) -> Any:
            """Ensure structuredContent matches the tool's advertised outputSchema.

            Some servers advertise an object wrapper {result: ...} for non-object returns.
            Others advertise raw arrays/scalars. We adapt based on cached tool schema.
            """
            schema = self._tool_cache.get(tool_name, {}).get("outputSchema")

            # If schema expects wrapper, always wrap non-wrapper values.
            if _is_result_wrapper_schema(schema):
                if isinstance(structured, dict) and set(structured.keys()) == {"result"}:
                    return structured
                return {"result": structured}

            # If schema does NOT expect wrapper, unwrap legacy {result: ...}.
            if isinstance(structured, dict) and set(structured.keys()) == {"result"}:
                return structured.get("result")

            return structured

        # Override tools/list to return cached tools

        def custom_tools_list(cursor: str | None = None, _meta: dict | None = None) -> dict:
            """List all available tools (management + IDA tools)."""
            # Ensure tool cache is fresh
            if not self._cache_valid:
                self._refresh_tools(discover=False)

            # Return all cached tools (cursor ignored - no pagination needed)
            return {"tools": list(self._tool_cache.values())}

        self.server.registry.methods["tools/list"] = custom_tools_list

        # Override tools/call to route requests
        def custom_tools_call(name: str, arguments: dict[str, Any] | None = None, _meta: dict | None = None) -> dict:
            """Route tool call to appropriate handler."""
            if arguments is None:
                arguments = {}

            if name in ("server_status", "server_update"):
                result = (self.central.status(arguments) if name == "server_status"
                          else self.central.update(arguments))
                return {"content": [{"type":"text","text":_json_text(result)}],
                        "structuredContent":result,"isError":"error" in result}

            if name == "cache_read":
                from .vendor.zeromcp.jsonrpc import RequestCancelledError
                try:
                    maximum = arguments.get("max_output_chars",DEFAULT_MAX_OUTPUT_CHARS)
                    if type(maximum)!=int or maximum<0:
                        raise ValueError("Expected a nonnegative output limit")
                    result = self.read_views.query(self.router,arguments)
                    raw = _json_text(result)
                    if maximum and len(raw)>maximum:
                        ident = arguments["instance_id"]
                        owner = self.registry.get_instance(ident)
                        ref = get_cache().store(raw,tool_name=name,instance_id=ident,idb_path=owner["idb_path"])
                        result = dict(truncated=True,partial=True,cache_id=ref,total_chars=len(raw),
                                      **({"error":"Incomplete read"} if "error" in result else {}))
                except RequestCancelledError:
                    raise
                except Exception as exc:
                    result = {"error":str(exc)}
                return {"content":[{"type":"text","text":_json_text(result)}],
                        "structuredContent":result,"isError":"error" in result}

            if name == "cache_control":
                try:
                    result = self.router.read_cache.control(self.registry, arguments)
                    if arguments["action"] not in ("stats","status"):
                        self.read_views.clear()
                except Exception as exc:
                    result = {"error": str(exc)}
                return {"content": [{"type":"text","text":_json_text(result)}],
                        "structuredContent":result,"isError":"error" in result}

            if name == "debug_logs":
                result = self.debug_logs.configure(arguments, self.server.stdio_client)
                return {"content": [{"type": "text", "text": _json_text(result)}],
                        "structuredContent": result, "isError": "error" in result}

            # Management tools (local)
            if name == "list_instances":
                cleanup_stale_instances(self.registry)
                if not self.registry.list_instances():
                    rediscover_instances(self.registry)
                result = management.list_instances()
                return {
                    "content": [{"type": "text", "text": _json_text(result)}],
                    "structuredContent": result,
                    "isError": False
                }

            elif name == "get_instructions":
                result = _instruction_page(arguments)
                if "error" in result:
                    return {"content": [{"type": "text", "text": result["error"]}], "isError": True}
                return {
                    "content": [{"type": "text", "text": _json_text(result)}],
                    "structuredContent": result,
                    "isError": False,
                }

            elif name == "refresh_tools":
                result = management.refresh_tools()
                return {
                    "content": [{"type": "text", "text": _json_text(result)}],
                    "structuredContent": result,
                    "isError": False
                }

            elif name == "get_cached_output":
                cache = get_cache()
                cache_id = arguments.get("cache_id", "")
                offset = arguments.get("offset", 0)
                size = arguments.get("size", DEFAULT_MAX_OUTPUT_CHARS)

                try:
                    result = cache.get(cache_id, offset, size)
                    return {
                        "content": [{"type": "text", "text": result["chunk"]}],
                        "structuredContent": result,
                        "isError": False
                    }
                except KeyError as e:
                    return {
                        "content": [{"type": "text", "text": f"Error: {str(e)}"}],
                        "isError": True
                    }

            elif name == "analysis_wait":
                result = management.analysis_wait(arguments)
                return {
                    "content": [{"type": "text", "text": _json_text(result)}],
                    "structuredContent": result,
                    "isError": "error" in result,
                }

            elif name == "compare_binaries":
                result = management.compare_binaries(arguments)
                return {
                    "content": [{"type": "text", "text": _json_text(result)}],
                    "structuredContent": result,
                    "isError": "error" in result,
                }

            elif name == "list_cached_outputs":
                cache = get_cache()
                result = {"entries": cache.list_entries(), **cache.stats()}
                return {
                    "content": [{"type": "text", "text": _json_text(result)}],
                    "structuredContent": result,
                    "isError": False,
                }

            elif name == "decompile_to_file":
                result = self._handle_decompile_to_file(arguments)
                return {
                    "content": [{"type": "text", "text": _json_text(result)}],
                    "structuredContent": result,
                    "isError": "error" in result
                }

            elif name in database.SCHEMAS:
                result = database.dispatch(self.router, name, arguments)
                return {"content": [{"type": "text", "text": _json_text(result)}],
                        "structuredContent": result, "isError": "error" in result}

            # Similarity tools (local, cross-instance capable)
            elif name in similarity.TOOL_NAMES:
                result = similarity.dispatch(name, arguments)
                return {
                    "content": [{"type": "text", "text": _json_text(result)}],
                    "structuredContent": result,
                    "isError": "error" in result,
                }

            # idalib management tools (local)
            elif name in ("idalib_open", "idalib_close", "idalib_list", "idalib_status"):
                handler = getattr(idalib_tools, name)
                result = handler(arguments)
                is_error = "error" in result
                return {
                    "content": [{"type": "text", "text": _json_text(result)}],
                    "structuredContent": result,
                    "isError": is_error,
                }

            # IDA tools (proxied)
            else:
                # Check if any IDA instance is available before proxying
                active = self.registry.get_active()
                if not active:
                    # Try auto-discovery before giving up
                    discovered = rediscover_instances(self.registry)
                    if discovered:
                        active = self.registry.get_active()
                if not active:
                    return {
                        "content": [{"type": "text", "text": (
                            f"Error: No IDA Pro instance is connected. "
                            f"Cannot execute tool '{name}'.\n\n"
                            f"To fix this:\n"
                            f"1. Open IDA Pro and load a binary\n"
                            f"2. Press Ctrl+M (or start the MCP plugin manually)\n"
                            f"3. The plugin will auto-register with this server\n"
                            f"4. Use 'list_instances' to verify the connection"
                        )}],
                        "isError": True,
                    }

                # Extract max_output_chars if provided (0 = unlimited)
                arguments = arguments.copy()
                max_output = arguments.pop("max_output_chars", DEFAULT_MAX_OUTPUT_CHARS)

                if type(max_output) is not int or max_output < 0:
                    return {
                        "content": [{"type": "text", "text": "max_output_chars must be a nonnegative integer"}],
                        "isError": True,
                    }

                if name in _INPUT_FIELDS and "input_file" in arguments:
                    try:
                        arguments = _batch_file(name, arguments)
                    except (ValueError, OSError, RecursionError) as exc:
                        return {"content": [{"type": "text", "text": str(exc)}], "isError": True}
                if name == "py_eval":
                    try:
                        arguments = _script_arguments(arguments)
                    except (ValueError, OSError, RecursionError) as exc:
                        return {"content": [{"type": "text", "text": str(exc)}], "isError": True}
                # Snapshot the database before the call can close its worker.
                owners = self.registry.peek_instances() or {}
                owner_id = arguments.get("instance_id")
                if not owner_id:
                    owner_id = next(iter(owners)) if len(owners) == 1 else "unknown"
                owner_path = owners.get(owner_id, {}).get("idb_path") if isinstance(owner_id, str) else None
                ida_response = self.router.route_request("tools/call", {
                    "name": name,
                    "arguments": arguments
                })

                # Format response
                if "error" in ida_response:
                    return {
                        "content": [{"type": "text", "text": f"Error: {_json_text(ida_response)}"}],
                        "structuredContent": ida_response,
                        "isError": True
                    }

                # IDA instance should return an MCP tool result envelope already.
                content = ida_response.get("content") if isinstance(ida_response, dict) else None
                is_error = bool(ida_response.get("isError")) if isinstance(ida_response, dict) else False
                structured = ida_response.get("structuredContent") if isinstance(ida_response, dict) else None

                if structured is None and isinstance(content, list) and content:
                    # Best-effort: parse JSON text content as structured output
                    try:
                        structured = json.loads(content[0].get("text", ""))
                    except Exception:
                        structured = None

                if name in ("server_health", "plugin_update") and not is_error and isinstance(owner_id, str):
                    self.central.observe(owner_id, owners.get(owner_id), structured)
                structured = _coerce_structured_for_schema(name, structured)

                # Serialize at most once. Unlimited replies with existing text
                # already carry both wire representations.
                structured_text = None
                if not content:
                    structured_text = _json_text(structured)
                    content = [{"type": "text", "text": structured_text}]

                # Results from a still-analysing IDB are silently partial. A
                # description telling the caller to gate on analysis_wait() only
                # helps if they read it first, so say it again here, attached to
                # the incomplete answer itself.
                #
                # Appended to every return path below, not once here: the
                # truncation branch builds a fresh content list, and that branch
                # is the one a big half-analysed binary always takes.
                analysis_note: list[dict] = []
                if name in _ANALYSIS_SENSITIVE_TOOLS and self._analysis_incomplete(
                    arguments.get("instance_id")
                ):
                    analysis_note = [{
                        "type": "text",
                        "text": (
                            "\n[ida-auto-mcp] WARNING: IDA auto-analysis has NOT finished on "
                            "this instance. Functions, xrefs, strings and decompiler output are "
                            "incomplete, and this result is very likely missing data. Call "
                            "analysis_wait(instance_id=...) and then repeat this call before "
                            "drawing any conclusions."
                        ),
                    }]

                # If the tool has an output schema, Factory requires structuredContent.
                # Even on errors, keep the structured payload if present.
                if is_error:
                    return {
                        "content": list(content) + analysis_note,
                        **({"structuredContent": structured} if structured is not None else {}),
                        "isError": True,
                    }

                if max_output > 0 and structured_text is None:
                    structured_text = _json_text(structured)
                if max_output > 0 and len(structured_text) > max_output:
                    total_chars = len(structured_text)
                    # Cache full response text for humans (get_cached_output)
                    cache = get_cache()
                    cache_id = cache.store(structured_text, tool_name=name, instance_id=owner_id,
                                           idb_path=owner_path)

                    if name == "decomp_scan" and isinstance(structured, dict) and "findings" in structured:
                        summary = _scan_summary(structured, max_output, cache_id, arguments.get("finding_offset", 0))
                    elif (name == "review_finding" and isinstance(structured, dict)
                          and "next_offset" in structured and arguments.get("action") in {
                              "list", "audit_ids", "audit_repeats", "audit_refs", "audit_related", "audit_literals"}):
                        summary = _review_summary(structured, max_output, cache_id, arguments.get("offset", 0))
                    elif (name == "py_eval" and isinstance(structured, dict)
                          and (arguments.get("json_result") or arguments.get("if_digest") or arguments.get("compact"))
                          and "data_integrity" not in structured):
                        # A user mapping can contain thousands of keys. A
                        # schema-preserving preview would repeat every key.
                        summary = {k: structured[k] for k in ("digest", "unchanged", "context_id")
                                   if k in structured}
                        summary.update(truncated=True, cache_id=cache_id, total_chars=total_chars)
                        if structured.get("stderr"):
                            summary["stderr"] = structured["stderr"][-min(320, max_output):]
                    elif name.startswith("knowledge_") or name=="function_observation":
                        summary = dict(truncated=True,partial=True,cache_id=cache_id,total_chars=total_chars,
                                       coverage_warning="Read cache_id from offset 0 before deciding or retrying.")
                    elif (name == "analyze_batch" and isinstance(structured, list) and structured
                          and isinstance(structured[0], dict) and "unstable_functions" in structured[0]):
                        summary = dict(partial=True, truncated=True, cache_id=cache_id, total_chars=total_chars,
                                       coverage_warning="Read cache_id from offset 0 for diagnostics and cursors.")
                    elif name in {"local_evidence", "metadata_snapshot", "function_scope", "global_audit", "stack_field_audit", "type_catalog", "pseudocode_check"} and isinstance(structured, dict):
                        summary = dict(partial=True, page_clean=False, truncated=True, cache_id=cache_id,
                                       checked=structured.get("checked"), next_offset=None,
                                       coverage_warning="Read cache_id from offset 0 for all diagnostics and cursors.")
                    elif name == "recovery_stats" and isinstance(structured, dict):
                        summary = dict(partial=True, complete=False, truncated=True, cache_id=cache_id,
                                       coverage_warning="Read cache_id from offset 0 for complete counts and resume state.")
                    else:
                        summary = _write_summary(name, structured, max_output, cache_id)
                    if summary is not None:
                        if (isinstance(summary, dict) and isinstance(structured, dict)
                                and name in {"pseudocode_check", "decomp_scan", "local_evidence", "metadata_snapshot",
                                             "function_scope", "global_audit", "stack_field_audit", "type_catalog"}):
                            # Do not let truncation hide a failed or unstable observation.
                            for key in ("errors", "unstable_functions"):
                                if structured.get(key):
                                    summary[key + "_total"] = len(structured[key])
                            if structured.get("timed_out"):
                                summary["timed_out"] = True
                            if isinstance(structured.get("imprint"), dict) and structured["imprint"].get("errors"):
                                summary["imprint_errors_total"] = len(structured["imprint"]["errors"])
                        return {"content": [{"type": "text", "text": _json_text(summary)}] + analysis_note,
                                "structuredContent": summary, "isError": False}
                    if name == "py_eval" and isinstance(structured, dict):
                        # Structured-only clients never see the text continuation notice.
                        # Reserve the cache handle even at tiny limits. Keep the final
                        # exception line ahead of potentially very large stdout.
                        meta = dict(truncated=True, cache_id=cache_id, total_chars=total_chars)
                        fields = structured
                        if isinstance(structured.get("stderr"), str) and structured["stderr"]:
                            fields = {"stderr": "", **structured}
                            fields["stderr"] = structured["stderr"][-min(320, max_output):]
                        budget = max(1, max_output - len(_json_text(meta)))
                        preview_structured = {**_schema_preserving_preview(fields, budget), **meta}
                    else:
                        preview_structured = _schema_preserving_preview(structured, max_output)

                    truncation_notice = (
                        f"\n\n--- TRUNCATED ---\n"
                        f"Showing {max_output:,} of {total_chars:,} chars ({total_chars - max_output:,} remaining)\n"
                        f"cache_id: {cache_id}\n"
                        f"To get more: get_cached_output(cache_id='{cache_id}', offset={max_output})"
                    )

                    return {
                        "content": [
                            {"type": "text", "text": structured_text[:max_output] + truncation_notice}
                        ] + analysis_note,
                        "structuredContent": preview_structured,
                        "isError": False,
                    }

                return {
                    "content": list(content) + analysis_note,
                    "structuredContent": structured,
                    "isError": False,
                }

        from .filelock import FileLockTimeout

        def cancellable_tools_call(name: str, arguments: dict[str, Any] | None = None, _meta: dict | None = None) -> dict:
            request_id = get_current_request_id()
            event = register_pending_request(request_id) if request_id is not None else None
            try:
                if event is not None and event.is_set():
                    raise RequestCancelledError("Request was cancelled before execution")
                result = custom_tools_call(name, arguments, _meta)
                if event is not None and event.is_set():
                    raise RequestCancelledError("Request was cancelled")
                return result
            except FileLockTimeout as exc:
                detail = dict(error=str(exc), reason="lock_timeout", transient=True,
                              hint="Wait for the lock and retry reads. Verify writes before repeating them.")
                return {"content": [{"type": "text", "text": _json_text(detail)}],
                        "structuredContent": detail, "isError": True}
            finally:
                if event is not None:
                    unregister_pending_request(request_id, event)

        self.server.registry.methods["tools/call"] = cancellable_tools_call
        self.server.registry.dispatch = self.debug_logs.wrap(
            self.server.registry.dispatch, self.server.stdio_client
        )

    def _analysis_incomplete(self, instance_id: str | None) -> bool:
        """Whether the instance is still auto-analysing.

        Cached briefly: this runs on every analysis-sensitive call, and the
        answer only ever flips once per database. Anything unknown (no instance,
        probe failed) reports False — a spurious warning on every result would
        train the caller to ignore it.
        """
        if not instance_id:
            return False
        now = time.monotonic()
        with self._analysis_state_lock:
            entry = self._analysis_state_cache.get(instance_id)
            if entry is not None and now - entry[1] < _ANALYSIS_STATE_TTL_SEC:
                return entry[0]

        try:
            resp = self.router.route_request(
                "tools/call",
                {"name": "analysis_status", "arguments": {"instance_id": instance_id}},
            )
            structured = resp.get("structuredContent") if isinstance(resp, dict) else None
            if not isinstance(structured, dict) or "finished" not in structured:
                return False
            incomplete = not bool(structured["finished"])
        except Exception:
            return False

        with self._analysis_state_lock:
            self._analysis_state_cache[instance_id] = (incomplete, now)
        return incomplete

    def _handle_decompile_to_file(self, arguments: dict) -> dict:
        """Decompile functions and save results to local files.

        Orchestrates list_funcs + decompile calls via IDA, writes to disk locally.
        """
        allowed = {"instance_id", "output_dir", "mode", "addrs", "all", "compact",
                   "allow_outside_cwd", "depth", "string", "selection_limit"}
        unknown = arguments.keys() - allowed
        if unknown:
            return {"error": f"Unknown argument '{sorted(unknown)[0]}'. Use output_dir."}
        if not isinstance(arguments.get("output_dir"), str) or not arguments["output_dir"].strip():
            return {"error": "Missing required parameter 'output_dir'."}
        decompile_all = arguments.get("all", False)
        addrs = arguments.get("addrs", [])
        output_dir = arguments["output_dir"]
        mode = arguments.get("mode", "single")
        allow_outside_cwd = arguments.get("allow_outside_cwd", False)
        instance_id = arguments.get("instance_id")
        if not instance_id:
            return {
                "error": "Missing required parameter 'instance_id'.",
                "hint": "Call list_instances() and pass instance_id explicitly.",
            }

        # Security: validate output_dir to prevent path traversal
        resolved_dir = os.path.realpath(output_dir)
        # Reject absolute paths that escape CWD unless they are subdirectories
        if ".." in os.path.normpath(output_dir).split(os.sep):
            return {"error": "output_dir must not contain '..' path components"}
        # Security: confine output to the current working directory by default.
        # Tool arguments here are LLM-generated, so an injected absolute path
        # (e.g. a system directory) must not silently receive written files.
        # Callers can opt out explicitly with allow_outside_cwd=true.
        if not allow_outside_cwd:
            cwd = os.path.realpath(os.getcwd())
            if resolved_dir != cwd and not resolved_dir.startswith(cwd + os.sep):
                return {
                    "error": (
                        "output_dir must be within the current working directory. "
                        "Pass allow_outside_cwd=true to write elsewhere."
                    ),
                    "cwd": cwd,
                }
        output_dir = resolved_dir

        # addr → name mapping (populated by list_funcs when using 'all')
        addr_names: dict[str, str] = {}

        # Fetch all function addresses via paginated list_funcs calls
        if decompile_all:
            addrs = []
            offset = 0
            page_size = 500
            while True:
                list_result = self.router.route_request("tools/call", {
                    "name": "list_funcs",
                    "arguments": {
                        "queries": json.dumps({"count": page_size, "offset": offset}),
                        "instance_id": instance_id,
                    }
                })
                if "error" in list_result:
                    return {"error": f"Failed to list functions: {list_result['error']}"}

                try:
                    content = list_result.get("content", [])
                    if not content:
                        break
                    raw = json.loads(content[0]["text"])
                    if not isinstance(raw, list) or not raw:
                        break
                    page_data = raw[0].get("data", [])
                    if not page_data:
                        break
                    for f in page_data:
                        if "addr" in f:
                            addrs.append(f["addr"])
                            if "name" in f:
                                addr_names[f["addr"]] = f["name"]
                    # Check if there are more pages
                    next_offset = raw[0].get("next_offset")
                    if next_offset is None or len(page_data) < page_size:
                        break
                    offset = next_offset
                except (json.JSONDecodeError, KeyError, IndexError, TypeError):
                    return {"error": "Failed to parse list_funcs response"}

            if not addrs:
                return {"error": "No functions found in binary"}

        if arguments.get("depth") or arguments.get("string"):
            if decompile_all:
                return {"error": "Choose all or a string/call selection"}
            raw = self.router.route_request("tools/call", {"name": "select_functions", "arguments": {
                "instance_id": instance_id, "roots": addrs, "depth": arguments.get("depth", 0),
                "string": arguments.get("string", ""), "limit": arguments.get("selection_limit", 500)}})
            selection = raw.get("structuredContent") or {}
            if raw.get("isError") or "addrs" not in selection:
                return {"error": "Selection failed", "detail": raw.get("content", raw.get("error"))}
            if selection["truncated"]:
                return {"error": "Selection clipped. Reduce depth or increase selection_limit."}
            addrs = selection["addrs"]
        if not addrs:
            return {"error": "No addresses provided. Pass 'addrs' array or set 'all' to true."}

        # Ensure output directory exists
        os.makedirs(output_dir, exist_ok=True)

        success = 0
        failed = 0
        failed_addrs = []
        files_written = []

        def _call_decompile(addr: str) -> dict:
            """Call decompile and parse MCP content wrapper."""
            raw = self.router.route_request("tools/call", {
                "name": "decompile",
                "arguments": {
                    "addr": addr,
                    **({"compact": True} if arguments.get("compact") else {}),
                    "instance_id": instance_id,
                }
            })
            # Router returns {"content": [{"text": "{\"addr\":...,\"code\":...}"}]}
            try:
                content = raw.get("content", [])
                if content:
                    return json.loads(content[0]["text"])
            except (json.JSONDecodeError, KeyError, IndexError, TypeError):
                pass
            return raw

        if mode == "merged":
            merged_path = os.path.join(output_dir, "decompiled.c")
            with open(merged_path, "w", encoding="utf-8") as f:
                for addr in addrs:
                    decomp = _call_decompile(addr)
                    code = decomp.get("code")
                    if code:
                        name = addr_names.get(addr) or decomp.get("name") or addr
                        f.write(f"// {name} @ {addr}\n")
                        f.write(code)
                        f.write("\n\n")
                        success += 1
                    else:
                        failed += 1
                        failed_addrs.append(addr)
            files_written.append("decompiled.c")
        else:
            # single mode: one file per function
            for addr in addrs:
                decomp = _call_decompile(addr)
                code = decomp.get("code")
                if code:
                    name = addr_names.get(addr) or decomp.get("name") or addr
                    safe_name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name).replace("..", "_")
                    selector = str(addr)
                    if re.fullmatch(r"(?:0[xX])?[0-9a-fA-F]{1,16}", selector):
                        suffix = f"_{selector}.c"
                    else:
                        digest = hashlib.sha256(selector.encode("utf-8")).hexdigest()[:16]
                        suffix = f"_{digest}.c"
                    # Reserve space for the suffix even when the IDB name contains multibyte characters.
                    prefix = safe_name.encode("utf-8")[:255 - len(suffix)].decode("utf-8", errors="ignore")
                    filename = prefix + suffix
                    filepath = os.path.join(output_dir, filename)
                    with open(filepath, "w", encoding="utf-8") as f:
                        f.write(f"// {name} @ {addr}\n")
                        f.write(code)
                        f.write("\n")
                    files_written.append(filename)
                    success += 1
                else:
                    failed += 1
                    failed_addrs.append(addr)

        return {
            "output_dir": output_dir,
            "mode": mode,
            "total": len(addrs),
            "success": success,
            "failed": failed,
            "failed_addrs": failed_addrs[:50],
            "files": files_written[:50],
            "files_total": len(files_written),
        }

    def _refresh_tools(self, *, discover=True) -> int:
        """Use the bundled catalogue unless explicitly refreshing peer extensions."""
        with self._refresh_lock:
            return self._build_tool_cache(discover=discover)

    def _build_tool_cache(self, *, discover=True) -> int:
        cache = copy.deepcopy(database.SCHEMAS)
        from . import read_cache
        cache["cache_control"] = copy.deepcopy(read_cache.CONTROL)
        cache["cache_read"] = copy.deepcopy(read_cache.READ)
        cache["debug_logs"] = copy.deepcopy(debug_logs.SCHEMA)
        cache["server_status"] = copy.deepcopy(STATUS)
        cache["server_update"] = copy.deepcopy(UPDATE)

        # Add management tools
        cache["list_instances"] = {
            "name": "list_instances",
            "description": "List all registered IDA Pro instances with their metadata.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "required": []
            },
            "outputSchema": {
                "type": "object",
                "properties": {
                    "count": {"type": "integer"},
                    "instances": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "id": {"type": "string"},
                                "type": {"type": "string", "description": "gui or idalib"},
                                "binary_name": {"type": "string"},
                                "binary_path": {"type": "string", "description": "Original input file"},
                                "idb_path": {"type": "string", "description": "Opened database path, empty if unknown"},
                                "arch": {"type": "string"},
                                "host": {"type": "string"},
                                "port": {"type": "integer"},
                                "pid": {"type": "integer"},
                                "registered_at": {"type": "string"}
                            },
                            "required": ["id", "type", "binary_name", "binary_path", "idb_path", "arch", "host", "port", "pid", "registered_at"]
                        }
                    }
                },
                "required": ["count", "instances"]
            }
        }

        cache["refresh_tools"] = {
            "name": "refresh_tools",
            "description": "Reload the installed tool catalogue and rediscover IDA extension tools.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "required": []
            }
        }

        cache["analysis_wait"] = {
            "name": "analysis_wait",
            "description": (
                "Drive IDA's auto-analysis to completion on an instance, then return. "
                "CALL THIS ONCE AFTER OPENING A BINARY, BEFORE ANY ANALYSIS WORK: until "
                "analysis settles, the function list, xrefs, strings and decompiler output "
                "are all incomplete - on a 23MB DLL that was 12,885 functions missing. "
                "If it returns finished=false the wait timed out rather than failed - call "
                "it again to keep waiting. NOTE finished reflects IDA's instantaneous "
                "'queues empty' flag, not a permanent latch, so it can read true and then "
                "false again; functions_added reaching 0 across successive calls is the "
                "more durable signal that analysis has settled. "
                "Use analysis_status() for a non-blocking check."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "instance_id": {"type": "string", "description": "Target IDA instance ID (required)"},
                    "timeout_sec": {
                        "type": "number",
                        "description": "Seconds to wait before returning (default 120, max 600)",
                    },
                },
                "required": ["instance_id"],
            },
        }

        cache["compare_binaries"] = {
            "name": "compare_binaries",
            "description": "Compare two IDA instances by diffing their binary metadata, entrypoints, and segments. Takes two instance_id values and returns what is common vs unique to each.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "instance_id_a": {"type": "string", "description": "First instance ID"},
                    "instance_id_b": {"type": "string", "description": "Second instance ID"},
                },
                "required": ["instance_id_a", "instance_id_b"]
            }
        }

        cache["list_cached_outputs"] = {
            "name": "list_cached_outputs",
            "description": "List all cached truncated outputs with cache_id, age, size, and tool name. Use this to find cache IDs for get_cached_output.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "required": []
            }
        }

        cache["get_instructions"] = {
            "name": "get_instructions",
            "description": "Read the recovery guide if the server instructions were truncated. "
                           "Start with no arguments, then pass next_offset as offset until null. "
                           "No IDA instance required.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "offset": {"type": "integer", "minimum": 0, "default": 0,
                               "description": "Zero-based character offset in the guide."},
                    "guide_sha256": {"type": "string", "pattern": "^[0-9a-fA-F]{64}$",
                                     "description": "At offset 0, send only for a complete retained copy. At later offsets pin the digest from page one."},
                    "size": {"type": "integer", "minimum": 1, "maximum": _GUIDE_PAGE_SIZE,
                             "default": _GUIDE_PAGE_SIZE, "description": "Maximum characters per page."},
                },
            },
            "outputSchema": {
                "type": "object",
                "properties": {
                    "offset": {"type": "integer"}, "next_offset": {"type": ["integer", "null"]},
                    "total_chars": {"type": "integer"}, "text": {"type": "string"},
                    "guide_sha256": {"type": "string"}, "not_modified": {"type": "boolean"},
                },
                "required": ["offset", "next_offset", "total_chars", "text"],
            },
        }

        cache["get_cached_output"] = {
            "name": "get_cached_output",
            "description": "Retrieve cached output from a previous tool call that was truncated. Use this to get additional chunks of large responses.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cache_id": {
                        "type": "string",
                        "description": "Cache ID from the truncation notice in the previous response's text content"
                    },
                    "offset": {
                        "type": "integer",
                        "description": "Character offset in the full serialized JSON, starting at 0. Use the offset from the truncation notice to continue its text page."
                    },
                    "size": {
                        "type": "integer",
                        "description": "Number of characters to return (default: 20000, 0 = all remaining)"
                    }
                },
                "required": ["cache_id"]
            }
        }

        cache["decompile_to_file"] = {
            "name": "decompile_to_file",
            "description": "Decompile functions and save results directly to files on disk. "
                "IMPORTANT: Each function requires a separate IDA decompile call. "
                "For large binaries, check function count with list_funcs first before using 'all'. "
                "Hundreds of functions can take minutes; thousands can take much longer.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "addrs": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Function addresses or names to decompile. Single-file-per-function mode bounds filenames and preserves full names in the file headers. Required unless 'all' is true."
                    },
                    "all": {
                        "type": "boolean",
                        "description": "Decompile all functions in the binary (default: false). Uses paginated queries to avoid blocking IDA. When true, 'addrs' is ignored."
                    },
                    "depth": {"type":"integer", "minimum":0, "maximum":50, "description":"Also export callees to this depth."},
                    "string": {"type":"string", "description":"Add functions referencing this string literal substring."},
                    "selection_limit": {"type":"integer", "minimum":1, "maximum":5000, "default":500},
                    "compact": {"type":"boolean", "description":"Lossy view without simple local declarations or primitive casts."},
                    "output_dir": {
                        "type": "string",
                        "description": "Directory to save decompiled files. Must be within the current working directory unless allow_outside_cwd is true."
                    },
                    "mode": {
                        "type": "string",
                        "description": "Output mode: 'single' = one .c file per function (default), 'merged' = all in one file"
                    },
                    "allow_outside_cwd": {
                        "type": "boolean",
                        "description": "Permit output_dir outside the current working directory (default: false)."
                    },
                    "instance_id": {
                        "type": "string",
                        "description": "Target IDA instance ID (required)"
                    }
                },
                "required": ["output_dir", "instance_id"]
            }
        }

        # Register similarity tool schemas (always available; extraction is IDA-side)
        for schema in similarity.SIMILARITY_TOOL_SCHEMAS:
            cache[schema["name"]] = schema.copy()

        # Register idalib management tool schemas (only if IDA Pro with idalib is available)
        from .idalib_manager import is_idalib_available
        if is_idalib_available():
            for schema in idalib_tools.IDALIB_TOOL_SCHEMAS:
                cache[schema["name"]] = schema.copy()

        _SINGLE_THREAD_WARNING = (
            " WARNING: IDA executes on a single main thread. "
            "Long-running operations will block ALL subsequent requests and make IDA unresponsive."
        )

        # Always load static IDA tool schemas so tools are visible even
        # when no IDA instance is connected.
        output_limit_schema = {
            "type": "integer", "minimum": 0, "default": DEFAULT_MAX_OUTPUT_CHARS,
            "description": "Maximum characters in the first JSON page; 0 returns the full result.",
        }
        bundled_tools = _load_static_ida_tools()
        for tool_schema in bundled_tools:
            schema = copy.deepcopy(tool_schema)

            # Require explicit instance_id for all IDA tools (avoid global active instance contention).
            input_schema = schema.get("inputSchema", {}) or {}
            properties = input_schema.get("properties", {}) or {}
            required = input_schema.get("required", []) or []
            properties["max_output_chars"] = output_limit_schema.copy()
            properties["instance_id"] = {
                "type": "string",
                "description": "Target IDA instance ID (required)"
            }
            if "instance_id" not in required:
                required.append("instance_id")
            input_schema["properties"] = properties
            input_schema["required"] = required
            schema["inputSchema"] = input_schema

            # Append warnings to specific tool descriptions
            _file_schema(schema)
            if schema.get("name") == "py_eval":
                _script_schema(schema)
                schema["description"] = (
                    schema.get("description", "") +
                    _SINGLE_THREAD_WARNING +
                    " Do NOT iterate all functions, bulk decompile, or run heavy loops. "
                    "Use decompile_to_file for batch decompilation instead."
                )
            elif schema.get("name") == "list_funcs":
                schema["description"] = (
                    schema.get("description", "") +
                    _SINGLE_THREAD_WARNING +
                    " For large binaries (100K+ functions), use count/offset pagination. "
                    "Avoid count=0 (all) with glob filters on large binaries."
                )

            cache[schema["name"]] = schema

        bundled = set(cache)
        # Discover IDA tools from any available instance (rediscover if needed).
        instances = self.registry.list_instances() if discover else {}
        if discover and not instances:
            discovered = rediscover_instances(self.registry)
            if discovered:
                print(
                    f"[ida-auto-mcp] Auto-discovered {len(discovered)} IDA instance(s) during refresh",
                    file=sys.stderr,
                )
            instances = self.registry.list_instances()

        if instances:
            # Copy tool schemas from the first responsive instance. Routing always requires instance_id.
            ida_tools = self._extension_catalogue(instances)

            for tool in ida_tools:
                # Extensions must not shadow local management or bundled tools.
                if tool.get("name") in cache:
                    continue
                tool_schema = copy.deepcopy(tool)
                input_schema = tool_schema.get("inputSchema", {}) or {}
                properties = input_schema.get("properties", {}) or {}
                required = input_schema.get("required", []) or []

                # Add instance_id parameter (required)
                properties["max_output_chars"] = output_limit_schema.copy()
                properties["instance_id"] = {
                    "type": "string",
                    "description": "Target IDA instance ID (required)"
                }
                if "instance_id" not in required:
                    required.append("instance_id")

                input_schema["properties"] = properties
                input_schema["required"] = required
                tool_schema["inputSchema"] = input_schema

                # Append warnings to specific tool descriptions
                _file_schema(tool_schema)
                if tool.get("name") == "py_eval":
                    _script_schema(tool_schema)
                    tool_schema["description"] = (
                        tool_schema.get("description", "") +
                        _SINGLE_THREAD_WARNING +
                        " Do NOT iterate all functions, bulk decompile, or run heavy loops. "
                        "Use decompile_to_file for batch decompilation instead."
                    )
                elif tool.get("name") == "list_funcs":
                    tool_schema["description"] = (
                        tool_schema.get("description", "") +
                        _SINGLE_THREAD_WARNING +
                        " For large binaries (100K+ functions), use count/offset pagination. "
                        "Avoid count=0 (all) with glob filters on large binaries."
                    )

                cache[tool_schema["name"]] = tool_schema

        # MCP spec expects outputSchema to be an object schema.
        # Some clients validate all advertised tools; keep schemas conservative.
        for tool_schema in cache.values():
            os = tool_schema.get("outputSchema")
            if not os:
                tool_schema["outputSchema"] = {"type": "object"}
                continue
            if os.get("type") != "object":
                tool_schema["outputSchema"] = {
                    "type": "object",
                    "properties": {"result": os},
                    "required": ["result"],
                }

        # Publish in one rebind. Readers (tools/list, _coerce_structured_for_schema)
        # run on stdio worker threads, so they must never observe a partially
        # populated cache: they either see the whole old dict or the whole new one.
        self._extension_names = set(cache) - bundled
        self._tool_cache = cache
        self._cache_valid = True
        return len(cache)

    def _extension_catalogue(self, instances):
        """Query independent registered peers in bounded waves, preserving priority."""
        from concurrent.futures import ThreadPoolExecutor

        peers = []
        seen = set()
        for key in sorted(instances):
            info = instances[key]
            endpoint = (info.get("host", "127.0.0.1"), info.get("port"))
            if endpoint not in seen:
                peers.append(info)
                seen.add(endpoint)
        if len(peers) == 1:
            return self._discover_ida_tools(peers[0])
        pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="ida-catalogue")
        try:
            for start in range(0, len(peers), 4):
                for tools in pool.map(self._discover_ida_tools, peers[start:start + 4]):
                    if tools:
                        return tools
            return []
        finally:
            # Slow lower-priority peers must not delay a successful refresh.
            pool.shutdown(wait=False, cancel_futures=True)

    def _discover_ida_tools(self, instance_info: dict) -> list[dict]:
        """Discover tools from an IDA instance.

        Args:
            instance_info: Instance metadata

        Returns:
            List of tool schemas
        """
        import http.client

        from .registry import ALLOWED_HOSTS

        host = instance_info.get("host", "127.0.0.1")
        port = instance_info.get("port")

        # Security: only connect to localhost instances
        if host not in ALLOWED_HOSTS:
            return []

        conn = None
        try:
            conn = http.client.HTTPConnection(host, port, timeout=2.0)
            request_body = json.dumps({
                "jsonrpc": "2.0",
                "method": "tools/list",
                "id": 1
            })
            conn.request("POST", "/mcp", request_body, {"Content-Type": "application/json"})
            response = conn.getresponse()
            response_data = json.loads(response.read().decode())

            tools = response_data.get("result", {}).get("tools")
            if not isinstance(tools, list):
                return []
            return [tool for tool in tools if isinstance(tool, dict)
                    and isinstance(tool.get("name"), str) and tool["name"]
                    and isinstance(tool.get("inputSchema", {}), dict)
                    and isinstance(tool.get("inputSchema", {}).get("properties", {}), dict)
                    and isinstance(tool.get("inputSchema", {}).get("required", []), list)]

        except Exception as e:
            _diagnostic(f"[ida-auto-mcp] Failed to discover tools from instance: {e}", file=sys.stderr)
            return []
        finally:
            if conn is not None:
                conn.close()  # always release the socket, even on error

    def prepare(self):
        """Prepare local schemas before consuming any client input."""
        self._refresh_tools(discover=False)

    def run(self, shared=None, *, prepared=False):
        """Start the regular stdio transport or a shared local host."""
        if not prepared:
            self.prepare()
        _diagnostic(f"[ida-auto-mcp] Server starting with {len(self._tool_cache)} tools",
              file=sys.stderr)

        # Run server with stdio transport (idalib cleanup via atexit in IdalibManager)
        if shared:
            from .shared import host
            host(self.server, shared)
        else:
            # A pipeline may half-close stdin and still read its outstanding replies.
            self.server.stdio(drain=True)


def serve(registry_path: str | None = None, idalib_python: str | None = None, *, shared=None, _startup_stage=None):
    """Start the ida-auto-mcp server.

    Args:
        registry_path: Optional custom registry path
        idalib_python: Python executable with idapro installed (for headless)
    """
    try:
        from .filelock import FileLockTimeout
        server = None
        for delay in (.1, .3, None):
            try:
                if server is None:
                    if _startup_stage:
                        _startup_stage("construct")
                    server = IdaAutoMcpServer(registry_path, idalib_python=idalib_python)
                if _startup_stage:
                    _startup_stage("prepare")
                server.prepare()
                break
            except (FileLockTimeout, OSError) as exc:
                if delay is None:
                    raise
                _diagnostic(f"[ida-auto-mcp {os.getpid()}] startup retry in {delay}s: {exc}", file=sys.stderr, flush=True)
                time.sleep(delay)
        if _startup_stage:
            _startup_stage("transport")
        server.run(shared=shared, prepared=True)
    except Exception as exc:
        _diagnostic(f"[ida-auto-mcp {os.getpid()}] stdio failed: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
        raise
