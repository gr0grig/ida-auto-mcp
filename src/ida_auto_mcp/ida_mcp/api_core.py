"""Core API Functions - IDB metadata and basic queries"""

import os
import re
import time
from typing import Annotated, Optional

import ida_auto
import ida_funcs
import ida_hexrays
import ida_ida
import ida_loader
import ida_kernwin
import idaapi
import idautils
import ida_nalt
import ida_typeinf
import ida_segment
import idc

from . import compat
from .rpc import tool, unsafe
from .sync import idasync, tool_timeout

# Cached strings list: [(ea, text), ...]
_strings_cache: list[tuple[int, str]] | None = None

# Cached function list: [Function(...), ...]
_funcs_cache: list["Function"] | None = None

# Cached function query metadata: [{addr, name, size, size_int, has_type}, ...]
_funcs_query_cache: list[dict] | None = None

# Cached globals list: [Global(...), ...]
_globals_cache: list["Global"] | None = None


_cache_times = {}
_cache_generation = None


def _check_cache_generation():
    # Bulk writes such as ida_bytes.put_bytes advance this counter without
    # sending byte_patched. Check it before returning any cached view.
    global _cache_generation
    current = ida_ida.inf_get_database_change_count()
    if current != _cache_generation:
        if _cache_generation is not None:
            reset_caches()
        _cache_generation = current


def _observe_cache_changes():
    """Install once per runtime on first use, including in an IDALib worker."""
    base = getattr(idaapi, "IDB_Hooks", None)
    if not isinstance(base, type):
        return
    from .rpc import MCP_SERVER
    old = getattr(MCP_SERVER, "_metadata_watch", None)
    if old is not None and getattr(old, "owner", None) is reset_caches:
        return

    def dirty(*args):
        publisher = getattr(MCP_SERVER,"_read_generation",None)
        if publisher is not None:
            publisher.invalidate()
        MCP_SERVER._scan_epoch = getattr(MCP_SERVER, "_scan_epoch", 0) + 1
        reset_caches()
        return 0

    events = ("renamed func_added func_deleted deleting_func func_updated set_func_start set_func_end "
              "func_tail_appended func_tail_deleted ti_changed byte_patched destroyed_items make_code "
              "make_data segm_added segm_deleted segm_moved allsegs_moved auto_empty_finally "
              "op_type_changed local_types_changed cmt_changed extra_cmt_changed "
              "frame_udm_created frame_udm_deleted frame_udm_changed frame_udm_renamed "
              "ending_undo ending_redo closebase")
    def close(*args):
        from .sync import clear_integrity_history
        from .api_decomp_scan import _warm_state
        clear_integrity_history()
        _warm_state.clear()
        plans = getattr(MCP_SERVER,"_knowledge_plans",None)
        if plans is not None:
            plans.clear()
        return dirty()

    callbacks = dict.fromkeys(events.split(), dirty)
    def changed(*args):
        from .api_decomp_scan import _warm_state
        _warm_state.clear()
        return dirty()

    def inferred(self, ea, *args):
        from .api_decomp_scan import _warm_state
        whole = _warm_state.get("whole")
        if whole and whole.get("priming") and "inferred" in whole:
            whole["inferred"].add(ea)
            if "active" in whole:
                whole["inferred"].add(whole["active"])
        return dirty()

    def typed(self, ea, *args):
        return changed() if ida_nalt.is_userti(ea) else inferred(self, ea)

    for event in ("byte_patched", "func_added", "func_deleted", "set_func_start", "set_func_end",
                  "func_tail_appended", "func_tail_deleted", "ending_undo", "ending_redo"):
        callbacks[event] = changed
    for event in ("frame_udm_created", "frame_udm_deleted", "frame_udm_changed", "frame_udm_renamed"):
        callbacks[event] = inferred

    def added(*args):
        from .api_decomp_scan import _warm_state
        whole = _warm_state.get("whole")
        if not whole or not whole.get("priming"):
            return changed()
        # A decompilation may discover a new function before the cursor.
        # Keep only completed addresses. The primer will revisit the index.
        _warm_state.clear()
        _warm_state["whole"] = whole
        whole["grew"] = True
        return dirty()

    callbacks["func_added"] = added
    callbacks["ti_changed"] = typed
    callbacks["closebase"] = close
    watch = type("MetadataWatch", (base,), callbacks)()
    watch.owner = reset_caches
    watch.callback_codes = tuple(fn.__code__ for fn in set(callbacks.values()))
    if watch.hook():
        if old is not None:
            old.unhook()
            if getattr(old, "views", None):
                old.views.unhook()
        MCP_SERVER._metadata_watch = watch


def _cache_status():
    _check_cache_generation()
    now = time.monotonic()
    return {key: dict(cache_dirty=value is None,
                      cache_age_sec=None if value is None else round(now - _cache_times.get(key, now), 3))
            for key, value in (("strings", _strings_cache), ("functions", _funcs_cache), ("globals", _globals_cache))}


def reset_caches():
    """Discard metadata on database switches without scanning an unfinished IDB."""
    invalidate_funcs_cache()
    invalidate_globals_cache()
    invalidate_strings_cache()


def _get_strings_cache() -> list[tuple[int, str]]:
    """Get cached strings, building cache on first access."""
    global _strings_cache
    _check_cache_generation()
    if _strings_cache is None:
        rows = [(s.ea, str(s)) for s in idautils.Strings() if s is not None]
        if not ida_auto.auto_is_ok():
            return rows
        _observe_cache_changes()
        _cache_times["strings"] = time.monotonic()
        _strings_cache = rows
    return _strings_cache


def invalidate_strings_cache():
    """Clear the strings cache (call after IDB changes)."""
    global _strings_cache
    _strings_cache = None


def _get_funcs_cache() -> list["Function"]:
    """Get cached function list, building cache on first access."""
    global _funcs_cache
    _check_cache_generation()
    if _funcs_cache is None:
        rows = [get_function(addr) for addr in idautils.Functions()]
        if not ida_auto.auto_is_ok():
            return rows
        _observe_cache_changes()
        _cache_times["functions"] = time.monotonic()
        _funcs_cache = rows
    return _funcs_cache


def _get_funcs_query_cache() -> list[dict]:
    """Lightweight func_query rows derived from the warm functions cache.

    Reuses _funcs_cache (addr/name/size) and only adds size_int, so it does
    NO per-function IDA calls and stays fast even on 100K+ function binaries.
    has_type is intentionally NOT precomputed here (a get_tinfo() per function
    would re-introduce a full scan that times out); func_query computes it
    lazily only for the rows it actually returns or filters on. Invalidated
    together with _funcs_cache.
    """
    global _funcs_query_cache
    _check_cache_generation()
    if _funcs_query_cache is None:
        rows: list[dict] = []
        for fn in _get_funcs_cache():
            try:
                size_int = int(fn["size"], 16)
            except (KeyError, ValueError, TypeError):
                size_int = 0
            rows.append({
                "addr": fn["addr"], "name": fn["name"],
                "size": fn["size"], "size_int": size_int,
            })
        if _funcs_cache is None:
            return rows
        _funcs_query_cache = rows
    return _funcs_query_cache


def invalidate_funcs_cache():
    """Clear the function caches (call after function changes)."""
    global _funcs_cache, _funcs_query_cache
    _funcs_cache = None
    _funcs_query_cache = None


def _get_globals_cache() -> list["Global"]:
    """Get cached globals list, building cache on first access."""
    global _globals_cache
    _check_cache_generation()
    if _globals_cache is None:
        rows = []
        for addr, name in idautils.Names():
            if not idaapi.get_func(addr) and name is not None:
                rows.append(Global(addr=hex(addr), name=name))
        if not ida_auto.auto_is_ok():
            return rows
        _observe_cache_changes()
        _cache_times["globals"] = time.monotonic()
        _globals_cache = rows
    return _globals_cache


def invalidate_globals_cache():
    """Clear the globals cache (call after data changes)."""
    global _globals_cache
    _globals_cache = None


def init_caches():
    """Explicitly warm the caches after analysis."""
    t0 = time.perf_counter()
    strings = _get_strings_cache()
    t1 = time.perf_counter()
    print(f"[MCP] Cached {len(strings)} strings in {(t1-t0)*1000:.0f}ms")

    funcs = _get_funcs_cache()
    t2 = time.perf_counter()
    print(f"[MCP] Cached {len(funcs)} functions in {(t2-t1)*1000:.0f}ms")

    globals_ = _get_globals_cache()
    t3 = time.perf_counter()
    print(f"[MCP] Cached {len(globals_)} globals in {(t3-t2)*1000:.0f}ms")


@tool
@idasync
@tool_timeout(120.0)
def refresh_caches() -> dict:
    """Force-refresh all caches (strings, functions, globals)."""
    reset_caches()

    t0 = time.perf_counter()
    strings = _get_strings_cache()
    t1 = time.perf_counter()
    funcs = _get_funcs_cache()
    t2 = time.perf_counter()
    globals_ = _get_globals_cache()
    t3 = time.perf_counter()

    return {
        "strings": len(strings),
        "functions": len(funcs),
        "globals": len(globals_),
        "time_ms": round((t3 - t0) * 1000),
    }


from .utils import (
    Metadata,
    Function,
    ConvertedNumber,
    Global,
    Import,
    String,
    Segment,
    Page,
    NumberConversion,
    ListQuery,
    get_image_size,
    parse_address,
    resolve_function_name,
    normalize_list_input,
    normalize_dict_list,
    get_function,
    paginate,
    pattern_filter,
)
from .sync import IDAError


# ============================================================================
# Core API Functions
# ============================================================================


def _parse_func_query(query: str) -> int:
    """Fast path for common function query patterns. Returns ea or BADADDR."""
    q = query.strip()

    # 0x<hex> - direct address
    if q.startswith("0x") or q.startswith("0X"):
        try:
            return int(q, 16)
        except ValueError:
            pass

    # sub_<hex> - IDA auto-named function
    if q.startswith("sub_"):
        try:
            return int(q[4:], 16)
        except ValueError:
            pass

    return idaapi.BADADDR


@tool
@idasync
def lookup_funcs(
    queries: Annotated[list[str] | str, "Address(es) or name(s)"],
) -> list[dict]:
    """Resolve functions by address or by name; the form is auto-detected.

    Accepts 0x-prefixed addresses, sub_XXXX names, or exact IDB names. Also accepts the undecorated C name from pseudocode when IDA confirms the typed function's spelling."""
    queries = normalize_list_input(queries)

    # Treat empty/"*" as "all functions" - but add limit
    if not queries or (len(queries) == 1 and queries[0] in ("*", "")):
        all_funcs = []
        for addr in idautils.Functions():
            all_funcs.append(get_function(addr))
            if len(all_funcs) >= 1000:
                break
        return [{"query": "*", "fn": fn, "error": None} for fn in all_funcs]

    results = []
    for query in queries:
        try:
            # Fast path: 0x<ea> or sub_<ea>
            ea = _parse_func_query(query)

            # Slow path: name lookup
            if ea == idaapi.BADADDR:
                ea = resolve_function_name(query.strip())

            if ea != idaapi.BADADDR:
                func = get_function(ea, raise_error=False)
                if func:
                    results.append({"query": query, "fn": func, "error": None})
                else:
                    results.append(
                        {"query": query, "fn": None, "error": "Not a function"}
                    )
            else:
                results.append({"query": query, "fn": None, "error": "Not found"})
        except Exception as e:
            results.append({"query": query, "fn": None, "error": str(e)})

    return results


@tool
def int_convert(
    inputs: Annotated[
        list[NumberConversion] | NumberConversion,
        "Convert numbers to various formats (hex, decimal, binary, ascii)",
    ],
) -> list[dict]:
    """Convert numbers between hex, decimal, binary and ASCII, in batch.

    Pure computation — no IDB access, so it needs no instance state."""
    inputs = normalize_dict_list(inputs, lambda s: {"text": s, "size": 64})

    results = []
    for item in inputs:
        text = item.get("text", "")
        size = item.get("size")

        try:
            value = int(text, 0)
        except ValueError:
            results.append(
                {"input": text, "result": None, "error": f"Invalid number: {text}"}
            )
            continue

        if not size:
            size = 0
            n = abs(value)
            while n:
                size += 1
                n >>= 1
            size += 7
            size //= 8

        try:
            bytes_data = value.to_bytes(size, "little", signed=True)
        except OverflowError:
            results.append(
                {
                    "input": text,
                    "result": None,
                    "error": f"Number {text} is too big for {size} bytes",
                }
            )
            continue

        ascii_str = ""
        for byte in bytes_data.rstrip(b"\x00"):
            if byte >= 32 and byte <= 126:
                ascii_str += chr(byte)
            else:
                ascii_str = None
                break

        results.append(
            {
                "input": text,
                "result": ConvertedNumber(
                    decimal=str(value),
                    hexadecimal=hex(value),
                    bytes=bytes_data.hex(" "),
                    ascii=ascii_str,
                    binary=bin(value),
                ),
                "error": None,
            }
        )

    return results


@tool
@idasync
def list_funcs(
    queries: Annotated[
        list[ListQuery] | ListQuery | str,
        "List functions with optional filtering and pagination",
    ],
) -> list[Page[Function]]:
    """List functions in the binary, paginated.

    Requires auto-analysis to be finished — call analysis_wait() first on a
    freshly opened binary or this returns a partial list. On large binaries use
    count/offset rather than fetching everything; count=0 with a glob filter is
    a full scan."""
    queries = normalize_dict_list(
        queries, lambda s: {"offset": 0, "count": 50, "filter": s}
    )
    all_functions = _get_funcs_cache()

    results = []
    for query in queries:
        offset = query.get("offset", 0)
        count = query.get("count", 100)
        filter_pattern = query.get("filter", "")

        # Treat empty/"*" filter as "all"
        if filter_pattern in ("", "*"):
            filter_pattern = ""

        filtered = pattern_filter(all_functions, filter_pattern, "name")
        results.append(paginate(filtered, offset, count))

    return results


@tool
@idasync
def list_globals(
    queries: Annotated[
        list[ListQuery] | ListQuery | str,
        "List global variables with optional filtering and pagination",
    ],
) -> list[Page[Global]]:
    """List global variables (non-function named addresses), paginated.

    Requires auto-analysis to be finished — call analysis_wait() first on a
    freshly opened binary or names will still be missing."""
    queries = normalize_dict_list(
        queries, lambda s: {"offset": 0, "count": 50, "filter": s}
    )
    all_globals = _get_globals_cache()

    results = []
    for query in queries:
        offset = query.get("offset", 0)
        count = query.get("count", 100)
        filter_pattern = query.get("filter", "")

        # Treat empty/"*" filter as "all"
        if filter_pattern in ("", "*"):
            filter_pattern = ""

        filtered = pattern_filter(all_globals, filter_pattern, "name")
        results.append(paginate(filtered, offset, count))

    return results


@tool
@idasync
def imports(
    offset: Annotated[int, "Offset"],
    count: Annotated[int, "Count (0=all)"],
) -> Page[Import]:
    """List imported functions grouped by source module.

    Useful early: the import set is a fast signal of what a binary can do
    (networking, crypto, process injection) before you decompile anything."""
    nimps = ida_nalt.get_import_module_qty()

    rv = []
    for i in range(nimps):
        module_name = ida_nalt.get_import_module_name(i)
        if not module_name:
            module_name = "<unnamed>"

        def imp_cb(ea, symbol_name, ordinal, acc):
            if not symbol_name:
                symbol_name = f"#{ordinal}"
            acc += [Import(addr=hex(ea), imported_name=symbol_name, module=module_name)]
            return True

        def imp_cb_w_context(ea, symbol_name, ordinal):
            return imp_cb(ea, symbol_name, ordinal, rv)

        ida_nalt.enum_import_names(i, imp_cb_w_context)

    return paginate(rv, offset, count)


@tool
@idasync
def find_regex(
    pattern: Annotated[str, "Regex pattern to search for in strings"],
    limit: Annotated[int, "Max matches (default: 30, max: 500)"] = 30,
    offset: Annotated[int, "Skip first N matches (default: 0)"] = 0,
) -> dict:
    """Search strings with case-insensitive regex patterns"""
    if limit <= 0:
        limit = 30
    if limit > 500:
        limit = 500

    # Security: limit regex pattern length to prevent ReDoS
    if len(pattern) > 500:
        from .sync import IDAError
        raise IDAError("Regex pattern too long: maximum 500 characters")

    matches = []
    try:
        regex = re.compile(pattern, re.IGNORECASE)
    except re.error as e:
        from .sync import IDAError
        raise IDAError(f"Invalid regex pattern: {e}")
    strings = _get_strings_cache()

    skipped = 0
    more = False
    for ea, text in strings:
        if regex.search(text):
            if skipped < offset:
                skipped += 1
                continue
            if len(matches) >= limit:
                more = True
                break
            matches.append({"addr": hex(ea), "string": text})

    return {
        "n": len(matches),
        "matches": matches,
        "cursor": {"next": offset + limit} if more else {"done": True},
    }


# ============================================================================
# Server Health & Warmup
# ============================================================================


_SERVER_START_TIME = time.time()


def _build_health_payload() -> dict:
    """Build health/readiness snapshot."""
    from .rpc import MCP_SERVER
    path = idc.get_idb_path() if hasattr(idc, "get_idb_path") else ""
    module = ida_nalt.get_root_filename() or ""
    return {
        "status": "ok",
        "plugin_version": MCP_SERVER.version,
        "ida_version": compat.SDK.kernel,
        "sdk_adapter": compat.SDK.name,
        "uptime_sec": round(time.time() - _SERVER_START_TIME, 1),
        "idb_path": path,
        "module": module,
        # auto_is_ok() is "are all queues empty", i.e. True once analysis has
        # finished. This was negated, so the field reported the opposite of the
        # truth in both directions and agents proceeded on a half-analysed IDB.
        "auto_analysis_ready": bool(ida_auto.auto_is_ok()),
        "hexrays_ready": bool(ida_hexrays.init_hexrays_plugin()),
        "metadata_caches": _cache_status(),
        "strings_cache_ready": _strings_cache is not None,
        "strings_cache_size": len(_strings_cache) if _strings_cache else 0,
    }


@tool
@idasync
def server_health(
    identity_only: Annotated[bool, "Return IDB path, stored input fingerprint, bitness, image base, function count and analysis readiness only"] = False,
) -> dict:
    """Health/ready probe for MCP server and current IDB state. Returns
    plugin version, IDA version, SDK adapter, uptime, IDB path, analysis status, Hex-Rays availability and
    strings cache state."""
    if identity_only:
        from ..identity import read_input_fingerprint
        return dict(idb_path=idc.get_idb_path(), module=ida_nalt.get_root_filename(),
                    input_fingerprint=read_input_fingerprint(),
                    bits=64 if ida_ida.inf_is_64bit() else 32 if ida_ida.inf_is_32bit_exactly() else 16,
                    image_base=hex(ida_nalt.get_imagebase()), function_count=ida_funcs.get_func_qty(),
                    auto_analysis_ready=bool(ida_auto.auto_is_ok()))
    return _build_health_payload()


@tool
def plugin_update(action: Annotated[str, "check, install or reload"] = "check") -> dict:
    """Download the latest stable GitHub release ZIP to check its version. install
    activates newer tools in this worker. reload swaps in the installed code
    without network access. No dialogs or database restart. Restart the central
    MCP server separately for changes to its own code."""
    from ida_auto_mcp import updater
    from .sync import _sync_wrapper
    from .rpc import MCP_SERVER
    from .zeromcp.jsonrpc import get_current_cancel_event, RequestCancelledError

    listener = MCP_SERVER._http_server
    event = get_current_cancel_event()

    def commit():
        if event is not None and event.is_set():
            raise RequestCancelledError("Update cancelled")
        if listener is None or listener is not MCP_SERVER._http_server:
            raise RuntimeError("The selected IDA session has changed")
        return updater.apply(action, prepared, MCP_SERVER, from_request=True)

    try:
        prepared = updater.prepare(action)
        if action == "check":
            return updater.apply(action, prepared, MCP_SERVER)
        # Observe cancellation before activation. A profiling timeout must
        # never interrupt the atomic pointer/registry change halfway through.
        return _sync_wrapper(commit)
    except RequestCancelledError:
        raise
    except Exception as exc:
        raise IDAError(f"Plugin update failed: {exc}") from exc


_AUTO_STATE_NAMES = {
    "AU_NONE": "idle",
    "AU_UNK": "reanalysing unexplored bytes",
    "AU_CODE": "converting to instructions",
    "AU_WEAK": "converting to instructions (weak)",
    "AU_PROC": "creating functions",
    "AU_TAIL": "adding function tails",
    "AU_FCHUNK": "finding function chunks",
    "AU_USED": "reanalysing dependent instructions",
    "AU_TYPE": "applying type information",
    "AU_LIBF": "identifying library functions",
    "AU_CHLB": "identifying library functions (delayed)",
    "AU_FINAL": "final analysis pass",
}


def _auto_state_label(finished: bool) -> str:
    """Human-readable name of whatever the autoanalyser is doing right now.

    Note this runs on the IDA main thread, which is exactly what IDA borrows
    back from the analyser to service our request — so get_auto_state() very
    often reads AU_NONE even with work still queued. Report that as "queued"
    rather than "idle", which would contradict finished=False.
    """
    if finished:
        return "idle"
    try:
        state = ida_auto.get_auto_state()
    except Exception:
        return "unknown"
    if state == getattr(ida_auto, "AU_NONE", 0):
        return "queued (paused while servicing this request)"
    for const, label in _AUTO_STATE_NAMES.items():
        if const == "AU_NONE":
            continue
        value = getattr(ida_auto, const, None)
        if value is not None and state == value:
            return label
    return f"running (state={state})"


@tool
@idasync
def analysis_status() -> dict:
    """Check whether IDA's auto-analysis has work outstanding. Non-blocking.

    On a freshly opened binary, analysis runs in the background and the function
    list, xrefs, strings and decompiler output are all INCOMPLETE until it
    settles. Check this before drawing conclusions from a first pass, and use
    analysis_wait() to drive it to completion.

    `queue_empty` is a SNAPSHOT, not a latch. It reports IDA's auto_is_ok() at
    this instant — "are the analysis queues empty right now". IDA re-queues work
    as it goes, so the value can read True and then False again moments later;
    observed live on a 23MB DLL. Read it as:

      queue_empty=False -> definitely still working, do not trust results yet
      queue_empty=True  -> nothing queued at this instant; combine with a stable
                           function_count across calls before treating analysis
                           as done

    `finished` is kept as an alias of `queue_empty` for compatibility and
    carries the same caveat."""
    queue_empty = bool(ida_auto.auto_is_ok())
    return {
        "queue_empty": queue_empty,
        # Alias: same snapshot value, same caveat. Not a completion latch.
        "finished": queue_empty,
        "state": _auto_state_label(queue_empty),
        "function_count": ida_funcs.get_func_qty(),
        "hint": (
            "No analysis queued at this instant. This is a snapshot, not a "
            "guarantee — confirm function_count has stopped changing before "
            "treating the database as fully analysed."
            if queue_empty
            else "Analysis still has work queued — call analysis_wait() before relying on results."
        ),
    }


@tool
@idasync
@tool_timeout(300.0)
def analysis_step(
    max_sec: Annotated[float, "Seconds to spend driving analysis (default 5, max 30)"] = 5.0,
) -> dict:
    """Drive IDA's auto-analysis queue for a bounded slice, then return.

    Prefer analysis_wait(), which calls this in a loop with a real timeout.

    IDA's background analysis stalls short of completion: measured on a 23MB
    DLL it climbed to 73,928 functions on its own and then sat there, never
    flipping auto_is_ok(). Something has to drain the residual queue.

    Stepping one address at a time keeps each call bounded by max_sec, so the
    instance stays responsive through the long bulk phase. Once the range is
    drained this makes one closing auto_wait() call, which is unbounded and is
    the only thing that actually flips auto_is_ok() — see the comment below.
    That final slice therefore runs past max_sec.
    """
    budget = max(0.0, min(float(max_sec), 30.0))
    lo, hi = compat.inf_get_min_ea(), compat.inf_get_max_ea()
    before = ida_funcs.get_func_qty()
    t0 = time.perf_counter()
    deadline = time.monotonic() + budget

    steps = 0
    drained = False
    finalized = False
    while time.monotonic() < deadline:
        if ida_auto.auto_is_ok():
            break
        if not ida_auto.auto_make_step(lo, hi):
            # Range drained, but auto_is_ok() can still be False: there is a
            # closing pass that only auto_wait() performs. Measured on a 23MB
            # DLL, stepping produced all 73,929 functions and left the flag
            # False; one auto_wait() then took 34.5s, added zero functions, and
            # flipped it. So the last slice runs long by design — it is the only
            # way to reach a genuine "analysis finished".
            drained = True
            ida_auto.auto_wait()
            finalized = True
            break
        steps += 1

    finished = bool(ida_auto.auto_is_ok())
    after = ida_funcs.get_func_qty()
    return {
        "finished": finished,
        "steps": steps,
        "drained_range": drained,
        "finalized": finalized,
        "elapsed_sec": round(time.perf_counter() - t0, 2),
        "function_count": after,
        "functions_added": after - before,
        "state": _auto_state_label(finished),
    }


@tool
@idasync
def server_warmup(
    wait_auto_analysis: Annotated[bool, "Wait for auto analysis queue"] = True,
    build_caches: Annotated[bool, "Build core caches (currently strings)"] = True,
    init_hexrays: Annotated[bool, "Initialize Hex-Rays decompiler plugin"] = True,
) -> dict:
    """Warm up IDA subsystems to reduce first-call latency. Call after
    connecting to a new instance to ensure analysis is complete and caches
    are populated before running tools."""
    steps = []

    if wait_auto_analysis:
        t0 = time.perf_counter()
        ida_auto.auto_wait()
        steps.append({"step": "auto_wait", "ok": True,
                       "ms": round((time.perf_counter() - t0) * 1000, 2)})

    if build_caches:
        t0 = time.perf_counter()
        init_caches()
        steps.append({"step": "init_caches", "ok": True,
                       "ms": round((time.perf_counter() - t0) * 1000, 2)})

    if init_hexrays:
        t0 = time.perf_counter()
        ok = bool(ida_hexrays.init_hexrays_plugin())
        step: dict = {"step": "init_hexrays", "ok": ok,
                       "ms": round((time.perf_counter() - t0) * 1000, 2)}
        if not ok:
            step["error"] = "Hex-Rays unavailable"
        steps.append(step)

    return {
        "ok": all(bool(s.get("ok")) for s in steps),
        "steps": steps,
        "health": _build_health_payload(),
    }


# ============================================================================
# Rich Queries
# ============================================================================


def _collect_imports() -> list[dict]:
    """Collect all imports into a flat list for filtering."""
    rv: list[dict] = []
    nimps = ida_nalt.get_import_module_qty()
    for i in range(nimps):
        module_name = ida_nalt.get_import_module_name(i) or "<unnamed>"
        collected: list[tuple[int, str]] = []

        def imp_cb(ea: int, symbol_name: str | None, ordinal: int) -> bool:
            name = symbol_name if symbol_name else f"#{ordinal}"
            collected.append((ea, name))
            return True

        ida_nalt.enum_import_names(i, imp_cb)
        for ea, name in collected:
            rv.append({"addr": hex(ea), "imported_name": name, "module": module_name})
    return rv


@tool
@idasync
@tool_timeout(60.0)
def func_query(
    queries: Annotated[list[dict] | dict,
        "Function query: filter, name_regex, min_size, max_size, has_type, library, sort_by, descending, offset, count"],
) -> list[dict]:
    """Query functions with richer filtering than list_funcs. Supports regex
    name filter, size range, type filter, sort by size/name/addr, and pagination.
    Example: {name_regex: 'crypt', min_size: 100, sort_by: 'size', descending: true}"""
    queries = normalize_dict_list(queries)

    # Shared, cached metadata — must not be mutated in place below.
    all_functions = _get_funcs_query_cache()

    # has_type is resolved lazily: a get_tinfo() per function over the whole
    # binary would time out on 100K+ function targets. Reuse one tinfo_t.
    _tif = ida_typeinf.tinfo_t()

    def _has_type(row: dict) -> bool:
        try:
            return bool(ida_nalt.get_tinfo(_tif, int(row["addr"], 16)))
        except (ValueError, TypeError):
            return False

    results = []
    for query in queries:
        offset = query.get("offset", 0)
        count = query.get("count", 50)
        sort_by = query.get("sort_by", "addr")
        descending = bool(query.get("descending", False))
        if sort_by not in ("addr", "name", "size"):
            sort_by = "addr"

        filtered = all_functions
        name_filter = query.get("filter", "")
        if name_filter:
            filtered = pattern_filter(filtered, name_filter, "name")

        name_regex = query.get("name_regex", "")
        if name_regex:
            try:
                compiled = re.compile(name_regex)
                filtered = [f for f in filtered if compiled.search(f["name"])]
            except re.error:
                pass

        min_size = query.get("min_size")
        if min_size is not None:
            filtered = [f for f in filtered if f["size_int"] >= int(min_size)]
        max_size = query.get("max_size")
        if max_size is not None:
            filtered = [f for f in filtered if f["size_int"] <= int(max_size)]

        if "library" in query:
            filtered = [row for row in filtered if bool(ida_funcs.get_func(int(row["addr"], 16)).flags
                                                       & ida_funcs.FUNC_LIB) == query["library"]]

        # has_type filter: compute only for the already name/size-narrowed set.
        if "has_type" in query:
            want = bool(query["has_type"])
            filtered = [f for f in filtered if _has_type(f) is want]

        # Copy before sorting in place when no filter narrowed the shared cache.
        if filtered is all_functions:
            filtered = list(filtered)

        if sort_by == "name":
            filtered.sort(key=lambda f: f["name"].lower(), reverse=descending)
        elif sort_by == "size":
            filtered.sort(key=lambda f: f["size_int"], reverse=descending)
        else:
            filtered.sort(key=lambda f: int(f["addr"], 16), reverse=descending)

        page = paginate(filtered, offset, count)
        # Resolve has_type only for the returned page (≤ count rows).
        page["data"] = [
            {**{k: v for k, v in item.items() if k != "size_int"},
             "has_type": _has_type(item)}
            for item in page["data"]
        ]
        results.append(page)

    return results


@tool
@idasync
def imports_query(
    queries: Annotated[list[dict] | dict,
        "Import query: filter (import name pattern), module (module name pattern), offset, count"],
) -> list[dict]:
    """Query imports with module and name filters. Example:
    {module: 'kernel32', filter: '*File*'} to find all kernel32 file I/O imports."""
    queries = normalize_dict_list(queries)
    all_imports = _collect_imports()
    results = []

    for query in queries:
        filtered = all_imports
        name_filter = query.get("filter", "")
        module_filter = query.get("module", "")

        if name_filter:
            filtered = pattern_filter(filtered, name_filter, "imported_name")
        if module_filter:
            filtered = pattern_filter(filtered, module_filter, "module")

        results.append(paginate(filtered, query.get("offset", 0), query.get("count", 100)))

    return results


@tool
@idasync
@tool_timeout(240.0)
def idb_save(
    path: Annotated[str, "Optional destination path (default: current IDB path)"] = "",
    create_dirs: Annotated[bool, "Create missing parent directories for a snapshot"] = False,
    timeout_sec: Annotated[int, "Total save and verification budget in seconds (1..86400). Increase explicitly for large databases."] = 240,
    verify_decompilation: Annotated[str, "Snapshot comparison: all (default, compare every function on two successive idat opens), sample (up to 8 entries), or metadata (no Hex-Rays)."] = "all",
) -> dict:
    """Save active IDB to disk, with no dialogs. Call after renaming, retyping,
    or commenting to persist changes. In-place saves keep IDA's working files
    open for subsequent edits and saves, including sparse data. Specify a
    different path to write an independent snapshot with size and SHA-256.
    Snapshots replace the destination only after a matching idat reopen check.
    Default all verifies every decompilation. Allow enough time for two passes in each process.
    For a faster or non-decompilable backup explicitly select sample or metadata.
    Reports every typed data size mismatch. data_integrity separates compatible string and split array layouts from unresolved conflicts."""
    result = _save_database(path, create_dirs=create_dirs, timeout_sec=timeout_sec,
                            verify_decompilation=verify_decompilation)
    if result["ok"]:
        try:
            result["data_integrity"] = _data_integrity()
        except Exception as exc:
            result["data_integrity"] = dict(complete=False, error=str(exc))
        audit = result["data_integrity"]
        if not audit.get("complete") or audit.get("unresolved", audit.get("mismatches")):
            result["integrity_warning"] = "Saved with unverified data layouts. Inspect data_integrity before relying on this database."
    return result


def _layout_difference(ea, end, tif, size, actual):
    """Explain only bounded, observable layouts. Ambiguous cases still warn."""
    import ida_bytes
    if not actual or ea + max(size, actual) > end:
        return "invalid_extent"
    if ida_bytes.is_strlit(ida_bytes.get_flags(ea)):
        kind = ida_nalt.get_str_type(ea)
        width = ida_nalt.get_strtype_bpu(kind)
        if (ida_nalt.get_str_type_code(kind) in (ida_nalt.STRTYPE_C, ida_nalt.STRTYPE_C_16, ida_nalt.STRTYPE_C_32)
                and width == size and actual % size == 0 and size < actual <= 65536
                and tif.is_integral() and not tif.is_bool() and not tif.is_enum()
                and (tif.is_char() or re.fullmatch(r"(?:(?:const|volatile) )*(?:WCHAR|wchar_t|char16_t|char32_t)", str(tif)))):
            raw = ida_bytes.get_bytes(ea, actual)
            if raw and len(raw) == actual and raw.endswith(bytes(width)) and not any(
                    raw[i:i + width] == bytes(width) for i in range(0, actual - width, width)):
                return "string_units"
        return "string_conflict"
    if tif.is_array() and size > actual:
        element = tif.get_array_element()
        count = tif.get_array_nelems()
        if (1 < count <= 4096 and element.get_size() == actual and actual * count == size
                and not element.is_array() and not element.is_udt()):
            member = ida_typeinf.tinfo_t()
            for item in range(ea + actual, ea + size, actual):
                flags = ida_bytes.get_flags(item)
                if (not ida_bytes.is_data(flags) or ida_bytes.is_strlit(flags) or ida_bytes.is_align(flags)
                        or ida_bytes.has_any_name(flags) or ida_bytes.has_xref(flags)
                        or ida_bytes.get_item_size(item) != actual or not ida_nalt.get_tinfo(member, item)
                        or not member.equals_to(element)):
                    break
            else:
                return "split_array"
        return "array_conflict"
    if tif.is_udt() and size > actual:
        return "aggregate_extent"
    return "size_conflict"


def _data_integrity():
    import ida_bytes
    total = checked = explained = 0
    categories, conflicts, notes = {}, {}, {}

    def report(complete, **extra):
        examples = (list(conflicts.values()) + list(notes.values()))[:20]
        result = dict(complete=complete, checked=checked, mismatches=total, examples=examples, **extra)
        if total:
            result.update(explained=explained, unresolved=total - explained,
                          categories=categories, omitted_examples=total - len(examples))
        return result

    try:
        # Reuse the output buffer. A failed get_tinfo never contributes a type.
        tif = ida_typeinf.tinfo_t()
        is_data_ea = getattr(ida_bytes, "is_data_ea", None)
        for start in idautils.Segments():
            end = ida_segment.getseg(start).end_ea
            for ea in idautils.Heads(start, end):
                if not (is_data_ea(ea) if is_data_ea else ida_bytes.is_data(ida_bytes.get_flags(ea))):
                    continue
                if not ida_nalt.get_tinfo(tif, ea) or tif.is_func():
                    continue
                size = tif.get_size()
                if not 0 < size < idaapi.BADADDR:
                    continue
                actual = ida_bytes.get_item_size(ea)
                checked += 1
                if actual == size:
                    continue
                total += 1
                category = _layout_difference(ea, end, tif, size, actual)
                categories[category] = categories.get(category, 0) + 1
                compatible = category in ("split_array", "string_units")
                if compatible:
                    explained += 1
                group = notes if compatible else conflicts
                if len(group) < 20:
                    name = str(tif)
                    key = category if compatible else (category, name, size, actual)
                    if key not in group:
                        group[key] = dict(addr=hex(ea), declared=size, physical=actual, type=name, category=category)
    except Exception as exc:
        return report(False, error=str(exc))
    return report(True)


def _verified_copy(save_path, parent, deadline, verify_decompilation="all"):
    import hashlib
    import tempfile
    from pathlib import Path
    from ..identity import read_input_fingerprint, snapshot_stamp
    from ..tools.database import _verify, _executable

    target = Path(save_path)
    version = ".".join(map(str, compat.IDA_VERSION[:2]))
    exe = _executable(version, False)
    reference = (read_input_fingerprint(), ida_funcs.get_func_qty())
    module = ida_nalt.get_root_filename()
    if not reference[0] or not (module or "").strip() or not ida_segment.get_segm_qty():
        raise ValueError("Missing source database identity. Snapshot was not written.")
    result = dict(ok=False, path=save_path, mode="copy")
    def check_destination():
        if target.is_symlink() or any(target.with_suffix(s).exists() for s in (".id0", ".id1", ".id2", ".nam", ".til")):
            raise ValueError("Snapshot destination has unpacked sidecars or is a link. Choose a separate packed file.")
        return snapshot_stamp(target) if target.exists() else None

    stamp = check_destination()
    snapshot = None
    if verify_decompilation != "metadata":
        from ..snapshot_sample import decompilation_snapshot, SourceUnavailable
        from .sync import operation_progress
        try:
            snapshot = decompilation_snapshot(verify_decompilation, deadline, source=True, progress=operation_progress)
            operation_progress(phase="snapshot_pack", completed=len(snapshot["entries"]))
        except SourceUnavailable as exc:
            return dict(result, error=str(exc), verification=dict(
                ok=False, opens=0, reason="source_unavailable" if exc.addr else "no_decompiler",
                functions=exc.total, address=exc.addr, mode=verify_decompilation))
        if snapshot["total"] != reference[1]:
            raise ValueError("Source function count changed during snapshot preparation")
    with tempfile.TemporaryDirectory(dir=parent, prefix=".ida-save-") as directory:
        packed = Path(directory) / ("snapshot" + target.suffix)
        if not ida_loader.save_database(str(packed), getattr(ida_loader, "DBFL_COMP", 0)):
            return dict(result, error="save_database returned false")
        before = snapshot_stamp(packed)
        with packed.open("rb") as stream:
            digest = hashlib.sha256()
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return dict(result, error="Snapshot verification deadline expired")
        if snapshot is not None:
            operation_progress(phase="snapshot_reopen")
        check = _verify(None, packed, exe, remaining, None, reference=reference, decompilation=snapshot)
        check.pop("path", None)
        result["verification"] = check
        if not check.get("ok") or check.get("module") != module:
            return dict(result, error=check.get("error") or "Snapshot module differs from source")
        from ..ida_sdk import parse_kernel_version
        if parse_kernel_version(check.get("version"))[:2] != tuple(compat.IDA_VERSION[:2]):
            check.update(ok=False, reason="version_mismatch", expected_version=version)
            return dict(result, error="Snapshot verifier did not match the source IDA version")
        if before != snapshot_stamp(packed) or not before[2]:
            raise ValueError("Snapshot empty or changed during verification")
        if (read_input_fingerprint(), ida_funcs.get_func_qty()) != reference or ida_nalt.get_root_filename() != module:
            raise ValueError("Source database changed during snapshot verification")
        if time.monotonic() >= deadline:
            raise ValueError("Snapshot verification deadline expired")
        if check_destination() != stamp:
            raise ValueError("Snapshot destination changed during verification")
        os.replace(packed, target)
        return dict(result, ok=True, size_bytes=before[2], sha256=digest.hexdigest())


def _save_database(path: str, *, create_dirs=False, timeout_sec=240, verify_decompilation="all") -> dict:
    deadline = time.monotonic() + timeout_sec * .9
    try:
        requested = path.strip() if path else ""
        current = ida_loader.get_path(ida_loader.PATH_TYPE_IDB)
        save_path = requested or current
        if not save_path:
            return {"ok": False, "path": None, "error": "Could not resolve IDB path"}
        if os.path.exists(save_path) and not os.access(save_path, os.W_OK):
            return {"ok": False, "path": save_path, "error": "Database destination is read-only"}

        try:
            is_gui = bool(ida_kernwin.is_idaq())
        except Exception:
            is_gui = False

        saving_copy = bool(requested) and (
            not current or os.path.normcase(os.path.realpath(requested))
            != os.path.normcase(os.path.realpath(current))
        )

        if saving_copy:
            parent = os.path.dirname(os.path.abspath(save_path))
            if os.path.isdir(save_path):
                return dict(ok=False, path=save_path, error=f"Snapshot destination is a directory: {save_path}")
            if not save_path.lower().endswith((".idb", ".i64")):
                return dict(ok=False, path=save_path, error="Snapshot path must end in .idb or .i64")
            if create_dirs:
                os.makedirs(parent, exist_ok=True)
            if not os.path.isdir(parent):
                return dict(ok=False, path=save_path, error=f"Snapshot parent directory does not exist: {parent}. Pass create_dirs=true.")
            if not os.access(parent, os.W_OK):
                return dict(ok=False, path=save_path, error=f"Snapshot parent directory is not writable: {parent}")
            return _verified_copy(save_path, parent, deadline, verify_decompilation)
        else:
            # Both GUI and idalib own open working files. DBFL_KILL unlinks
            # sparse .id2 storage that later snapshots still need to pack.
            from ..identity import read_input_fingerprint
            if (not (ida_nalt.get_root_filename() or "").strip() or not read_input_fingerprint()
                    or not ida_segment.get_segm_qty()):
                return dict(ok=False, path=save_path, reason="empty_root",
                            error="Root module, segments or stored input digest missing. Saving was blocked.")
            ok = bool(ida_loader.save_database(None, 0))

        result: dict = {
            "ok": ok,
            "path": save_path,
            "mode": "copy" if saving_copy else ("gui-in-place" if is_gui else "headless-packed"),
        }
        if not ok:
            result["error"] = "save_database returned false"
        return result
    except Exception as e:
        return {"ok": False, "path": path or None, "error": str(e)}


@tool
@unsafe
def ida_close(
    expected_path: Annotated[str, "Exact absolute idb_path for this GUI instance"],
    save: Annotated[bool,"Set false only to explicitly discard unsaved changes in an existing packed database"] = True,
    expected_pid: Annotated[int,"Exact process ID from list_instances, required to discard"] = 0,
) -> dict:
    """Save the current IDB in place and request normal GUI exit without dialogs.
    Requires an explicit instance_id and matching expected_path. To discard
    changes in a damaged session use save=false and expected_pid. This is
    irreversible and requires an existing packed IDB. A failed save
    leaves IDA open. close_scheduled means exit is pending. Verify the PID has
    exited before reopening the file. Use idalib_close for managed sessions."""
    from concurrent.futures import Future
    from .http import IdaMcpHttpRequestHandler

    handler = getattr(IdaMcpHttpRequestHandler.request_context, "handler", None)
    if handler is None:
        raise IDAError("ida_close requires the MCP HTTP request transport")
    reply = Future()
    try:
        result = _save_and_schedule_exit(expected_path, handler.server, reply, save, expected_pid)
    except BaseException:
        # A cancellation can arrive after IDA accepted the UI request.
        reply.cancel()
        raise
    handler.close_after_reply = reply
    return result


def _discard_target(expected_path, expected_pid):
    if (expected_pid != os.getpid() or not os.path.isfile(expected_path)
            or not expected_path.lower().endswith((".idb", ".i64"))):
        raise IDAError("Discard requires the exact process ID and an existing packed IDB")
    with open(expected_path, "rb") as stream:
        if stream.read(4) not in (b"IDA0", b"IDA1", b"IDA2"):
            raise IDAError("Invalid packed IDB")
        st=os.fstat(stream.fileno())
        return (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns)


def _exit_process(discard, exit_code=0):
    import ida_pro
    if not discard:
        return ida_pro.qexit(0)
    original=ida_loader.is_database_flag(ida_loader.DBFL_KILL)
    ida_loader.set_database_flag(ida_loader.DBFL_KILL)
    try:
        if not ida_loader.is_database_flag(ida_loader.DBFL_KILL):
            raise IDAError("Cannot discard changes")
        ida_pro.qexit(exit_code)
    finally:
        ida_loader.set_database_flag(ida_loader.DBFL_KILL, original)


@idasync
@tool_timeout(240.0)
def _save_and_schedule_exit(expected_path, server, reply, save=True, expected_pid=0):
    import ida_dbg
    from .rpc import MCP_SERVER

    def same_database():
        path = ida_loader.get_path(ida_loader.PATH_TYPE_IDB)
        return (server is MCP_SERVER._http_server and bool(path)
                and os.path.normcase(path) == os.path.normcase(expected_path))

    if not ida_kernwin.is_idaq():
        raise IDAError("ida_close requires a GUI instance")
    if not os.path.isabs(expected_path) or not same_database():
        raise IDAError("IDB path or session mismatch. Check server_health before closing.")
    if ida_dbg.is_debugger_on():
        raise IDAError("Cannot close IDA while the debugger is active")
    if ida_loader.is_database_flag(ida_loader.DBFL_TEMP):
        raise IDAError("Cannot close a temporary database. Save a separate snapshot with idb_save.")

    if type(save) is not bool or expected_pid and expected_pid != os.getpid():
        raise IDAError("Invalid save option or process ID")
    from ..identity import read_input_fingerprint
    def current_identity():
        return ida_nalt.get_root_filename(), read_input_fingerprint(), ida_segment.get_segm_qty()

    identity = current_identity() if save else _discard_target(expected_path, expected_pid)
    saved = _save_database("") if save else dict(ok=True,path=expected_path,mode="discard")
    if not saved["ok"]:
        raise IDAError(f"Save failed. IDA remains open. {saved['error']}")

    deadline = time.monotonic() + 10

    def exit_after_reply():
        # Calling qexit inside a timer can hang both IDA 9.2 and 9.5 during
        # teardown. Use IDA's UI queue, rechecking the session at dispatch.
        if time.monotonic() >= deadline:
            return False
        if not reply.done():
            return True
        if not reply.cancelled() and same_database() and not ida_dbg.is_debugger_on():
            if ida_loader.is_database_flag(ida_loader.DBFL_TEMP):
                return False
            if save:
                if all(identity) and current_identity() == identity:
                    _exit_process(False)
            elif _discard_target(expected_path, expected_pid) == identity:
                _exit_process(True)
        return False

    if save and not ida_auto.is_auto_enabled():
        # A paused analysis queue can starve UI requests and MFF_WRITE on
        # IDA 9.1. The save already ran under the write lock. Recheck the
        # session on the GUI thread after the HTTP reply. Do not resume
        # autoanalysis, change database flags or exit through a modal dialog.
        def exit_when_idle():
            if compat.SDK.qt_widgets().QApplication.activeModalWidget() is None:
                exit_after_reply()
            return 0

        def dispatch_after_reply(done):
            if not done.cancelled():
                ida_kernwin.execute_sync(exit_when_idle, ida_kernwin.MFF_READ | ida_kernwin.MFF_NOWAIT)

        reply.add_done_callback(dispatch_after_reply)
    elif not ida_kernwin.execute_ui_requests([exit_after_reply]):
        raise IDAError("IDA could not schedule exit")
    return {**saved, "pid": os.getpid(), "close_scheduled": True}



@tool
def operation_status() -> dict:
    """List running and queued MCP operations without waiting on the GUI. Times are seconds since submission and the last progress checkpoint. main_thread reports dispatcher/timer responsiveness independently of progress. last_save reports the latest idb_save outcome by operation_id (interrupted means unknown). recent_type_operations contains up to eight protected edit outcomes by operation_id, including late rollbacks. last_integrity_failure records the last interrupted integrity check with unresolved changes in this worker. An idle dispatcher with an old heartbeat is reported as idle. During work no response for a second can indicate a busy native call or a modal dialog and does not prove a hang."""
    from .sync import operations_snapshot
    from .rpc import MCP_SERVER
    status=operations_snapshot()
    last=MCP_SERVER.main_thread_seen
    age=None if last is None else round(time.monotonic()-last,3)
    status["main_thread"]=dict(seconds_since_response=age,
        state="responding" if age is not None and age < 1 else "idle" if not status["operations"]
        else "unknown" if age is None else "no_response")
    return status


@tool
def cancel_operation(operation_id: Annotated[str, "Exact operation_id from operation_status"]) -> dict:
    """Request cooperative cancellation of one operation on this instance. Completed writes remain. Native SDK calls may take time to return."""
    from .sync import request_cancel
    return request_cancel(operation_id)


def _modal_dialogs(dismiss, claim=None):
    if not ida_kernwin.is_idaq():
        return {"error": "Requires an IDA GUI"}
    import hashlib
    qt = compat.SDK.qt_widgets()
    app = qt.QApplication.instance()
    if not app:
        return {"error": "No GUI application"}
    rows = []
    for widget in app.topLevelWidgets():
        if not widget.isVisible() or not widget.isModal():
            continue
        title = widget.windowTitle()
        labels = [x.text() for x in widget.findChildren(qt.QLabel) if x.isVisible()]
        message = "\n".join(filter(None, labels))
        buttons = [x for x in widget.findChildren(qt.QAbstractButton) if x.isVisible()]
        buttons = [x for x in buttons if not (x.text().replace("&", "") == "Don't display this message again (for this session only)"
                   and x.metaObject().className() == "QCheckBox" and not x.isChecked())]
        names = [x.text().replace("&", "") for x in buttons]
        token = hashlib.sha256(repr((int(widget.winId()), title, message, names)).encode()).hexdigest()[:20]
        allowed = (widget == app.activeModalWidget() and title == "Warning"
                   and (message.startswith("Decompilation failure")
                        or re.fullmatch(r"Error: bad call add_dref\(from=[0-9a-fA-F]+, to=[0-9a-fA-F]+\): no defined item at '(?:from|to)'", message)
                        or ("can't rename" in message and "contains a bad character" in message))
                   and names.count("OK") == 1 and set(names) <= {"OK", "Help"}
                   and buttons[names.index("OK")].isEnabled())
        decline_search = (widget == app.activeModalWidget() and title == "Please confirm"
                          and message.startswith("Bad digit found in the input. Do you want to search for it as a text string?")
                          and sorted(names) == ["No","Yes"] and buttons[names.index("No")].isEnabled())
        allowed = allowed or decline_search
        if dismiss == token and allowed:
            button = buttons[names.index("No" if decline_search else "OK")]
            if claim is not None and not claim():
                return {"error": "Dialog request expired before dismissal", "dismissal": "not_started"}
            button.click()
            return {"dismissed": token}
        rows.append(dict(token=token, title=title, message=message[:1024], buttons=names, dismissible=allowed))
    if dismiss:
        return {"error": "Stale dialog token or dismissal is not allowed"}
    return {"dialogs": rows}


@tool
def instance_dialogs(dismiss: Annotated[str, "Exact token of a listed, dismissible warning"] = "") -> dict:
    """List visible modal dialogs in this IDA GUI. Use an explicit token to acknowledge known rename, data-reference or decompiler warnings or answer No to the invalid-digit text search prompt. Never confirm questions, saves or destructive actions."""
    import threading
    import sys
    if "idapro" in sys.modules and not ida_kernwin.is_idaq():
        return {"error": "Requires an IDA GUI"}
    done = threading.Event()
    reply = {}
    deadline = time.monotonic() + 2
    gate = threading.Lock()
    expired = started = False

    def claim():
        nonlocal started
        with gate:
            if expired or started or time.monotonic() >= deadline:
                return False
            started = True
            return True

    def inspect_ui():
        try:
            if time.monotonic() < deadline:
                reply.update(_modal_dialogs(dismiss, claim))
        except Exception as exc:
            reply["error"] = str(exc)
        finally:
            done.set()
        return False

    queued = ida_kernwin.execute_ui_requests([inspect_ui])
    if queued and done.wait(max(0, deadline - time.monotonic())) and reply:
        return reply
    with gate:
        expired = True
        result = {"error": "GUI did not process the dialog request within two seconds" if queued
                  else "GUI rejected the dialog request",
                  "hint": "Check operation_status. A busy GUI does not establish that a dialog is open."}
        if dismiss:
            result["dismissal"] = "unconfirmed" if started else "not_started"
        return result
