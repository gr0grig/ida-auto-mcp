from typing import Annotated
import ast
import io
import keyword
from itertools import islice
import threading
import time
import uuid
from contextlib import contextmanager
import idaapi
import idc
import ida_bytes
import ida_dbg
import ida_entry
import ida_frame
import ida_funcs
import ida_hexrays
import ida_ida
import ida_kernwin
import ida_lines
import ida_nalt
import ida_name
import ida_segment
import ida_typeinf
import ida_xref

from .rpc import tool, unsafe
from .sync import guard_records
from .sync import idasync, CancelledError, IDASyncError
from .utils import parse_address, get_function
from ..identity import read_input_fingerprint
from ..compact_output import compact_python

# ============================================================================
# Python Evaluation
# ============================================================================


_OPTIONAL_IDA_MODULE_CACHE: dict[str, object | None] = {}
_PY_CONTEXTS: dict[str, dict] = {}
_PY_CONTEXT_SCOPE: tuple | None = None
_MAX_PY_CONTEXTS = 32


def clear_python_contexts() -> None:
    """Release Python objects before closing or switching the owning IDB."""
    global _PY_CONTEXT_SCOPE
    _PY_CONTEXTS.clear()
    _PY_CONTEXT_SCOPE = None


def _ensure_context_database() -> None:
    global _PY_CONTEXT_SCOPE
    path = idc.get_idb_path()
    if not path:
        raise ValueError("A Python context requires an open IDA database")
    fingerprint = read_input_fingerprint() or {}
    scope = (path, fingerprint.get("algorithm"), fingerprint.get("digest"))
    if scope != _PY_CONTEXT_SCOPE:
        clear_python_contexts()
        _PY_CONTEXT_SCOPE = scope


def _get_python_context(context_id: str) -> dict:
    _ensure_context_database()
    if context_id not in _PY_CONTEXTS:
        raise ValueError("Unknown Python context. Create one with py_context(action='create') in this instance")
    return _PY_CONTEXTS[context_id]


def _python_context_info(context_id: str, record: dict, include_variables: bool = False) -> dict:
    namespace = record["namespace"] or {}
    names = sorted(name for name in namespace
                   if not name.startswith("__") and name not in record["reserved_names"])
    result = {"context_id": context_id, "name": record["name"],
              "created_at": record["created_at"], "last_used_at": record["last_used_at"],
              "executions": record["executions"], "last_status": record["last_status"],
              "variable_count": len(names)}
    if record.get("checkpoints"):
        result["checkpoints"] = {k:_job_state(v) for k,v in record["checkpoints"].items()}
    if include_variables:
        # Do not call repr() on stored IDA objects just to inspect a context.
        result["variables"] = [{"name": name, "type": type(namespace[name]).__name__}
                               for name in names[:500]]
    return result


@tool
@idasync
def py_context(
    action: Annotated[str, "create | list | inspect | reset | delete"],
    context_id: Annotated[str, "Context ID returned by create; required for inspect/reset/delete"] = "",
    name: Annotated[str, "Optional human-readable label for a new context"] = "",
) -> dict:
    """Manage isolated, in-memory Python namespaces for the current IDA database.

    create returns a context_id; pass it to py_eval to retain variables,
    functions and imported IDA modules across calls. list returns metadata;
    inspect lists user variable names and types without evaluating their repr.
    reset clears one namespace and its execution counters; delete releases it.
    Contexts survive MCP client reconnects while this IDA/IDB stays open. They
    are not saved to disk and are cleared on database close/switch or IDA exit.
    At most 32 contexts may exist per database. Calls run on IDA's main thread.
    """
    try:
        _ensure_context_database()
        if action == "create":
            if len(_PY_CONTEXTS) >= _MAX_PY_CONTEXTS:
                raise ValueError("Python context limit reached (32); delete an unused context")
            token = uuid.uuid4().hex
            now = time.time()
            record = {"name": name, "namespace": None, "reserved_names": set(),
                      "created_at": now, "last_used_at": None, "executions": 0,
                      "last_status": "new"}
            _PY_CONTEXTS[token] = record
            return _python_context_info(token, record)
        if action == "list":
            return {"contexts": [_python_context_info(token, record)
                                 for token, record in _PY_CONTEXTS.items()],
                    "count": len(_PY_CONTEXTS), "database": _PY_CONTEXT_SCOPE[0]}
        if action not in ("inspect", "reset", "delete"):
            raise ValueError("action must be create, list, inspect, reset, or delete")
        record = _get_python_context(context_id)
        if action == "delete":
            del _PY_CONTEXTS[context_id]
            return {"context_id": context_id, "deleted": True}
        if action == "reset":
            record.pop("analysis_snapshot", None)
            record.pop("metadata_snapshot", None)
            record.pop("checkpoints", None)
            record.update(namespace=None, reserved_names=set(), executions=0,
                          last_used_at=None, last_status="new")
        return _python_context_info(context_id, record, include_variables=True)
    except ValueError as exc:
        return {"error": str(exc)}


def _type_name(value):
    """Expose the name only, without exposing a type constructor."""
    return type(value).__name__


def _calling_convention(details):
    """Read the convention without leaking legacy memory-model bits."""
    if not isinstance(details, ida_typeinf.func_type_data_t):
        raise TypeError("mcp_cc expects ida_typeinf.func_type_data_t populated by tif.get_func_details(details)")
    from .compat import SDK
    return SDK.calling_convention(details)


def _sha256_bytes(value):
    """Fingerprint an explicit byte buffer. Never interpret integers as lengths or addresses."""
    import hashlib
    if type(value) not in (bytes, bytearray):
        raise TypeError("mcp_sha256 expects bytes or bytearray. Check ida_bytes.get_bytes for None.")
    return hashlib.sha256(bytes(value)).hexdigest()


def _counts(values):
    counts = {}
    for value in values:
        counts[value] = counts.get(value, 0) + 1
    return counts


def _script_hint(exc, code):
    """Offer known SDK spellings without rewriting or retrying the script."""
    if isinstance(exc, OverflowError) and str(exc) == (
            "in method 'funcargvec_t___getitem__', argument 2 of type 'size_t'"):
        return ("IDA function argument indices must satisfy 0 <= i < p.size(). "
                "For the last argument use p[p.size() - 1] only if p.size() > 0.")
    if isinstance(exc, NameError):
        return {
            "type": "Use mcp_type_name(value) for a name or isinstance(value, cls) for a type check.",
            "super": "Initialize a direct visitor with ida_hexrays.ctree_visitor_t.__init__(self, flags).",
        }.get(exc.name)
    if isinstance(exc, AttributeError):
        owner = exc.obj
        if type(owner).__name__ == "module":
            owner_name = owner.__name__
        else:
            owner_name = type(owner).__name__
        if owner_name in ("ida_typeinf", "idaapi") and exc.name == "get_ordinal_qty":
            return "Use ida_typeinf.get_ordinal_limit(None) as the exclusive upper bound."
        if owner_name in ("ida_nalt", "ida_bytes") and exc.name in ("is_user_ti", "is_userti", "has_user_ti", "has_user_type"):
            return "Use ida_nalt.is_userti(ea) to check a user-defined item type."
        if owner_name == "func_type_data_t" and exc.name in ("cc", "get_cc", "get_explicit_cc"):
            for name in ("get_explicit_cc", "get_cc", "cc"):
                if name != exc.name and name in dir(type(owner)):
                    accessor = name if name == "cc" else name + "()"
                    return f"Use mcp_cc(details) across versions or details.{accessor} on this IDA version."
        return {
            ("argloc_t", "get_scattered"): "Check loc.is_scattered() before iterating loc.scattered().",
            ("tinfo_t", "get_type_alignment"): "Use tif.get_alignment() for effective alignment.",
            ("tinfo_t", "get_final_type"): "Use tif.get_realtype() for the type code, not a tinfo_t object.",
            ("ida_typeinf", "reg_info_t"): "Use ida_idp.reg_info_t() for processor register information.",
            ("ida_typeinf", "get_tinfo"): "Use ida_nalt.get_tinfo(tif, ea) with an ida_typeinf.tinfo_t() output.",
            ("ida_typeinf", "get_op_tinfo"): "Use ida_nalt.get_op_tinfo(tif, ea, opnum) with an ida_typeinf.tinfo_t() output.",
            ("tinfo_t", "get_udm_by_name"): "Use index, member = tif.get_udm(name). Check member is not None and index >= 0 before tif.get_udm_tid(index).",
            ("lvar_t", "is_overlapped"): "Read local.is_overlapped_var as a boolean property.",
            ("hexwarn_t", "str"): "Read warning.text, warning.id and warning.ea.",
            ("hexwarn_t", "get_mtext"): "Read warning.text, warning.id and warning.ea.",
        }.get((owner_name, exc.name))
    if isinstance(exc, AssertionError) or (isinstance(exc, TypeError) and str(exc) == "'bool' object is not callable"):
        import re
        tb = exc.__traceback__
        while tb and tb.tb_next:
            tb = tb.tb_next
        if tb and tb.tb_frame.f_code.co_filename == "<py_eval>":
            lines = code.splitlines()
            if 1 <= tb.tb_lineno <= len(lines):
                if isinstance(exc, AssertionError):
                    # Only diagnose a direct failed SDK predicate. Never replay a script or call its objects.
                    match = re.fullmatch(
                        r"\s*assert\s+(\w+)\.get_udt_details\(\s*\w+\s*\)\s*(?:#.*)?",
                        lines[tb.tb_lineno - 1],
                    )
                    if match and "get_udt_details" in tb.tb_frame.f_code.co_names:
                        obj = tb.tb_frame.f_locals.get(match[1])
                        if type(obj) is ida_typeinf.tinfo_t:
                            return ("Check tif.is_udt() before get_udt_details(). For a pointer, inspect "
                                    "tif.get_pointed_object() first. Verify that the struct or union has a definition.")
                    return None
                match = re.search(r"\.(is_overlapped_var|has_user_name|has_user_type)\s*\(", lines[tb.tb_lineno - 1])
                if match:
                    return f"On a Hex-Rays local, read .{match[1]} as a boolean property without parentheses."
    return None


def _lazy_ida_import(module_name, globals=None, locals=None, fromlist=(), level=0):
    if level == 0 and module_name in ("json", "re", "time"):
        import json
        import re
        from types import SimpleNamespace
        if module_name == "time":
            return SimpleNamespace(time=time.time, monotonic=time.monotonic, perf_counter=time.perf_counter)
        if module_name == "json":
            return SimpleNamespace(loads=json.loads, dumps=json.dumps, JSONDecodeError=json.JSONDecodeError)
        return SimpleNamespace(**{key: getattr(re, key) for key in (
            "compile", "match", "search", "findall", "finditer", "fullmatch", "escape",
            "sub", "subn", "split", "I", "M", "S", "IGNORECASE", "MULTILINE", "DOTALL", "error")})
    # Restrict other imports to IDA modules.
    allowed_prefixes = ("ida_", "idaapi", "idautils", "idc")
    if level != 0 or not any(module_name.startswith(p) for p in allowed_prefixes):
        hint = {
            "collections": "For a frequency dict use mcp_counts(values). For groups use groups.setdefault(key, []).append(value).",
            "hashlib": "Use mcp_sha256(ida_bytes.get_bytes(ea, size)) for memory. For stored input hashes call server_health(identity_only=true) via MCP.",
        }.get(module_name, "Use IDA modules (ida_*, idaapi, idautils, idc), json, re or time. Pass input as data (mcp_data).")
        raise ImportError(f"Module '{module_name}' is not allowed in py_eval. {hint}")
    try:
        return __import__(module_name, globals, locals, fromlist, level)
    except ImportError:
        # Module not available in this IDA build — bind None so user code can
        # guard with `if mod is not None`. This is expected for optional
        # modules. Expected misses remain bindable as None, while explicit
        # imports are retried on each call in case the module becomes available.
        return None


def _optional_ida_import(module_name):
    """Load an optional prebound IDA module once across py_eval calls."""
    if module_name not in _OPTIONAL_IDA_MODULE_CACHE:
        _OPTIONAL_IDA_MODULE_CACHE[module_name] = _lazy_ida_import(module_name)
    return _OPTIONAL_IDA_MODULE_CACHE[module_name]


def _valid_binary_pattern(text, radix, *, nibbles=False):
    """Reject bad digits before IDA can offer to interpret them as a string."""
    import re

    digits = {8: "[0-7]", 10: "[0-9]", 16: "[0-9a-fA-F]"}.get(radix)
    if not digits or not isinstance(text, str):
        return False
    half_byte = r"[0-9a-fA-F]\?|\?[0-9a-fA-F]|" if nibbles and radix == 16 else ""
    token = re.compile(r"(?:" + half_byte + r'''L?"(?:[^"\\\r\n]|\\.)*"|'(?:[^'\\\r\n]|\\.)'|\?{1,2}|''' + digits + r"+)")
    separator = re.compile(r"\s*,\s*|\s+")
    text = text.strip()
    pos = 0
    while pos < len(text):
        match = token.match(text, pos)
        if not match:
            return False
        pos = match.end()
        if pos == len(text):
            return True
        sep = separator.match(text, pos)
        if not sep:
            return False
        pos = sep.end()
    return False


def _quiet_sdk_call(fn, name, owner):
    # IDAPython exposes both module-level functions and aliases through
    # idaapi/idc. Preserve signatures and return values of valid calls.
    def invoke(*args, **kwargs):
        if threading.get_ident() != owner:
            return fn(*args, **kwargs)

        def arg(index, key):
            return args[index] if len(args) > index else kwargs.get(key)

        if name == "parse_binpat_str":
            from .compat import IDA_VERSION

            if not _valid_binary_pattern(arg(2, "_in"), arg(3, "radix"), nibbles=IDA_VERSION >= (9, 4, 0)):
                return False
        elif name == "add_dref":
            origin = arg(0, "frm")
            if isinstance(origin, int) and not ida_bytes.is_head(ida_bytes.get_flags(origin)):
                return False
        else:
            index, key = {"parse_decl": (3, "pt_flags"), "idc_parse_decl": (2, "flags"),
                          "idc_parse_types": (1, "flags")}[name]
            if len(args) > index:
                args = (*args[:index], args[index] | ida_typeinf.PT_SIL, *args[index + 1:])
            elif key in kwargs:
                kwargs[key] |= ida_typeinf.PT_SIL
        return fn(*args, **kwargs)

    return invoke


@contextmanager
def _silent_type_declarations(namespace=None):
    """Keep IDAPython's native type class and silence C parsing on the request thread."""
    import sys
    cls = ida_typeinf.tinfo_t
    original = cls.__init__
    owner = threading.get_ident()

    def initialize(instance, *args, **kwargs):
        if (args and isinstance(args[0], str) and len(args) <= 3
                and threading.get_ident() == owner):
            decl = args[0]
            til = args[1] if len(args) > 1 else None
            flags = args[2] if len(args) > 2 else 0
            if hasattr(cls,"_mcp_initialize_text"):
                original(instance)
                return instance._mcp_initialize_text(decl,til,flags | ida_typeinf.PT_SIL)
            args = (decl, til, flags | ida_typeinf.PT_SIL)
        original(instance, *args, **kwargs)

    patched = []
    aliases = {}
    wrappers = {}

    def suppress(name,fn):
        def blocked(*args,**kwargs):
            if threading.get_ident()!=owner:
                return fn(*args,**kwargs)
            if name in ("warning","info","messagen"):
                _capture_print("Suppressed IDA "+name+":", *args)
                return None
            raise RuntimeError("Interactive IDA request suppressed: "+name)
        return blocked

    def silent(fn):
        def set_name(ea, name, flags=0):
            if threading.get_ident() == owner:
                flags |= ida_name.SN_NOWARN
            return fn(ea, name, flags)
        return set_name

    try:
        timer=None
        if ida_kernwin.is_idaq():
            from .api_core import _modal_dialogs
            def dismiss_known():
                for dialog in _modal_dialogs("").get("dialogs",[]):
                    if dialog["dismissible"]:
                        _modal_dialogs(dialog["token"])
                return 100
            timer=ida_kernwin.register_timer(100,dismiss_known)
        modules = (ida_name, idc, idaapi, ida_kernwin, sys.modules.get("_ida_kernwin"))
        for module in modules:
            if module is None:
                continue
            for name in dir(module):
                if not (name.lstrip("_").startswith("ask_") or name in ("warning","info","messagen")):
                    continue
                fn=getattr(module,name)
                if callable(fn):
                    patched.append((module,name,fn))
                    wrappers[id(fn)] = suppress(name,fn)
                    setattr(module,name,wrappers[id(fn)])
            fn = getattr(module, "set_name", None)
            if callable(fn):
                patched.append((module, "set_name",fn))
                wrappers[id(fn)] = module.set_name = silent(fn)
        for module in (ida_xref, ida_bytes, ida_typeinf, idaapi, idc):
            for name in ("parse_binpat_str", "add_dref", "parse_decl", "idc_parse_decl", "idc_parse_types"):
                if module is idc and name == "parse_decl":
                    # The IDC wrapper calls ida_typeinf.idc_parse_decl itself.
                    continue
                fn = getattr(module, name, None)
                if callable(fn):
                    patched.append((module, name, fn))
                    wrappers[id(fn)] = _quiet_sdk_call(fn, name, owner)
                    setattr(module, name, wrappers[id(fn)])
        if namespace is not None:
            for key, value in list(namespace.items()):
                if id(value) in wrappers:
                    replacement = wrappers[id(value)]
                    aliases[key] = (value, replacement)
                    namespace[key] = replacement
        cls.__init__ = initialize
        yield
    finally:
        cls.__init__ = original
        for key,(original_fn,replacement) in aliases.items():
            if namespace.get(key) is replacement:
                namespace[key] = original_fn
        if namespace is not None:
            originals = {id(wrappers[id(fn)]):fn for _,_,fn in patched}
            for key, value in list(namespace.items()):
                if id(value) in originals:
                    namespace[key] = originals[id(value)]
        for module, name,fn in reversed(patched):
            setattr(module,name,fn)
        if timer is not None:
            ida_kernwin.unregister_timer(timer)


def _sdk_method(owner, name):
    """Resolve two legacy spellings without modifying IDAPython or replaying a script."""
    if name == "get_ordinal_qty":
        if (owner is ida_typeinf or owner is idaapi) and not hasattr(owner, name):
            return ida_typeinf.get_ordinal_limit
        return owner.get_ordinal_qty
    if name == "get_type_alignment":
        if isinstance(owner, ida_typeinf.tinfo_t) and not hasattr(owner, name):
            return owner.get_alignment
        return owner.get_type_alignment
    raise AttributeError(name)


def _parse_script(code):
    tree = ast.parse(code, mode="exec")
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
            continue
        ref = node.func
        if ref.attr in ("get_ordinal_qty", "get_type_alignment"):
            resolve = ast.Call(ast.Name("_mcp_sdk_method", ast.Load()), [ref.value, ast.Constant(ref.attr)], [])
            node.func = ast.copy_location(resolve, ref)
    return ast.fix_missing_locations(tree)


def _checkpoint_script(code, namespace):
    """Suspend ordinary Python iteration in memory, retaining the actual iterator."""
    import symtable

    tree = _parse_script(code)
    symbols = symtable.symtable(code, "<py_eval>", "exec")
    names = [s.get_name() for s in symbols.get_symbols() if s.is_assigned() or s.is_imported()]
    if any(isinstance(n, (ast.Yield, ast.YieldFrom, ast.With, ast.Try, ast.TryStar,
                          ast.AsyncWith, ast.Global, ast.AnnAssign)) for n in ast.walk(tree)):
        raise ValueError("Script checkpoints require simple loops without with/try/yield, annotations or global declarations")

    class Pause(ast.NodeTransformer):
        loops = 0

        def visit_FunctionDef(self, node):
            return node

        visit_AsyncFunctionDef = visit_ClassDef = visit_FunctionDef

        def visit_For(self, node):
            self.loops += 1
            self.generic_visit(node)
            # Keep the actual iterator suspended at the failed iteration.
            # Resuming requires an explicit skip, since writes may have run.
            marker = "_mcp_error_" + uuid.uuid4().hex
            handler = ast.ExceptHandler(ast.Name("Exception", ast.Load()), marker,
                                        [ast.Expr(ast.Yield(ast.Name(marker, ast.Load())))])
            node.body = [ast.Try(node.body, [handler], [ast.Expr(ast.Yield(ast.Constant(None)))], [])]
            return node

        visit_While = visit_For

        def visit_Continue(self, node):
            return [ast.Expr(ast.Yield(ast.Constant(None))), node]

    pause = Pause()
    pause.visit(tree)
    if not pause.loops:
        raise ValueError("A script checkpoint requires a for or while loop")
    if isinstance(tree.body[-1], ast.Expr):
        tree.body[-1] = ast.Return(tree.body[-1].value)
    wrapper = ast.parse("def _run_script(): pass")
    wrapper.body[0].body = ([ast.Global(names)] if names else []) + tree.body
    ast.fix_missing_locations(wrapper)
    local = {}
    exec(compile(wrapper, "<py_eval>", "exec"), namespace, local)
    return local["_run_script"]()


def _job_state(job):
    actions = (["restart"] if job.get("failed") else
               (["skip", "restart"] if "iterator" in job else ["retry", "skip", "restart"])
               if job.get("interrupted") else ["resume", "restart"])
    return dict(next_index=job["next_index"], total=job["total"],
                interrupted=bool(job.get("failed") or job.get("interrupted")),
                skipped=job.get("skipped", []), actions=actions)


def _resume_script(job, code, namespace, batch_size, deadline):
    if job.get("failed"):
        raise ValueError("Interrupted script cannot resume. Inspect side effects and start a new checkpoint")
    if job["total"] is not None:
        return ""
    if "iterator" not in job:
        job["iterator"] = _checkpoint_script(code, namespace)
    for _ in range(batch_size):
        if time.monotonic() >= deadline:
            break
        try:
            failure = next(job["iterator"])
        except StopIteration as stop:
            del job["iterator"]
            job["total"] = job["next_index"]
            return "" if stop.value is None else str(stop.value)
        except BaseException:
            job["failed"] = True
            job.pop("iterator", None)
            raise
        if failure is not None:
            job["interrupted"] = True
            raise failure
        job["next_index"] += 1
    return ""


def _execute_py_eval_code(code: str, exec_globals: dict, persistent: bool = False, raw: bool = False):
    tree = _parse_script(code)
    # Pure Python loops without calls are invisible to the driver's profiler.
    # Insert a cheap call per iteration rather than replacing IDAPython's trace.
    for node in ast.walk(tree):
        if isinstance(node, (ast.For, ast.While)):
            # A global helper can shadow script bindings and break a saved
            # visitor long after the call that defined its methods.
            args = ast.arguments(posonlyargs=[], args=[], kwonlyargs=[], kw_defaults=[], defaults=[])
            tick = ast.Expr(ast.Call(ast.Lambda(args, ast.Constant(None)), [], []))
            node.body.insert(0, ast.copy_location(tick, node))
    ast.fix_missing_locations(tree)

    def _eval_expr(expr_node: ast.expr):
        expr = ast.Expression(expr_node)
        ast.fix_missing_locations(expr)
        value = eval(compile(expr, "<py_eval>", "eval"), exec_globals)
        # Return None (not "None") so py_eval's `result_value or ""` renders
        # a None result as "" — preserving the original output contract where
        # a statement that produces no value yields an empty result string.
        return value if raw or value is None else str(value)

    if len(tree.body) == 1 and isinstance(tree.body[0], ast.Expr):
        return _eval_expr(tree.body[0].value)

    before_keys = set(exec_globals.keys())
    previous_result = exec_globals.get("result")
    if tree.body and isinstance(tree.body[-1], ast.Expr):
        prefix = ast.Module(body=tree.body[:-1], type_ignores=tree.type_ignores)
        ast.fix_missing_locations(prefix)
        if prefix.body:
            exec(compile(prefix, "<py_eval>", "exec"), exec_globals)
        return _eval_expr(tree.body[-1].value)

    exec(compile(tree, "<py_eval>", "exec"), exec_globals)
    if "result" in exec_globals and (not persistent or "result" not in before_keys
                                     or exec_globals["result"] is not previous_result):
        return exec_globals["result"] if raw else str(exec_globals["result"])

    new_keys = [
        key
        for key in exec_globals.keys()
        if key not in before_keys and not key.startswith("__")
    ]
    if new_keys:
        value = exec_globals[new_keys[-1]]
        return value if raw else str(value)
    return None


def _result_preview(value):
    """Bound preview cost even for nested or user-defined objects."""
    kind = type(value)
    if kind is str:
        return value if len(value) <= 80 else value[:79] + "…"
    if kind is float:
        return repr(value)
    if kind is bool or value is None:
        return value
    if kind is int and value.bit_length() <= 128:
        return value
    return {"type": kind.__name__}


_output = threading.local()


def _capture_print(*args, **kwargs):
    # Function globals may persist across py_eval requests. Resolve the stream
    # at print time, without changing the GUI process's stdout/stderr.
    if kwargs.get("file") is None:
        kwargs["file"] = getattr(_output, "stream", None)
    print(*args, **kwargs)


def _json_value(value, depth=0):
    """Detach results from the mutable Python context on IDA's thread."""
    if depth > 64:
        raise ValueError("JSON result exceeds 64 levels or contains a cycle")
    if type(value) is dict:
        if any(type(k) is not str for k in value):
            raise ValueError("JSON result object keys must be strings")
        return {k: _json_value(v, depth + 1) for k, v in value.items()}
    if type(value) in (tuple, list):
        return [_json_value(v, depth + 1) for v in value]
    if type(value) is float:
        import math
        if not math.isfinite(value):
            raise ValueError("JSON result requires finite numbers")
    if type(value) in (str, int, float, bool, type(None)):
        return value
    raise ValueError("Return JSON data instead of a native object")


def _compare_output(result, previous):
    # Compare output only after executing the script. Never memoize execution.
    import hashlib
    import json
    raw = json.dumps(result, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
    digest = hashlib.sha256(raw.encode("ascii")).hexdigest()
    if previous == digest and not result["stderr"]:
        return dict(unchanged=True, digest=digest)
    return dict(result, digest=digest, unchanged=False)


@tool
@idasync
@unsafe
@guard_records
def py_eval(
    code: Annotated[str, "Python code"],
    context_id: Annotated[str, "Optional context ID from py_context(create); omit for independent, stateless execution"] = "",
    save_as: Annotated[str, "Store the result under this context variable and return a bounded summary"] = "",
    data: Annotated[dict | list | None, "Structured JSON input available as mcp_data for this evaluation"] = None,
    checkpoint: Annotated[str, "Context job name. With list data run code per mcp_item and mcp_index. Without data resume ordinary for/while loops in memory. Repeat identical input to continue."] = "",
    checkpoint_action: Annotated[str, "resume continues completed batches. After an interrupted unit inspect side effects before retry (list only) or skip. restart explicitly repeats the entire script in the same context."] = "resume",
    batch_size: Annotated[int, "Checkpoint items per call (1..1000)"] = 100,
    timeout_sec: Annotated[int, "IDA execution budget in seconds (1..900). Set explicitly for large jobs."] = 120,
    json_result: Annotated[bool, "Return the final expression as native JSON. Use string keys and finite numbers."] = False,
    if_digest: Annotated[str, "Use 'new' to fingerprint output. Pass a previous digest to omit identical result/stdout/stderr. Always executes code."] = "",
    compact: Annotated[bool, "Use with json_result=true for lists of records or print(json.dumps(...)). result_format/stdout_format describe columns, zero-based values by column, and original JSON text style. Falls back to plain output."] = False,
) -> dict:
    """Execute Python code in IDA context.
    Returns result/stdout/stderr unless unchanged=true. Use json_result for data instead of printing JSON.
    Output options exclude checkpoint and save_as. Prefer compact=true for bulk reads. A digest covers output only, not database state.
    Classes must directly subclass ida_hexrays.ctree_visitor_t. Use dir() to inspect available names.
    Imports: ida_*, idaapi, idautils, idc, re, json.loads/dumps, time.time/monotonic/perf_counter.
    Pass JSON via data (mcp_data). File access with open or json.load/dump is unavailable.
    Legacy get_ordinal_qty and tinfo_t.get_type_alignment calls fall back to get_ordinal_limit and get_alignment when absent.
    Use mcp_cc(details) for the calling convention of a populated func_type_data_t across IDA versions. Use mcp_type_name(value), mcp_counts(iterable) and mcp_sha256(bytes) for class names, counts and hex digests.
    Read lvar.is_overlapped_var, has_user_type and has_user_name without parentheses.
    Use sorted(__builtins__) for available builtins. After edits use
    ida_hexrays.decompile(ea, None, ida_hexrays.DECOMP_NO_CACHE) to refresh local names.
    Use save_as with a context to retain the native result and return a bounded summary.
    For a checkpoint supply context_id. Without data the script pauses at
    loop boundaries before timeout or after batch_size iterations. Repeat until
    complete. Native calls cannot pause midway. An interrupted generator cannot
    resume. Avoid holding native objects across database edits. With list data only completed
    items advance the cursor. Check py_context(inspect) after cancellation.
    An interrupted item may already have side effects. Reset clears all jobs.
    Supports Jupyter-style evaluation. Omit context_id for a fresh namespace;
    pass a py_context(create) ID to reuse variables, functions and IDA imports.
    Each context belongs to this IDB and is cleared on database close/switch.
    Prebound IDA helpers and restricted builtins are refreshed on every call.
    Suppresses warning/info prompts and rejects interactive ask_* calls.
    In GUI mode only known safe native warnings are auto-dismissed.
    Invalid C declarations passed to tinfo_t raise a Python error silently.
    Errors/cancellation can leave partial Python and IDB changes; reset the
    context explicitly when needed. Contexts are in memory, not disk snapshots.
    """
    # Capture stdout/stderr
    stdout_capture = io.StringIO()
    stderr_capture = io.StringIO()
    deadline = time.monotonic() + timeout_sec * .8
    job = None
    old_stream = getattr(_output, "stream", None)
    context = None

    try:
        _output.stream = stdout_capture
        if (json_result or if_digest or compact) and (checkpoint or save_as):
            raise ValueError("json_result, if_digest and compact require a regular evaluation without checkpoint or save_as")
        if if_digest and if_digest != "new":
            if len(if_digest) != 64 or any(c not in "0123456789abcdef" for c in if_digest):
                raise ValueError("if_digest must be 'new' or a previous lowercase output digest")
        if context_id:
            context = _get_python_context(context_id)
            context["last_used_at"] = time.time()
            context["executions"] += 1
            context["last_status"] = "running"

        # Security: restricted builtins - remove dangerous functions that enable
        # arbitrary file/network/process access outside IDA's analysis context.

        # Wrap getattr/setattr to block dunder attribute access (sandbox escape prevention)
        def _safe_getattr(obj, name, *default):
            if isinstance(name, str) and name.startswith("__") and name.endswith("__"):
                raise AttributeError(f"Access to dunder attribute '{name}' is blocked in py_eval")
            return getattr(obj, name, *default)

        def _safe_setattr(obj, name, value):
            if isinstance(name, str) and name.startswith("__") and name.endswith("__"):
                raise AttributeError(f"Setting dunder attribute '{name}' is blocked in py_eval")
            return setattr(obj, name, value)

        def build_visitor(body, name, *bases, **options):
            if bases != (ida_hexrays.ctree_visitor_t,) or options:
                raise TypeError("Only direct ida_hexrays.ctree_visitor_t subclasses are supported")
            return __build_class__(body, name, *bases)

        _safe_builtins = {
            "__build_class__": build_visitor,
            # Core types and conversions
            "True": True, "False": False, "None": None,
            "int": int, "float": float, "str": str, "bool": bool,
            "bytes": bytes, "bytearray": bytearray, "complex": complex,
            "list": list, "tuple": tuple, "dict": dict, "set": set, "frozenset": frozenset,
            # Utility functions
            "abs": abs, "all": all, "any": any, "bin": bin, "chr": chr, "ord": ord,
            "dir": dir, "divmod": divmod, "enumerate": enumerate, "filter": filter,
            "format": format, "getattr": _safe_getattr, "hasattr": hasattr,
            "hash": hash, "hex": hex, "id": id, "isinstance": isinstance,
            "issubclass": issubclass, "iter": iter, "len": len, "map": map,
            "max": max, "min": min, "next": next, "oct": oct, "pow": pow,
            "print": _capture_print, "range": range, "repr": repr, "reversed": reversed,
            "round": round, "setattr": _safe_setattr, "slice": slice, "sorted": sorted,
            "sum": sum, "zip": zip,
            "callable": callable, "property": property,
            "staticmethod": staticmethod, "classmethod": classmethod,
            # Exceptions (needed for try/except)
            "Exception": Exception, "ValueError": ValueError, "TypeError": TypeError,
            "AssertionError": AssertionError, "OverflowError": OverflowError, "ImportError": ImportError,
            "KeyError": KeyError, "IndexError": IndexError, "AttributeError": AttributeError,
            "RuntimeError": RuntimeError, "StopIteration": StopIteration,
            "NotImplementedError": NotImplementedError, "ZeroDivisionError": ZeroDivisionError,
            # IDA modules and restricted in-memory helpers
            "__import__": _lazy_ida_import,
        }

        exec_globals = {
            "__builtins__": _safe_builtins,
            "__name__": "__py_eval__",
            "mcp_data": data,
            "mcp_type_name": _type_name,
            "_mcp_sdk_method": _sdk_method,
            "mcp_counts": _counts,
            "mcp_cc": _calling_convention,
            "mcp_sha256": _sha256_bytes,
            "re": _lazy_ida_import("re"),
            "json": _lazy_ida_import("json"),
            "time": _lazy_ida_import("time"),
            "idaapi": idaapi,
            "idc": idc,
            "idautils": _optional_ida_import("idautils"),
            "ida_allins": _optional_ida_import("ida_allins"),
            "ida_auto": _optional_ida_import("ida_auto"),
            "ida_bitrange": _optional_ida_import("ida_bitrange"),
            "ida_bytes": ida_bytes,
            "ida_dbg": ida_dbg,
            "ida_dirtree": _optional_ida_import("ida_dirtree"),
            "ida_diskio": _optional_ida_import("ida_diskio"),
            "ida_entry": ida_entry,
            "ida_expr": _optional_ida_import("ida_expr"),
            "ida_fixup": _optional_ida_import("ida_fixup"),
            "ida_fpro": _optional_ida_import("ida_fpro"),
            "ida_frame": ida_frame,
            "ida_funcs": ida_funcs,
            "ida_gdl": _optional_ida_import("ida_gdl"),
            "ida_graph": _optional_ida_import("ida_graph"),
            "ida_hexrays": ida_hexrays,
            "ida_ida": ida_ida,
            "ida_idd": _optional_ida_import("ida_idd"),
            "ida_idp": _optional_ida_import("ida_idp"),
            "ida_ieee": _optional_ida_import("ida_ieee"),
            "ida_kernwin": ida_kernwin,
            "ida_libfuncs": _optional_ida_import("ida_libfuncs"),
            "ida_lines": ida_lines,
            "ida_loader": _optional_ida_import("ida_loader"),
            "ida_merge": _optional_ida_import("ida_merge"),
            "ida_mergemod": _optional_ida_import("ida_mergemod"),
            "ida_moves": _optional_ida_import("ida_moves"),
            "ida_nalt": ida_nalt,
            "ida_name": ida_name,
            "ida_netnode": _optional_ida_import("ida_netnode"),
            "ida_offset": _optional_ida_import("ida_offset"),
            "ida_pro": _optional_ida_import("ida_pro"),
            "ida_problems": _optional_ida_import("ida_problems"),
            "ida_range": _optional_ida_import("ida_range"),
            "ida_regfinder": _optional_ida_import("ida_regfinder"),
            "ida_registry": _optional_ida_import("ida_registry"),
            "ida_search": _optional_ida_import("ida_search"),
            "ida_segment": ida_segment,
            "ida_segregs": _optional_ida_import("ida_segregs"),
            "ida_srclang": _optional_ida_import("ida_srclang"),
            "ida_strlist": _optional_ida_import("ida_strlist"),
            "ida_struct": _optional_ida_import("ida_struct"),
            "ida_tryblks": _optional_ida_import("ida_tryblks"),
            "ida_typeinf": ida_typeinf,
            "ida_ua": _optional_ida_import("ida_ua"),
            "ida_undo": _optional_ida_import("ida_undo"),
            "ida_xref": ida_xref,
            "ida_enum": _optional_ida_import("ida_enum"),
            "parse_address": parse_address,
            "get_function": get_function,
        }

        if save_as and (context is None or not save_as.isidentifier() or keyword.iskeyword(save_as)
                        or save_as.startswith("_") or save_as in exec_globals or save_as in _safe_builtins):
            raise ValueError("save_as requires a context and a non-reserved Python variable name")
        if context is not None:
            if context["namespace"] is None:
                context["namespace"] = exec_globals
                context["reserved_names"] = set(exec_globals)
            else:
                context["namespace"].update(exec_globals)
                exec_globals = context["namespace"]
        if checkpoint:
            import json, hashlib
            if (not context or not checkpoint.isidentifier() or len(checkpoint)>80 or save_as
                    or (data is not None and not isinstance(data,list)) or not 1<=batch_size<=1000):
                raise ValueError("A checkpoint needs a context, identifier, optional list data and batch_size 1..1000, without save_as")
            jobs = context.setdefault("checkpoints", {})
            stamp = hashlib.sha256(json.dumps([code,data],sort_keys=True,allow_nan=False).encode()).hexdigest()
            if checkpoint not in jobs and len(jobs)>=32:
                raise ValueError("Reset this context before creating additional checkpoints")
            if checkpoint_action == "restart":
                jobs.pop(checkpoint, None)
            if checkpoint in jobs and jobs[checkpoint]["stamp"]!=stamp:
                raise ValueError("Checkpoint code or data changed. Use a new checkpoint name")
            job = jobs.setdefault(checkpoint,dict(stamp=stamp,next_index=0,total=len(data) if data is not None else None))
            if checkpoint_action not in _job_state(job)["actions"]:
                raise ValueError("Check checkpoint actions before continuing. Interrupted writes may have partial effects.")
            if checkpoint_action == "skip":
                job.setdefault("skipped", []).append(job["next_index"])
                job["next_index"] += 1
            job.pop("interrupted", None)
        elif checkpoint_action != "resume":
            raise ValueError("checkpoint_action requires a checkpoint")
        with _silent_type_declarations(exec_globals):
            if job and data is None:
                start = job["next_index"]
                result_value = _resume_script(job,code,exec_globals,batch_size,deadline)
            elif job:
                start = job["next_index"]
                result_value = ""
                prior = {k:exec_globals[k] for k in ("mcp_index","mcp_item","mcp_data") if k in exec_globals}
                try:
                    for idx in range(start,min(len(data),start+batch_size)):
                        if time.monotonic()>=deadline:
                            break
                        exec_globals.update(mcp_index=idx,mcp_item=data[idx],mcp_data=data)
                        job["interrupted"] = True
                        result_value = _execute_py_eval_code(code,exec_globals,persistent=True)
                        job["next_index"] = idx+1
                        job.pop("interrupted", None)
                finally:
                    for key in ("mcp_index","mcp_item","mcp_data"):
                        exec_globals.pop(key,None)
                    exec_globals.update(prior)
            elif save_as:
                value = _execute_py_eval_code(code, exec_globals, persistent=True, raw=True)
                exec_globals[save_as] = value
                summary = {"name": save_as, "type": type(value).__name__}
                if type(value) in (list, tuple, dict, str, bytes):
                    summary["count"] = len(value)
                if type(value) in (list, tuple, dict):
                    summary["preview"] = [_result_preview(v) for v in islice(value, 3)]
                else:
                    summary["preview"] = _result_preview(value)
                result_value = ""
            else:
                result_value = _execute_py_eval_code(code, exec_globals, persistent=context is not None, raw=json_result)
                if json_result:
                    result_value = _json_value(result_value)
        if context is not None:
            context["last_status"] = "ok"

        # Collect output
        stdout_text = stdout_capture.getvalue()
        stderr_text = stderr_capture.getvalue()

        result = {
            **({"summary": summary} if save_as else {}),
            "result": result_value if json_result else result_value or "",
            "stdout": stdout_text,
            "stderr": stderr_text,
        }
        if if_digest:
            result = _compare_output(result, if_digest)
        if compact:
            result = compact_python(result, json_result)
        if job:
            result.update(checkpoint=checkpoint, **_job_state(job),
                          complete=job["next_index"]==job["total"], processed=job["next_index"]-start)
        if context is not None:
            result["context_id"] = context_id
        return result

    except Exception as exc:
        import traceback
        if context is not None:
            context["last_status"] = "cancelled" if isinstance(exc, CancelledError) else "error"
        if isinstance(exc, (CancelledError, IDASyncError)):
            raise

        result = {
            **({"checkpoint":checkpoint,**_job_state(job),"complete":False} if job else {}),
            "result": "",
            "stdout": stdout_capture.getvalue(),
            "stderr": stderr_capture.getvalue() + traceback.format_exc(),
        }
        if (isinstance(exc, NameError) and getattr(exc, "name", "") == "open"
                or isinstance(exc, AttributeError) and getattr(exc, "name", "") in ("load", "dump")):
            result["stderr"] += "Pass structured JSON via data (mcp_data). Use json.loads/dumps in memory.\n"
        elif hint := _script_hint(exc, code):
            result["stderr"] += hint + "\n"
        if context is not None:
            result["context_id"] = context_id
        return result
    finally:
        _output.stream = old_stream
