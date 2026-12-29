"""Tests for ida_mcp/compat.py version fallbacks (IDA modules stubbed).

The fallback branches exist for IDA 8.3/8.4 and for IDA 9.0 SP0, none of which
can be exercised on a modern IDA install. They are therefore driven here with
stubs that present or withhold the specific attributes each wrapper probes.
"""

import sys
import types
from unittest.mock import MagicMock

import pytest

_PKG = "ida_auto_mcp.ida_mcp"
_ABSENT = object()

_IDA_MODULES = ["idaapi", "ida_funcs", "ida_nalt", "ida_typeinf",
                "ida_ida", "ida_hexrays", "ida_entry", "idc", "idautils"]


def _load_compat(saved, *, kernel_version="9.3", present=(), absent=()):
    """Import a fresh compat with a synthetic IDA surface.

    present/absent name attributes to force onto or off the stub modules,
    as "module.attr".
    """
    def _stub(name, value):
        if name not in saved:
            saved[name] = sys.modules.get(name, _ABSENT)
        sys.modules[name] = value

    for name in _IDA_MODULES:
        _stub(name, MagicMock(name=name))

    sys.modules["idaapi"].get_kernel_version.return_value = kernel_version

    for spec in absent:
        mod, _, attr = spec.partition(".")
        # `del` on a MagicMock marks the attribute as absent, so hasattr() is
        # False, while leaving every other auto-created attribute intact.
        delattr(sys.modules[mod], attr)

    for spec in present:
        mod, _, attr = spec.partition(".")
        setattr(sys.modules[mod], attr, MagicMock(name=spec))

    saved.setdefault(f"{_PKG}.compat", sys.modules.get(f"{_PKG}.compat", _ABSENT))
    sys.modules.pop(f"{_PKG}.compat", None)
    # Load compat with the pure adapter module and stubbed IDA dependencies
    # without dragging in the package __init__.
    import importlib.util
    import pathlib

    path = pathlib.Path(__file__).resolve().parents[1] / "src" / "ida_auto_mcp" / "ida_mcp" / "compat.py"
    spec = importlib.util.spec_from_file_location(f"{_PKG}.compat", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def load():
    saved = {}
    made = []

    def _factory(**kw):
        mod = _load_compat(saved, **kw)
        made.append(mod)
        return mod

    try:
        yield _factory
    finally:
        for name, previous in saved.items():
            if previous is _ABSENT:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = previous


def test_pseudocode_only_strips_tagged_argument_hints(load, monkeypatch):
    compat = load(kernel_version="9.5")
    lines = types.SimpleNamespace(tag_remove=lambda s: s)
    monkeypatch.setitem(sys.modules, "ida_lines", lines)
    literal = 'print("name: value"); // label: keep'
    assert compat.pseudocode_text(literal) == literal
    lines.SCOLOR_ON, lines.SCOLOR_OFF = "\x01", "\x02"
    lines.SCOLOR_AUTOCMT, lines.SCOLOR_ADDR = "\x04", "("
    lines.COLOR_AUTOCMT = 4
    lines.tag_semspan = lambda kind: "\x016" + chr(kind)
    lines.tag_semspan_off = lambda: "\x026"
    hint = "\x01\x04\x016\x04name\x026:\x02\x04"
    anchor = "\x01(0000000080000000"
    assert compat.pseudocode_text(f"f({hint}{anchor} x)") == f"f({anchor}x)"
    assert compat.pseudocode_text(literal) == literal


def test_version_parsing_handles_service_packs(load):
    compat = load(kernel_version="9.0sp1")
    assert compat.IDA_VERSION[:2] == (9, 0)
    assert compat.IDA_GE_90 and compat.IDA_GE_85 and compat.IDA_GE_84


def test_unparseable_version_does_not_crash_import(load):
    """get_kernel_version() is an SDK call; a surprising value must not brick us."""
    compat = load(kernel_version="not-a-version")
    assert compat.IDA_VERSION == (0, 0, 0)
    # Dispatch is by hasattr, so a modern API is still selected.
    compat.inf_get_min_ea()
    sys.modules["ida_ida"].inf_get_min_ea.assert_called_once()


def test_inf_accessors_prefer_ida_ida(load):
    compat = load()
    compat.inf_get_min_ea()
    compat.inf_get_max_ea()
    compat.inf_get_omin_ea()
    compat.inf_get_omax_ea()
    for name in ("inf_get_min_ea", "inf_get_max_ea", "inf_get_omin_ea", "inf_get_omax_ea"):
        getattr(sys.modules["ida_ida"], name).assert_called_once()


def test_inf_accessors_fall_back_to_inf_structure_on_pre_85(load):
    """IDA < 8.5 has no ida_ida.inf_get_*; the legacy struct carries the fields."""
    compat = load(kernel_version="8.3", absent=("ida_ida.inf_get_min_ea",))
    idaapi = sys.modules["idaapi"]
    idaapi.get_inf_structure.return_value.min_ea = 0x400000
    assert compat.inf_get_min_ea() == 0x400000


def test_get_ordinal_limit_falls_back_to_ordinal_qty(load):
    """get_ordinal_limit arrived in 8.4; before that it was get_ordinal_qty."""
    compat = load(kernel_version="8.3", absent=("ida_typeinf.get_ordinal_limit",))
    sys.modules["ida_typeinf"].get_ordinal_qty.return_value = 42
    assert compat.get_ordinal_limit() == 42


def test_get_func_name_falls_back_when_method_missing(load):
    """func_t.get_name arrived in 8.5 and is absent in IDA 9.0 SP0."""
    compat = load()
    func = MagicMock(spec=["start_ea"])
    func.start_ea = 0x1000
    sys.modules["ida_funcs"].get_func_name.return_value = "sub_1000"
    assert compat.get_func_name(func) == "sub_1000"
    sys.modules["ida_funcs"].get_func_name.assert_called_once_with(0x1000)


def test_tinfo_get_udm_uses_modern_api_when_present(load):
    compat = load()
    tif = MagicMock()
    tif.get_udm.return_value = (3, "udm")
    assert compat.tinfo_get_udm(tif, "field") == (3, "udm")


def test_tinfo_get_udm_falls_back_to_find_udm(load):
    """IDA 9.0 SP0 dropped tinfo_t.get_udm; find_udm + get_udm_by_tid stands in."""
    compat = load()
    tif = MagicMock(spec=["find_udm", "get_udm_tid", "get_udm_by_tid"])
    tif.find_udm.return_value = 2
    tif.get_udm_tid.return_value = 0xAB

    udm = sys.modules["ida_typeinf"].udm_t.return_value
    udm.name = "field"

    idx, got = compat.tinfo_get_udm(tif, "field")
    assert idx == 2 and got is udm
    tif.get_udm_by_tid.assert_called_once_with(udm, 0xAB)


def test_tinfo_get_udm_reports_missing_member(load):
    compat = load()
    tif = MagicMock(spec=["find_udm"])
    tif.find_udm.return_value = -1
    assert compat.tinfo_get_udm(tif, "nope") == (-1, None)


def test_tinfo_get_udm_treats_unpopulated_udm_as_missing(load):
    """get_udm_by_tid returns 0 on success, so trust udm.name, not the rc."""
    compat = load()
    tif = MagicMock(spec=["find_udm", "get_udm_tid", "get_udm_by_tid"])
    tif.find_udm.return_value = 1
    sys.modules["ida_typeinf"].udm_t.return_value.name = ""
    assert compat.tinfo_get_udm(tif, "field") == (-1, None)


def test_missing_required_apis_flags_ida_90_sp0(load):
    """9.0 SP0 shipped without methods 8.5 added and 9.0 SP1 restored."""
    compat = load(
        kernel_version="9.0",
        absent=("ida_typeinf.tinfo_t",),
    )
    sys.modules["ida_typeinf"].tinfo_t = lambda: MagicMock(spec=[])
    sys.modules["ida_funcs"].func_t = lambda: MagicMock(spec=[])
    missing = compat.missing_required_apis()
    assert set(missing) == {"func_t.get_name", "func_t.get_prototype", "tinfo_t.get_udm"}
    with pytest.raises(RuntimeError, match="9.0 SP1"):
        compat.assert_supported_ida()


def test_missing_required_apis_silent_on_old_ida(load):
    """Pre-9.0 legitimately lacks these; the fallbacks cover it, so stay quiet."""
    compat = load(kernel_version="8.3")
    sys.modules["ida_funcs"].func_t = lambda: MagicMock(spec=[])
    sys.modules["ida_typeinf"].tinfo_t = lambda: MagicMock(spec=[])
    assert compat.missing_required_apis() == []
    compat.assert_supported_ida()


def test_missing_required_apis_silent_on_healthy_ida(load):
    compat = load(kernel_version="9.3")
    assert compat.missing_required_apis() == []
    compat.assert_supported_ida()


def test_types_resource_uses_compat_ordinal_limit(load):
    import ast
    from pathlib import Path
    compat = load(kernel_version="9.2", absent=("ida_typeinf.get_ordinal_qty",))
    ti = sys.modules["ida_typeinf"]
    ti.get_ordinal_limit.return_value = 4
    ti.tinfo_t.return_value.get_numbered_type.side_effect = [True, False, True]
    ti.tinfo_t.return_value.get_type_name.return_value = "sample"
    source = Path(__file__).parents[1] / "src/ida_auto_mcp/ida_mcp/api_resources.py"
    node = next(n for n in ast.parse(source.read_text("utf8")).body
                if isinstance(n, ast.FunctionDef) and n.name == "types_resource")
    node.decorator_list = []
    ns = {"compat": compat, "ida_typeinf": ti}
    exec(compile(ast.Module([node], []), str(source), "exec"), ns)
    assert [r["ordinal"] for r in ns["types_resource"]()] == [1, 3]

@pytest.mark.parametrize(("rc", "confidence"), [(1, "low"), (2, "medium"), (True, "medium")])
def test_type_guess_reports_native_source_and_quality(load, rc, confidence):
    compat = load()
    sdk = sys.modules["ida_typeinf"]
    sdk.GUESS_FUNC_TRIVIAL = 1
    sdk.guess_tinfo.return_value = rc
    assert compat.guess_tinfo_source(object(), 0x1000) == ("ida", confidence)
    sys.modules["ida_hexrays"].guess_tinfo.assert_not_called()


def test_type_guess_reports_legacy_source_only_on_success(load):
    compat = load(absent=("ida_typeinf.guess_tinfo",))
    legacy = sys.modules["ida_hexrays"]
    legacy.init_hexrays_plugin.return_value = True
    legacy.guess_tinfo.side_effect = [True, False]
    assert compat.guess_tinfo_source(object(), 0x1000) == ("hexrays", "medium")
    assert compat.guess_tinfo(object(), 0x1000) is False


@pytest.mark.parametrize(
    "release,adapter,version",
    [
        ("9.2", "ida-9.2", (9, 2, 0)),
        ("9.2sp1", "ida-9.2", (9, 2, 1)),
        ("9.5.2", "ida-9.5", (9, 5, 2)),
        ("IDA Pro 9.5 SP1", "ida-9.5", (9, 5, 1)),
        ("9.1", "ida-9.1", (9, 1, 0)),
        ("9.3", "ida-9.3", (9, 3, 0)),
        ("9.4", "ida-9.4", (9, 4, 0)),
        ("9.0", "ida-9.0", (9, 0, 0)),
        ("10.0", "generic", (10, 0, 0)),
        ("unavailable", "generic", (0, 0, 0)),
    ],
)
def test_sdk_selection(load, release, adapter, version):
    module = load(kernel_version=release)
    assert module.SDK.name == adapter and module.IDA_VERSION == version
    assert module.SDK.kernel == release
    # The same m value can mean three bytes or three bits in Hex-Rays 9.5.
    plain = types.SimpleNamespace(m=3)
    native = types.SimpleNamespace(m=3, memref_bitoff=lambda: 3)
    assert module.SDK.struct_member_bitoff(plain) == 24
    assert module.SDK.struct_member_bitoff(native) == 3


@pytest.mark.parametrize("release", ["9.2", "9.5", "9.6"])
def test_parse_type_accepts_unnamed_records_and_rejects_empty_results(load, release):
    module = load(kernel_version=release)
    sdk = sys.modules["ida_typeinf"]
    sdk.PT_SIL, sdk.PT_TYP = 1, 4
    obj = sdk.tinfo_t.return_value
    obj.empty.return_value = False
    sdk.parse_decl.return_value = ""
    library = object()
    assert module.parse_type("unsigned item;", library=library, type_only=True) is obj
    sdk.parse_decl.assert_called_once_with(obj, library, "unsigned item;", 5)
    obj.empty.return_value = True
    assert module.parse_type("bad;") is None
    sdk.parse_decl.return_value = None
    obj.empty.return_value = False
    assert module.parse_type("bad;") is None


def test_adapters_keep_worker_dependencies_separate(load):
    left = load(kernel_version="9.2")
    right = load(kernel_version="9.5")
    assert left.SDK.types is not right.SDK.types
    assert left.SDK.name == "ida-9.2" and right.SDK.name == "ida-9.5"
    old, new = "_task_Z_coro_frame_ty", "?task@Z.coro_frame_ty"
    assert left.SDK.coroutine_frame_names("?task@Z") == (old, new)
    assert right.SDK.coroutine_frame_names("?task@Z") == (new, old)
    assert left.function_signature.__self__ is left.SDK
    assert right.function_signature.__self__ is right.SDK


def test_indexed_union_member_fallback(load):
    module = load(kernel_version="9.0")
    sdk = module.SDK.types
    field = object()
    sdk.udt_type_data_t.return_value = [field]
    typ = MagicMock(spec=["get_udt_details"])
    typ.get_udt_details.return_value = True
    assert module.tinfo_get_udm(typ, 0) == (0, sdk.udm_t.return_value)
    sdk.udm_t.assert_called_once_with(field)
    assert module.tinfo_get_udm(typ, 1) == (-1, None)


@pytest.mark.parametrize("release", ["9.2", "9.5", "9.6"])
def test_callback_is_not_a_function_declaration(load, release):
    module = load(kernel_version=release)
    with pytest.raises(ValueError, match="function pointer"):
        module.function_signature("int (__cdecl *)(int amount)")
    module.SDK.types.parse_decl.assert_not_called()


def test_version_and_declaration_dispatch_stay_in_compatibility_layer():
    """Catch SDK bypasses in tools without having to install each SDK."""
    import ast
    from pathlib import Path

    root = Path(__file__).parents[1] / "src" / "ida_auto_mcp" / "ida_mcp"
    offenders = []
    for path in root.glob("*.py"):
        if path.name == "compat.py":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in {"get_kernel_version", "parse_decl", "get_udm"}
            ):
                offenders.append((path.name, node.lineno, node.func.attr))
    assert offenders == []


@pytest.mark.parametrize(("release", "package"), [("9.1", "PyQt5"), ("9.2", "PySide6"), ("9.5", "PySide6")])
def test_gui_bindings_follow_the_worker(load, monkeypatch, release, package):
    sdk = load(kernel_version=release).SDK
    for module in ("PyQt5", "PySide6"):
        monkeypatch.setitem(sys.modules, module, types.SimpleNamespace(QtWidgets=module))
    assert sdk.qt_widgets() == package


def test_ida90_enum_errors_and_indexed_rollback(load):
    sdk = load(kernel_version="9.0").SDK
    sdk.types.TERR_OK = 0
    typ = MagicMock()
    typ.calc_enum_mask.return_value = 0xFFFF
    typ.add_edm.return_value = -3
    with pytest.raises(ValueError, match="SDK status -3"):
        sdk.add_enum_member(typ, "Retry", -2)
    item, = typ.add_edm.call_args.args
    assert (item.name, item.value) == ("Retry", 65534)

    sdk.types.enum_type_data_t.return_value = [
        types.SimpleNamespace(name="Other"), types.SimpleNamespace(name="Retry")
    ]
    typ.get_enum_details.return_value = True
    typ.del_edm.return_value = 0
    sdk.remove_enum_member(typ, "Retry")
    typ.del_edm.assert_called_once_with(1)
    with pytest.raises(ValueError, match="Cannot roll back"):
        sdk.remove_enum_member(typ, "Missing")
    typ.del_edm.assert_called_once_with(1)


@pytest.mark.parametrize("new_size", [False, True])
@pytest.mark.parametrize("new_contains", [False, True])
def test_function_queries_choose_each_api_independently(new_size, new_contains):
    from ida_auto_mcp.ida_sdk import SdkAdapter

    legacy_size, legacy_contains = MagicMock(return_value=37), MagicMock(return_value=True)
    by_address, includes = MagicMock(return_value=37), MagicMock(return_value=True)
    funcs = types.SimpleNamespace(calc_func_size=legacy_size, func_contains=legacy_contains)
    if new_size:
        funcs.calc_func_size_ea = by_address
    if new_contains:
        funcs.function_contains = includes
    size, contains = SdkAdapter.function_queries(funcs)
    fn = types.SimpleNamespace(start_ea=0x1000)
    assert size(fn) == 37 and contains(fn, 0x2100)
    (by_address if new_size else legacy_size).assert_called_once_with(fn.start_ea if new_size else fn)
    (includes if new_contains else legacy_contains).assert_called_once_with(
        fn.start_ea if new_contains else fn, 0x2100)
    (legacy_size if new_size else by_address).assert_not_called()
    (legacy_contains if new_contains else includes).assert_not_called()
