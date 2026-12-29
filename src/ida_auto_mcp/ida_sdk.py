"""Per-worker SDK dispatch. This module never imports IDA in the central server."""

from __future__ import annotations

import re


def parse_kernel_version(raw) -> tuple[int, int, int]:
    """Accept service packs and patch releases without guessing an unknown major."""
    match = re.match(r"^\s*(?:IDA(?:\s+Pro)?\s+)?(\d+)(?:\.(\d+))?(?:[.\s]*(?:sp)?(\d+))?", str(raw), re.I)
    return tuple(int(part or 0) for part in match.groups()) if match else (0, 0, 0)


class SdkAdapter:
    """Default for untested kernels. Check the available features at call time."""

    name = "generic"

    def __init__(self, kernel, types):
        self.kernel = str(kernel)
        self.version = parse_kernel_version(kernel)
        self.types = types

    @staticmethod
    def struct_member_bitoff(expr):
        """Structs only. Union accesses store a member index on every SDK."""
        # Hex-Rays 9.5 can store bit offsets in m for native bitfield accesses.
        bitoff = getattr(expr, "memref_bitoff", None)
        return bitoff() if callable(bitoff) else expr.m * 8

    @staticmethod
    def function_queries(funcs):
        """Bind each SDK operation once. Do not retain IDB objects across calls."""
        size = vars(funcs).get("calc_func_size_ea")
        contains = vars(funcs).get("function_contains")
        return (
            (lambda fn: size(fn.start_ea)) if callable(size) else (lambda fn: funcs.calc_func_size(fn)),
            (lambda fn, ea: contains(fn.start_ea, ea)) if callable(contains)
            else (lambda fn, ea: funcs.func_contains(fn, ea)),
        )

    def install_helpers(self, funcs, nalt):
        """Newer SDKs provide their own convenience methods."""

    def coroutine_frame_names(self, raw):
        """Prefer the legacy spelling, including for previously saved IDBs."""
        return (re.sub(r"[^\w]", "_", raw) + "_coro_frame_ty", raw + ".coro_frame_ty")

    def declare_template_record(self, source):
        """Use a detached UDT for simple template records on older C parsers."""
        t = self.types
        if hasattr(t, "HTI_QUOTED_NAMES") or "<" not in source:
            return None
        match = re.fullmatch(r"\s*struct\s+([\w:]+(?:<[^{};]+>)?)\s*\{([^{}]*)\}\s*;\s*", source, re.S)
        if not match:
            return None
        name, body = match.groups()
        replacements = {}

        def placeholder(m):
            typ = t.tinfo_t()
            if not typ.get_named_type(None, m["type"]):
                raise ValueError(f"Unresolved referenced type {m['type']}")
            size, align = typ.get_size(), typ.get_alignment()
            if align not in (1, 2, 4, 8) or not 0 < size <= 0x1000000 or size % align:
                raise ValueError(f"Cannot represent the alignment of {m['type']}")
            replacements[m["field"]] = typ
            return f"__int{8 * align} {m['field']}[{size // align}];"

        body = re.sub(r"(?<!\S)(?P<type>[\w:]+<[^;{}]+>)\s+(?P<field>\w+)\s*;", placeholder, body)
        if "<" in body:
            return None
        trial = self.parse_type("struct { " + body + " } tmp;", type_only=True)
        if trial is None:
            return None
        if replacements:
            layout = t.udt_type_data_t()
            if not trial.get_udt_details(layout):
                return None
            expected = {}
            for field in layout:
                if field.name in replacements:
                    typ = replacements[field.name]
                    if (field.type.get_size(), field.type.get_alignment()) != (typ.get_size(), typ.get_alignment()):
                        raise ValueError(f"Cannot match layout for {field.name}")
                    expected[field.name] = field.offset
                    field.type = typ
            result = t.tinfo_t()
            if (expected.keys() != replacements.keys() or not result.create_udt(layout, t.BTF_STRUCT)
                    or result.get_size() != trial.get_size()):
                raise ValueError("Template member layout mismatch")
            for key, offset in expected.items():
                index, field = self.member(result, key)
                if index < 0 or field.offset != offset or not field.type.equals_to(replacements[key]):
                    raise ValueError(f"Cannot verify member {key}")
            trial = result
        previous = t.tinfo_t()
        if previous.get_named_type(None, name):
            if previous.equals_to(trial):
                return 0
            raise ValueError(f"Different type already exists for {name}")
        return 0 if trial.set_named_type(None, name) == t.TERR_OK else 1

    def declare_cpp_callback(self, declaration):
        return None

    def declare_segmented_callback(self, declaration):
        """Return None to let the regular declaration parser handle this block."""
        return None

    def create_undo(self, undo, token):
        return undo.create_undo_point("ida-auto-mcp", token)

    def finish_undo(self, undo, token):
        return token

    def current_undo(self, undo):
        return undo.get_undo_action_label()

    def type_info(self, text):
        return self.types.tinfo_t(text, None, self.types.PT_SIL)

    def stroff_path(self, byte_api, ea, operand):
        return byte_api.get_stroff_path(ea, operand)

    def enum_member(self, typ, name):
        return typ.get_edm(name)

    def add_enum_member(self, typ, name, value):
        typ.add_edm(name, value)

    def remove_enum_member(self, typ, name):
        typ.del_edm(name)

    def parse_type(self, declaration, *, library=None, type_only=False, quoted_names=False):
        """Return a populated tinfo_t or None. A successful parse may have no name."""
        t = self.types
        result = t.tinfo_t()
        flags = t.PT_SIL | (t.PT_TYP if type_only else 0)
        if quoted_names:
            if not hasattr(t, "PT_QUOTED_NAMES"):
                return None
            flags |= t.PT_QUOTED_NAMES
        name = t.parse_decl(result, library, declaration, flags)
        return None if name is None or result.empty() else result

    def named_function(self, declaration):
        """Read a function's source identifier and prototype together."""
        t = self.types
        candidate = t.tinfo_t()
        name = t.parse_decl(candidate, None, declaration, t.PT_SIL | t.PT_NDC)
        return (name, candidate) if name and candidate.is_func() else (None, None)

    def function_signature(self, signature):
        text = signature.strip().removesuffix(";").rstrip()
        if re.match(r"^[^(]+\(\s*(?:__\w+\s*)?\*\s*\)\s*\(", text):
            raise ValueError("Expected a function declaration, got a function pointer")
        # The declarator name is never applied to the IDB. Keep qualified
        # return/parameter types intact, including for a ctor or destructor.
        head, sep, tail = text.partition("(")
        name = re.search(r"\b(?:[\w$]+::)+~?[\w$]+\s*$", head)
        if sep and name and head[:name.start()].strip():
            head = head[:name.start()] + "mcp_function"
        elif sep and re.search(r"\b__(?:cdecl|fastcall|thiscall|stdcall|vectorcall|rust|pascal)\s*$", head):
            head += " mcp_function"
        else:
            return self._signature(text, signature)
        normalized = head + sep + tail
        try:
            candidate = self._signature(normalized, normalized)
            # IDA may strip a leading underscore as a decoration, including
            # from parameter names. Restore only unambiguous scalar declarators.
            if re.search(r"\b_\w+\s*[,)]", tail) and not re.search(r"[<(]", tail):
                args = self.types.func_type_data_t()
                pieces = tail.rstrip(")").split(",")
                if candidate.get_func_details(args) and len(pieces) == len(args):
                    changed = False
                    for i, piece in enumerate(pieces):
                        if args[i].name and re.search(r"\b_" + re.escape(args[i].name) + r"\s*$", piece):
                            args[i].name = "_" + args[i].name
                            changed = True
                    if changed and not candidate.create_func(args):
                        raise ValueError("Cannot preserve parameter spelling")
            return candidate
        except (ValueError, TypeError, RuntimeError) as exc:
            raise ValueError("Invalid prototype after replacing the function name. Check all referenced types "
                             "and use a plain declarator such as int __cdecl f(int value).") from exc

    def _signature(self, text, original):
        # Prefer an exact round trip for abstract signatures on unknown builds.
        compact = "".join(text.split())
        for match in re.finditer(r"\(", text):
            pos = match.start()
            candidate = self.parse_type(text[:pos] + " mcp_function" + text[pos:] + ";")
            if candidate is not None and candidate.is_func() and "".join(str(candidate).split()) == compact:
                return candidate
        return self.type_info(original)

    def pseudocode_text(self, lines, line):
        if ":" in line and all(
            callable(getattr(lines, name, None)) for name in ("tag_semspan", "tag_semspan_off")
        ):
            line = self._remove_hints(lines, line)
        return lines.tag_remove(line)

    @staticmethod
    def _remove_hints(lines, line):
        # The hint is a semantic auto-comment inside an auto-comment. Only
        # remove it together with its trailing space, keeping the address tag.
        start = lines.SCOLOR_ON + lines.SCOLOR_AUTOCMT + lines.tag_semspan(lines.COLOR_AUTOCMT)
        if start not in line:
            return line
        end = lines.tag_semspan_off() + ":" + lines.SCOLOR_OFF + lines.SCOLOR_AUTOCMT
        anchor = re.escape(lines.SCOLOR_ON + lines.SCOLOR_ADDR)
        pattern = re.escape(start) + r"[\w$]+" + re.escape(end) + f"({anchor}[0-9A-Fa-f]{{16}}) "
        return re.sub(pattern, r"\1", line)

    def member(self, typ, selector):
        """Read a UDT field by name or index across the 9.0 SP0 API gap."""
        if hasattr(typ, "get_udm"):
            return typ.get_udm(selector)
        if isinstance(selector, int):
            members = self.types.udt_type_data_t()
            if typ.get_udt_details(members) and 0 <= selector < len(members):
                return selector, self.types.udm_t(members[selector])
            return -1, None
        index = typ.find_udm(selector)
        if index < 0:
            return -1, None
        field = self.types.udm_t()
        typ.get_udm_by_tid(field, typ.get_udm_tid(index))
        return (index, field) if field.name else (-1, None)

    def qt_widgets(self):
        # Import lazily. Workers without a GUI never need a Qt binding.
        if self.version >= (9, 2, 0):
            from PySide6 import QtWidgets
        elif self.version == (0, 0, 0):
            try:
                from PySide6 import QtWidgets
            except ImportError:
                from PyQt5 import QtWidgets
        else:
            from PyQt5 import QtWidgets
        return QtWidgets

    @staticmethod
    def calling_convention(details):
        # The 9.2 wrapper exports get_explicit_cc, 9.5 exports get_cc.
        getter = getattr(details, "get_explicit_cc", None) or getattr(details, "get_cc", None)
        return getter() if getter else details.cc

    @staticmethod
    def set_convention(details, convention):
        details.set_cc(convention)

    def user_convention(self, details):
        return details.is_user_cc()

    def frame_type(self, frame):
        if self.version != (0, 0, 0) and self.version < (9, 0, 0):
            return None
        typ = self.types.tinfo_t()
        if hasattr(typ, "get_type_by_tid") and typ.get_type_by_tid(frame) and typ.is_udt():
            return typ
        return None


class Ida92(SdkAdapter):
    name = "ida-9.2"

    def _signature(self, text, original):
        # This parser rejects abstract signatures. Named functions can take
        # the direct path, without probing synthetic nested declarators.
        candidate = self.parse_type(text + ";")
        if candidate is not None and candidate.is_func():
            return candidate
        return super()._signature(text, original)


class Ida91(Ida92):
    """9.1 stores convention and memory model together in cm_t."""

    name = "ida-9.1"

    def calling_convention(self, details):
        return details.cc & self.types.CM_CC_MASK

    def set_convention(self, details, convention):
        details.cc = (details.cc & ~self.types.CM_CC_MASK) | convention

    def user_convention(self, details):
        return self.types.is_user_cc(details.cc)

    def declare_cpp_callback(self, declaration):
        # The 9.0 and 9.1 parsers reject a C++ ellipsis without any fixed parameters.
        match = re.fullmatch(
            r"\s*typedef\s+([\w\s*]+?)\s*\(\s*(?:__cdecl\s*)?\*\s*(\w+)\s*\)\s*\(\s*\.\.\.\s*\)\s*;\s*",
            declaration,
        )
        if not match:
            return None
        result, name = match.groups()
        t = self.types
        base = self.parse_type(f"{result} __cdecl mcp_sample(void);")
        details = t.func_type_data_t()
        if not base or not base.get_func_details(details):
            return None
        self.set_convention(details, t.CM_CC_ELLIPSIS)
        fn, ptr, stored = t.tinfo_t(), t.tinfo_t(), t.tinfo_t()
        if not fn.create_func(details) or not fn.is_vararg_cc() or not ptr.create_ptr(fn):
            return None
        if stored.get_named_type(None, name):
            return int(not stored.equals_to(ptr))
        return int(ptr.set_named_type(None, name) != t.TERR_OK)


class Ida90(Ida91):
    """Supply missing Python convenience methods on the original 9.0 SDK."""

    name = "ida-9.0"
    _guard = None
    _token = None

    def stroff_path(self, byte_api, ea, operand):
        # IDA 9.0 SP0 exposes only the C++ output-parameter form.
        import ida_nalt
        import ida_pro

        path = ida_pro.tid_array(ida_nalt.MAXSTRUCPATH)
        delta = ida_pro.sval_pointer()
        count = byte_api.get_stroff_path(path.cast(), delta.cast(), ea, operand)
        if not 0 <= count <= ida_nalt.MAXSTRUCPATH:
            raise ValueError("Invalid structure path length")
        return [path[i] for i in range(count)], delta.value()

    def create_undo(self, undo, token):
        if hasattr(undo, "get_undo_action_label"):
            return super().create_undo(undo, token)
        # 9.0 SP0 accepts the serialized action and label only. Its database
        # counter does not even change for comments. Invalidate the single
        # outstanding token on IDB notifications, including undo and close.
        import ida_idp

        if self._guard is None:

            def invalidate(*args):
                self._token = None
                return 0

            base = ida_idp.IDB_Hooks
            ignore = {"hook", "unhook", "auto_empty", "auto_empty_finally", "flow_chart_created"}
            hooks = {
                key: invalidate
                for key in vars(base)
                if not key.startswith("_") and key not in ignore and callable(getattr(base, key))
            }
            guard = type("UndoGuard", (base,), hooks)()
            if not guard.hook():
                return False
            self._guard = guard
        self._token = None
        return undo.create_undo_point(b"ida-auto-mcp\0" + token.encode("ascii") + b"\0")

    def finish_undo(self, undo, token):
        if not hasattr(undo, "get_undo_action_label"):
            self._token = token
        return token

    def current_undo(self, undo):
        if hasattr(undo, "get_undo_action_label"):
            return super().current_undo(undo)
        return self._token

    def type_info(self, text):
        return self.parse_type(text.rstrip().rstrip(";") + ";") or self.types.tinfo_t()

    def enum_member(self, typ, name):
        rows = self.types.enum_type_data_t()
        if typ.get_enum_details(rows):
            for i, member in enumerate(rows):
                if member.name == name:
                    result = self.types.edm_t()
                    result.swap(member)
                    return i, result
        return -1, None

    def add_enum_member(self, typ, name, value):
        # IDA 9.0 SP0 exposes only the edm_t overload and a raw status code.
        item = self.types.edm_t()
        item.name = name
        item.value = value & typ.calc_enum_mask()
        status = typ.add_edm(item)
        if status != self.types.TERR_OK:
            raise ValueError(f"Cannot add enumerator {name} (SDK status {status})")

    def remove_enum_member(self, typ, name):
        index, _ = self.enum_member(typ, name)
        if index < 0 or typ.del_edm(index) != self.types.TERR_OK:
            raise ValueError(f"Cannot roll back enumerator {name}")

    def install_helpers(self, funcs, nalt):
        t = self.types
        cls = getattr(t, "tinfo_t", None)
        if not isinstance(cls, type):
            return

        def initialize_text(instance, text, library, flags):
            if (
                t.parse_decl(instance, library, text.rstrip().rstrip(";") + ";", flags) is None
                or instance.empty()
            ):
                raise ValueError(f"Invalid type declaration: {text}")

        def alignment(obj):
            import ida_pro

            # 9.0 returns the effective alignment through get_size's out parameter.
            result = ida_pro.uint32_pointer()
            result.assign(0)
            obj.get_size(result.cast())
            return result.value()

        def named(library, name):
            item = t.tinfo_t()
            if item.get_named_type(library, name):
                return item

        def numbered(library):
            for ordinal in range(1, t.get_ordinal_limit(library)):
                item = t.tinfo_t()
                if item.get_numbered_type(library, ordinal):
                    yield item

        def members(obj):
            rows = t.udt_type_data_t()
            if obj.get_udt_details(rows):
                for member in rows:
                    result = t.udm_t()
                    result.swap(member)
                    yield result

        def field(obj, selector):
            for i, member in enumerate(members(obj)):
                if selector in (i, member.name):
                    return i, member
            return -1, None

        def at_offset(obj, offset):
            for i, member in enumerate(members(obj)):
                if member.offset <= offset < member.offset + member.size:
                    return i, member
            return -1, None

        def enum_members(obj):
            rows = t.enum_type_data_t()
            if obj.get_enum_details(rows):
                for member in rows:
                    result = t.edm_t()
                    result.swap(member)
                    yield result

        def enum_value(obj, value, bmask=None, serial=0):
            rows = t.enum_type_data_t()
            if obj.get_enum_details(rows):
                for i, member in enumerate(rows):
                    if member.value == value and (bmask in (None, t.DEFMASK64) or member.bmask == bmask):
                        if serial == 0:
                            result = t.edm_t()
                            result.swap(member)
                            return i, result
                        serial -= 1
            return -1, None

        def prototype(fn):
            typ = t.tinfo_t()
            if nalt.get_tinfo(typ, fn.start_ea) and typ.is_func():
                return typ

        for owner, name, method in (
            (t.til_t, "get_named_type", named),
            (t.til_t, "numbered_types", numbered),
            (cls, "_mcp_initialize_text", initialize_text),
            (cls, "get_alignment", alignment),
            (cls, "get_edm_by_value", enum_value),
            (cls, "get_udm", field),
            (cls, "get_udm_by_offset", at_offset),
            (cls, "iter_udt", members),
            (cls, "iter_enum", enum_members),
            (funcs.func_t, "get_name", lambda fn: funcs.get_func_name(fn.start_ea)),
            (funcs.func_t, "get_prototype", prototype),
        ):
            if not hasattr(owner, name):
                setattr(owner, name, method)


class Ida93(Ida92):
    """The 9.3 SDK provides both explicit and resolved convention getters."""

    name = "ida-9.3"


class Ida94(Ida93):
    """Use the 9.3 API family until the 9.5 PDB and text changes."""

    name = "ida-9.4"

    def pseudocode_text(self, lines, line):
        # 9.4 brackets parameter hints with synthetic addresses, without
        # the semantic spans used by 9.5. Keep real comments and literals.
        if ":" in line:
            marker = lines.SCOLOR_ON + lines.SCOLOR_ADDR
            start = (
                re.escape(marker)
                + r"000000008[0-9A-Fa-f]{7}"
                + re.escape(lines.SCOLOR_ON + lines.SCOLOR_AUTOCMT)
            )
            end = lines.SCOLOR_OFF + lines.SCOLOR_AUTOCMT + marker + "0000000080000000 "
            line = re.sub(start + r"[\w$]+:" + re.escape(end), "", line)
        return lines.tag_remove(line)


class Ida95(SdkAdapter):
    name = "ida-9.5"

    def coroutine_frame_names(self, raw):
        # The 9.5 PDB loader keeps the decorated symbol and suffix separator.
        return super().coroutine_frame_names(raw)[::-1]

    def declare_segmented_callback(self, declaration):
        # 9.5 can report a parser error but still install a default-width
        # pointer for a 16-bit callback. Build the function and pointer separately.
        match = re.fullmatch(
            r"\s*typedef\s+([^;{}()]+?)\s*\(\s*"
            r"(?:(__(?:cdecl|pascal|stdcall|fastcall))\s+)?"
            r"(__near|__far)\s*\*\s*([A-Za-z_]\w*)\s*\)\s*(\([^;{}]*\))\s*;\s*",
            declaration,
        )
        if not match:
            return None
        result, cc, distance, name, args = match.groups()
        width = 2 if distance == "__near" else 4
        t = self.types
        named, fn = self.named_function(f"{result} {cc or ''} {distance} {name}{args};")
        ptr, previous = t.tinfo_t(), t.tinfo_t()
        if named != name or fn is None or not ptr.create_ptr(fn, width) or ptr.get_size() != width:
            raise ValueError(f"Cannot construct the {distance} callback {name}")
        if previous.get_named_type(name):
            if previous.get_size() == width and previous.equals_to(ptr):
                return 0
            raise ValueError(f"Different type already exists for {name}")
        if ptr.set_named_type(None, name) != t.TERR_OK:
            raise ValueError(f"Failed to install {name}")
        saved = t.tinfo_t()
        if (
            not saved.get_named_type(name)
            or not saved.is_funcptr()
            or saved.get_size() != width
            or not saved.get_pointed_object().equals_to(fn)
        ):
            raise ValueError(f"Callback readback failed for {name}")
        return 0

    def _signature(self, text, original):
        # Abstract signatures can silently lose parameter names. A named
        # declaration with the SDK's undecorated name is already unambiguous.
        name, candidate = self.named_function(text + ";")
        if name and re.search(r"\b" + re.escape(name) + r"\s*\(", text):
            return candidate
        return super()._signature(text, original)


_ADAPTERS = {(9, 0): Ida90, (9, 1): Ida91, (9, 2): Ida92, (9, 3): Ida93, (9, 4): Ida94, (9, 5): Ida95}


def select_sdk(kernel, types) -> SdkAdapter:
    """Only choose an exact major/minor match, including its service packs."""
    return _ADAPTERS.get(parse_kernel_version(kernel)[:2], SdkAdapter)(kernel, types)
