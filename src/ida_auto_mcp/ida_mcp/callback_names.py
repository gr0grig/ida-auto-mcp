"""Keep parameter names which the IDA C parser strips in pointer members."""
import re

import ida_typeinf as ti

from .compat import parse_type

# Only rewrite ordinary, directly declared function pointers. The C parser
# validates the complete record first and remains authoritative for all types.
_RECORD = re.compile(r"\b(?:struct|union)\b\s*(\x60[^\x60]+\x60|[\w$:]+)?\s*\{")
_POINTER = re.compile(
    r"([^(){};]+?)\(\s*((?:__\w+\s*)?)\*\s*"
    r"(?:(?:const|volatile|restrict|__restrict|__ptr32|__ptr64|__unaligned)\s+|\*\s*)*"
    r"([\w$]+)\s*(?:\[[^\[\];{}]*\]\s*)*\)\s*(\(.*\))", re.S)
_IGNORED = re.compile(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', re.S)


def _members(tif):
    return [(m.name, m.offset, m.size, m.type.serialize()[0]) for m in tif.iter_udt()]


def _pointer(field):
    while field.is_array() or (field.is_ptr() and not field.is_funcptr()):
        field = field.get_array_element() if field.is_array() else field.get_pointed_object()
    return field


def _with_names(field, fn):
    """Rebuild from the IDA type so pointer attributes and array bounds survive."""
    result = ti.tinfo_t()
    if field.is_array():
        array = ti.array_type_data_t()
        if not field.get_array_details(array):
            raise ValueError("Cannot read callback array")
        array.elem_type = _with_names(array.elem_type, fn)
        if not result.create_array(array):
            raise ValueError("Cannot rebuild callback array")
    else:
        metadata = ti.ptr_type_data_t()
        if not field.get_ptr_details(metadata):
            raise ValueError("Cannot read callback pointer")
        metadata.obj_type = fn if field.is_funcptr() else _with_names(metadata.obj_type, fn)
        if not result.create_ptr(metadata):
            raise ValueError("Cannot rebuild callback pointer")
    result.set_modifiers(field.get_modifiers())
    if not result.equals_to(field):
        raise ValueError("Callback type changed")
    return result


def _signature(field):
    field = _pointer(field)
    details = ti.func_type_data_t()
    if not field.is_funcptr() or not field.get_pointed_object().get_func_details(details):
        raise ValueError("Cannot read callback prototype")
    return details


def _active_source(source):
    """Use the native C preprocessor to select branches in a private TIL."""
    source = re.sub(r"\\\r?\n", "", source)
    if not re.search(r"(?m)^\s*#", source):
        return _IGNORED.sub(" ", source)
    import uuid
    marker = "mcp_line_" + uuid.uuid4().hex + "_"
    fields, probe = {}, []
    # Keep directives in place, including blank lines. Never replay includes,
    # side-effecting pragmas, or unknown directives for this secondary pass.
    clean = _IGNORED.sub(lambda m: " " + "\n" * m[0].count("\n"), source)
    directive = re.compile(r"\s*#\s*(define|undef)\s+([A-Za-z_]\w*)(.*)")
    for i, line in enumerate(clean.splitlines()):
        if line.lstrip().startswith("#"):
            if re.match(r"\s*#\s*pragma\s+pack\b", line):
                probe.append("")
            elif re.match(r"\s*#\s*(?:if|ifdef|ifndef|elif|else|endif|define|undef)\b", line):
                if any(word in line for word in ("__COUNTER__", "__LINE__", "__FILE__", "__has_include")):
                    return ""
                probe.append(line)
                if directive.match(line):
                    # Only definitions in active branches may change the map.
                    fields[marker + str(i)] = line
                    probe.append(f"typedef int {marker}{i};")
            else:
                return ""
        elif line.strip():
            fields[marker + str(i)] = line
            probe.append(f"typedef int {marker}{i};")
        else:
            probe.append("")
    library = ti.new_til("mcp_active", "Transient conditional declaration markers")
    if not library:
        return ""
    try:
        if ti.parse_decls(library, "\n".join(probe) + "\n", None, ti.HTI_DCL):
            return ""
        aliases, active = {}, []
        for name, line in fields.items():
            if not ti.tinfo_t().get_named_type(library, name):
                continue
            if match := directive.match(line):
                op, key, value = match.groups()
                if op == "undef":
                    aliases.pop(key, None)
                else:
                    aliases[key] = value.strip()
                continue
            # Expand only convention aliases. A macro can otherwise redirect
            # the record or member to an unrelated existing declaration.
            for word in set(re.findall(r"[A-Za-z_]\w*", line)) & aliases.keys():
                value, visited = word, set()
                while value in aliases and value not in visited:
                    visited.add(value)
                    value = aliases[value]
                if value in visited or value not in {
                        "__cdecl", "__fastcall", "__stdcall", "__thiscall",
                        "__vectorcall", "__usercall", "__userpurge"}:
                    return ""
                line = re.sub(r"\b" + re.escape(word) + r"\b", value, line)
            active.append(line)
        return "\n".join(active)
    finally:
        ti.free_til(library)


def _records(source, parent=None):
    """Find nested records using the actual member's IDA type name."""
    cursor = 0
    while match := _RECORD.search(source, cursor):
        depth = 1
        end = match.end()
        while end < len(source) and depth:
            depth += (source[end] == "{") - (source[end] == "}")
            end += 1
        if depth:
            return
        body = source[match.end():end-1]
        cursor = end
        record = (match[1] or "").strip(chr(96))
        tail = re.match(r"\s*(\x60[^\x60]+\x60|[\w$]+)\s*;", source[end:])
        if parent:
            if not tail:
                continue
            field = next((m for m in parent.iter_udt() if m.name == tail[1]), None)
            if field is None or not field.type.is_udt():
                continue
            record = field.type.get_type_name()
        elif not record and tail and re.search(r"\btypedef\s*$", source[:match.start()]):
            record = tail[1].strip(chr(96))
        if not record:
            continue
        if "{" in body:
            enclosing = ti.tinfo_t()
            if enclosing.get_named_type(None, record):
                yield from _records(body, enclosing)
            while "{" in body:
                reduced = re.sub(r"\{[^{}]*\}", " ", body)
                if reduced == body:
                    break
                body = reduced
        yield record, body


def _callback_fields(body):
    """Split grouped pointer members only at top-level declarator commas."""
    for field in body.split(";"):
        if "*" not in field:
            continue
        start = depth = 0
        quoted = False
        ret = ""
        for pos, char in enumerate(field + ","):
            if char == chr(96):
                quoted = not quoted
            elif not quoted:
                if char in "([":
                    depth += 1
                elif char in ")]":
                    depth -= 1
                elif char == "," and depth == 0:
                    part = field[start:pos].strip()
                    if ret:
                        part = ret + " " + part
                    match = _POINTER.fullmatch(part)
                    if not start and pos < len(field):
                        if match:
                            ret = match[1]
                        else:
                            # A scalar can share a type with a callback, e.g.
                            # int version, (*read)(int key).
                            scalar = re.fullmatch(r"([^(){};*]+?)\s+[\w$]+", part)
                            if scalar:
                                ret = scalar[1]
                    yield part, match
                    start = pos + 1


def preserve_names(source, quote, warnings=None):
    if "*" not in source:
        return []
    reports = []
    active = _active_source(source)
    if not active and warnings is not None:
        warnings["callback_names_warning"] = "Could not safely resolve preprocessor output. Verify callback names."
    for record, body in _records(quote(active)):
        declarations = {}
        for field, match in _callback_fields(body):
            if not match and warnings is not None and re.search(r"\([^()]*\*[^()]*\)\s*\(", field):
                warnings["callback_names_warning"] = "Unsupported callback declarator. Verify parameter names."
            if match:
                ret, convention, name, args = match.groups()
                declarations[name] = quote(f"{ret} {convention} mcp_callback{args};")
        if not declarations:
            continue
        tif, udt = ti.tinfo_t(), ti.udt_type_data_t()
        if not tif.get_named_type(None, record) or not tif.get_udt_details(udt):
            if warnings is not None:
                warnings["callback_names_warning"] = "Could not read the declared record. Verify callback names."
            continue
        layout = _members(tif)
        size = tif.get_size()
        changed = False
        no_names = set()
        expected = {}
        for member in udt:
            decl = declarations.get(member.name)
            if not decl or not _pointer(member.type).is_funcptr():
                continue
            # Parsing the same declarator as a function retains the names.
            # Copy names only, never replace the ABI with a newly inferred one.
            fn = parse_type(decl, quoted_names=True)
            if fn is None:
                continue
            names, actual = ti.func_type_data_t(), _signature(member.type)
            if not fn.get_func_details(names) or len(names) != len(actual):
                continue
            if not all(a.type.equals_to(b.type) for a, b in zip(actual, names)):
                continue
            wanted = [n.name or a.name for a, n in zip(actual, names)]
            if not any(wanted):
                if not len(actual):
                    no_names.add(member.name)
                continue
            expected[member.name] = wanted
            if [a.name for a in actual] == wanted:
                continue
            for i, name in enumerate(wanted):
                actual[i].name = name
            if not fn.create_func(actual):
                raise ValueError(f"Cannot bind callback names for {record}.{member.name}")
            member.type = _with_names(member.type, fn)
            changed = True
        if warnings is not None and declarations.keys() - expected.keys() - no_names:
            warnings["callback_names_warning"] = "Some callback names could not be verified. Check callback_names."
        if not expected:
            continue
        updated = ti.tinfo_t()
        if changed and (not updated.create_udt(udt, ti.BTF_UNION if tif.is_union() else ti.BTF_STRUCT)
                or _members(updated) != layout or updated.get_size() != size
                or updated.set_named_type(None, record, ti.NTF_REPLACE) != ti.TERR_OK):
            raise ValueError(f"Cannot preserve callback layout for {record}")
        fresh = ti.tinfo_t()
        if not fresh.get_named_type(None, record) or fresh.get_size() != size or _members(fresh) != layout:
            raise ValueError(f"Layout changed after saving {record}")
        actual = {m.name: [a.name for a in _signature(m.type)] for m in fresh.iter_udt() if m.name in expected}
        if actual != expected:
            raise ValueError(f"Callback parameter names changed after saving {record}")
        reports.append(dict(record=record, verified=len(expected)))
    return reports
