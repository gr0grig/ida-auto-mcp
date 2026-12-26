"""Keep parameter names which the IDA C parser strips in pointer members."""
import re

import ida_typeinf as ti

from .compat import parse_type

# Only rewrite ordinary, directly declared function pointers. The C parser
# validates the complete record first and remains authoritative for all types.
_RECORD = re.compile(r"\b(?:struct|union)\b\s*([\w$:]+)?\s*\{")
_POINTER = re.compile(
    r"([^(){};]+?)\(\s*((?:__\w+\s*)?)\*\s*([\w$]+)\s*\)\s*(\(.*\))", re.S)
_IGNORED = re.compile(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', re.S)


def _members(tif):
    return [(m.name, m.offset, m.size, m.type.serialize()[0]) for m in tif.iter_udt()]


def _signature(field):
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
    macros = set(re.findall(r"(?m)^\s*#\s*(?:define|undef)\s+([A-Za-z_]\w*)", clean))
    if macros and any(macros.intersection(re.findall(r"[A-Za-z_]\w*", line))
                      for line in clean.splitlines() if not line.lstrip().startswith("#")):
        # The source identifier may name an unrelated existing type or
        # member. Never bind names through unexpanded macro text.
        return ""
    for i, line in enumerate(clean.splitlines()):
        if line.lstrip().startswith("#"):
            if re.match(r"\s*#\s*pragma\s+pack\b", line):
                probe.append("")
            elif re.match(r"\s*#\s*(?:if|ifdef|ifndef|elif|else|endif|define|undef)\b", line):
                if "__COUNTER__" in line or "__has_include" in line:
                    return ""
                probe.append(line)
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
        return "\n".join(line for name, line in fields.items() if ti.tinfo_t().get_named_type(library, name))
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
        record = match[1]
        tail = re.match(r"\s*([\w$]+)\s*;", source[end:])
        if parent:
            if not tail:
                continue
            field = next((m for m in parent.iter_udt() if m.name == tail[1]), None)
            if field is None or not field.type.is_udt():
                continue
            record = field.type.get_type_name()
        elif not record and tail and re.search(r"\btypedef\s*$", source[:match.start()]):
            record = tail[1]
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


def preserve_names(source, quote):
    if "*" not in source:
        return []
    reports = []
    for record, body in _records(_active_source(source)):
        declarations = {}
        for field in body.split(";"):
            match = _POINTER.fullmatch(field.strip())
            if match:
                ret, convention, name, args = match.groups()
                declarations[name] = quote(f"{ret} {convention} mcp_callback{args};")
        if not declarations:
            continue
        tif, udt = ti.tinfo_t(), ti.udt_type_data_t()
        if not tif.get_named_type(None, record) or not tif.get_udt_details(udt):
            continue
        layout = _members(tif)
        size = tif.get_size()
        changed = False
        expected = {}
        for member in udt:
            decl = declarations.get(member.name)
            if not decl or not member.type.is_funcptr():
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
                continue
            expected[member.name] = wanted
            if [a.name for a in actual] == wanted:
                continue
            for i, name in enumerate(wanted):
                actual[i].name = name
            pointer, metadata = ti.tinfo_t(), ti.ptr_type_data_t()
            if not fn.create_func(actual) or not member.type.get_ptr_details(metadata):
                raise ValueError(f"Cannot bind callback names for {record}.{member.name}")
            metadata.obj_type = fn
            if not pointer.create_ptr(metadata) or not pointer.equals_to(member.type):
                raise ValueError(f"Callback type changed for {record}.{member.name}")
            member.type = pointer
            changed = True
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
