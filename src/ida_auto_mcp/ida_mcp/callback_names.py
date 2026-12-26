"""Keep parameter names which the IDA C parser strips in pointer members."""
import re

import ida_typeinf as ti

# Only rewrite ordinary, directly declared function pointers. The C parser
# validates the complete record first and remains authoritative for all types.
_RECORD = re.compile(r"\b(?:struct|union)\s+([\w$:]+)\s*\{([^{}]*)\}\s*;", re.S)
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


def preserve_names(source, quote):
    if not hasattr(ti, "PT_QUOTED_NAMES") or "*" not in source:
        return []
    reports = []
    clean = _IGNORED.sub(" ", source)
    # The source of a disabled declaration is still visible to a regex.
    # Only the native parser knows which branches/macros were active.
    if re.search(r"(?m)^[ \t]*#(?![ \t]*pragma[ \t]+pack\b)", clean):
        return []
    for record, body in _RECORD.findall(clean):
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
            fn = ti.tinfo_t()
            if not ti.parse_decl(fn, None, decl, ti.PT_SIL | ti.PT_QUOTED_NAMES):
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
