"""Display-only reduction of Hex-Rays C text. Protect strings and comments."""

import re
from functools import lru_cache

_TYPE = r"(?:(?:const|volatile|signed|unsigned)\s+)*(?:int|short|char|long(?: long)?|float|double|void|bool|__int(?:8|16|32|64)|_(?:BYTE|WORD|DWORD|QWORD|OWORD))\b(?:\s*\*)*"
_OTHER = r"(?:(?:const|volatile|struct|union|enum)\s+)*(?P<udt>[\w$]+(?:::[\w$]+)*)(?:\s*\*)*"
_ANY = "(?:" + _TYPE + "|" + _OTHER + ")"
# Only discard a bare Hex-Rays storage annotation on an omitted declaration.
# Keep qualifiers, user notes and comments on statements or standalone lines.
_STORAGE = re.compile(
    r"//\s*(?:(?:[re]?(?:[abcd]x|[sd]i|[bs]p)|[abcd][hl]|[sd]il|[bs]pl|"
    r"r(?:[89]|1[0-5])[bdw]?|[xyz]mm\d{1,2})|"
    r"(?:\[[re](?:sp|bp)[+-][0-9A-F]+h?\]\s*){1,2})\s*"
)
_LOCAL = re.compile(r"^(?P<indent>\s*)" + _ANY + r"\s*\b[A-Za-z_]\w*(?:\[\d+\])*\s*;\s*(?P<comment>//.*)?$")
_TOKEN = re.compile(
    r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|//[^\n]*|/\*.*?\*/)|(?P<cast>(?<![\w)])\("""
    + _ANY
    + r"\)(?=[\w*&(!~+-]))",
    re.S,
)


def compact_pseudocode(code, is_type=None):
    @lru_cache(maxsize=256)
    def known(name):
        if not name:
            return True
        if is_type:
            return is_type(name)
        try:
            import ida_typeinf
        except ImportError:
            return False
        return bool(ida_typeinf.tinfo_t().get_named_type(None, name))

    lines = []
    header = True
    declarations = False
    for line in code.splitlines():
        if header and "{" in line:
            header = False
            declarations = True
        elif declarations and line.strip():
            match = _LOCAL.fullmatch(line)
            if match and known(match["udt"]):
                if match["comment"] and not _STORAGE.fullmatch(match["comment"]):
                    lines.append(match["indent"] + match["comment"])
                continue
            if not line.lstrip().startswith("//"):
                declarations = False
        if line.strip():
            lines.append(line)
    return _TOKEN.sub(lambda m: "" if m["cast"] and known(m["udt"]) else m[0], "\n".join(lines))
