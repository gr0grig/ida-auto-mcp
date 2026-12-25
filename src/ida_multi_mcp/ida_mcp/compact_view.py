"""Display-only reduction of Hex-Rays C text. Protect strings and comments."""
import re

_TYPE = r"(?:(?:const|volatile|signed|unsigned)\s+)*(?:int|short|char|long(?: long)?|float|double|void|bool|__int(?:8|16|32|64)|_(?:BYTE|WORD|DWORD|QWORD|OWORD))\b(?:\s*\*)*"
_LOCAL = re.compile(r"^\s*" + _TYPE + r"\s*\b[A-Za-z_]\w*(?:\[\d+\])*\s*;\s*(?://.*)?$")
_TOKEN = re.compile(r'''(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|//[^\n]*|/\*.*?\*/)|(?P<cast>(?<![\w)])\(''' + _TYPE + r"\)(?=[\w*&(!~+-]))", re.S)


def compact_pseudocode(code):
    # Keep statement boundaries and all initialized declarations. Removing
    # variables or casts is suitable only for rapid visual inspection.
    lines = []
    header = True
    declarations = False
    for line in code.splitlines():
        if header and "{" in line:
            header = False
            declarations = True
        elif declarations and line.strip():
            if _LOCAL.fullmatch(line):
                continue
            declarations = False
        if line.strip():
            lines.append(line)
    return _TOKEN.sub(lambda m: "" if m["cast"] else m[0], "\n".join(lines))
