"""Lossless response encodings. Never used for scan identity or execution."""

import json


def _wire(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def _table(records, *, sparse=False):
    """Keep JSON null distinct from an absent key. Sparse rows end in an optional object."""
    if not isinstance(records, list) or not 2 <= len(records) <= 50000:
        return None
    if not all(isinstance(row, dict) for row in records):
        return None
    first = records[0]
    if not first or len(first) > 128:
        return None
    if sparse:
        columns = [k for k in first if all(k in r for r in records)]
    else:
        columns = list(first)
        # Reconstruct printed JSON in the original order, including nested keys.
        if any(len(r) != len(columns) or list(r) != columns for r in records):
            return None
    if not columns:
        return None
    rows = [[r[k] for k in columns] for r in records]
    if sparse:
        common = set(columns)
        for row, source in zip(rows, records):
            if len(source) > len(columns):
                row.append({k: v for k, v in source.items() if k not in common})

    values = {}
    for i, key in enumerate(columns):
        # Only encode string-only columns. No integer can be mistaken for an index.
        if not all(isinstance(r[i], str) for r in rows):
            continue
        index = {}
        for r in rows:
            index.setdefault(r[i], len(index))
            if len(index) > min(128, len(rows) // 2):
                break
        else:
            labels = list(index)
            if (len(_wire({key: labels})) + sum(len(str(index[r[i]])) for r in rows)
                    + len(rows) < sum(len(r[i]) + 2 for r in rows)):
                values[key] = labels
                for r in rows:
                    r[i] = index[r[i]]
    return rows, dict(columns=columns, **({"values": values} if values else {}))


def compact_scan(page):
    table = _table(page["findings"], sparse=True)
    if table is None:
        return page
    rows, meta = table
    packed = {"findings": rows, **{"finding_" + k: v for k, v in meta.items()}}
    if len(_wire(packed)) >= len(_wire({"findings": page["findings"]})):
        return page
    return {**page, **packed}


def _printed(text):
    """Only unwrap one JSON document if Python can reproduce every character."""
    if not 64 <= len(text) <= 4_194_304 or text[0] not in "[{":
        return None
    body = text.removesuffix("\n")
    obj = json.loads(body)
    if not isinstance(obj, (dict, list)):
        return None
    ascii_only = body.isascii()
    if ascii_only and "\\u" in body:
        # A lone surrogate in escaped JSON is valid text but cannot be sent
        # as raw UTF-8 by the MCP transport.
        _wire(obj).encode("utf-8")
    for tight in (False, True):
        rebuilt = json.dumps(obj, ensure_ascii=ascii_only, allow_nan=False,
                             separators=(",", ":") if tight else None)
        if rebuilt == body:
            return obj, dict(json="ascii" if ascii_only else "utf8", tight=tight,
                             newline=body != text)
    return None


def compact_python(output, json_result):
    """Compare the original output digest first. Only pack successful regular results."""
    if output.get("unchanged") or output.get("stderr"):
        return output
    result = output.copy()
    for field in ("result", "stdout"):
        value = original = output[field]
        meta = {}
        try:
            if isinstance(value, str) and (field == "stdout" or not json_result):
                decoded = _printed(value)
                if decoded is None:
                    continue
                value, meta = decoded
            table = _table(value)
            if table is not None:
                rows, schema = table
                if len(_wire([rows, schema])) < len(_wire(value)):
                    value = rows
                    meta.update(schema)
            if meta:
                packed = {field: value, field + "_format": meta}
                size = len(_wire({field: original}))
                # A tiny character win can still cost more tokens in metadata.
                if size - len(_wire(packed)) >= max(24, size // 100):
                    result.update(packed)
        except (ValueError, RecursionError, OverflowError):
            # Unrecognized, non-finite, or deeply nested printed text stays verbatim.
            continue
    return result
