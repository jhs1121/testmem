from __future__ import annotations


def zip_member_display_name(name: str) -> str:
    """Recover legacy non-UTF-8 ZIP member names, especially GBK/GB18030 archives.

    Python's zipfile decodes names without the UTF-8 flag as CP437. Re-encoding
    with CP437 recovers the original byte sequence for common East Asian legacy
    encodings. If round-tripping is impossible or decoding fails, keep the name.
    """
    if not name or all(ord(char) < 128 for char in name):
        return name
    try:
        raw = name.encode("cp437")
    except UnicodeEncodeError:
        return name
    candidates = []
    for encoding in ("utf-8", "gb18030", "big5", "shift_jis"):
        try:
            value = raw.decode(encoding)
        except (UnicodeDecodeError, UnicodeError):
            continue
        if value and value != name and all(char not in value for char in "\x00\ufffd"):
            candidates.append(value)
    if not candidates:
        return name
    # GB18030 is the most common legacy encoding in Chinese forensic archives;
    # prefer it when valid, otherwise use the first valid decoding.
    for encoding in ("gb18030", "utf-8", "big5", "shift_jis"):
        try:
            value = raw.decode(encoding)
        except (UnicodeDecodeError, UnicodeError):
            continue
        if value in candidates:
            return value
    return candidates[0]
