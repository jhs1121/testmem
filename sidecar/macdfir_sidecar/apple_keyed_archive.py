from __future__ import annotations

import hashlib
import plistlib
from datetime import datetime
from pathlib import Path
from typing import Any


def safe_scalar(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, bytes):
        nested = decode_nskeyedarchiver(value)
        if nested is not None:
            return nested
        try:
            text = value.decode("utf-8")
            if text.isprintable():
                return text
        except UnicodeDecodeError:
            pass
        return {"bytes_length": len(value), "hex_preview": value[:64].hex()}
    return value


def resolve_archive_object(value: Any, objects: list[Any], seen: frozenset[int] = frozenset()) -> Any:
    if isinstance(value, plistlib.UID):
        index = int(value.data)
        if index in seen or index >= len(objects):
            return {"unresolved_uid": index}
        return resolve_archive_object(objects[index], objects, seen | {index})
    if isinstance(value, dict):
        if "NS.keys" in value and "NS.objects" in value:
            keys = [resolve_archive_object(item, objects, seen) for item in value.get("NS.keys") or []]
            values = [resolve_archive_object(item, objects, seen) for item in value.get("NS.objects") or []]
            return {str(key): val for key, val in zip(keys, values)}
        if "NS.objects" in value and len(value) <= 2:
            return [resolve_archive_object(item, objects, seen) for item in value.get("NS.objects") or []]
        if "NS.string" in value:
            return resolve_archive_object(value["NS.string"], objects, seen)
        if "NS.data" in value:
            return resolve_archive_object(value["NS.data"], objects, seen)
        return {str(key): resolve_archive_object(item, objects, seen) for key, item in value.items() if key != "$class"}
    if isinstance(value, list):
        return [resolve_archive_object(item, objects, seen) for item in value]
    return safe_scalar(value)


def decode_nskeyedarchiver(data: bytes) -> Any | None:
    try:
        plist = plistlib.loads(data)
    except Exception:
        return None
    if not isinstance(plist, dict):
        return plist
    if plist.get("$archiver") != "NSKeyedArchiver":
        return plist
    objects = plist.get("$objects") or []
    top = plist.get("$top") or {}
    root = top.get("root") if isinstance(top, dict) else None
    if root is None:
        return plist
    return resolve_archive_object(root, objects)


def flatten_decoded(value: Any, prefix: str = "", output: dict[str, Any] | None = None, max_items: int = 300) -> dict[str, Any]:
    if output is None:
        output = {}
    if len(output) >= max_items:
        return output
    if isinstance(value, dict):
        for key, item in value.items():
            flatten_decoded(item, f"{prefix}.{key}" if prefix else str(key), output, max_items)
    elif isinstance(value, list):
        for index, item in enumerate(value[:100]):
            flatten_decoded(item, f"{prefix}[{index}]", output, max_items)
    elif isinstance(value, (str, int, float, bool)) or value is None:
        output[prefix] = value
    else:
        output[prefix] = str(value)[:500]
    return output


def redact_sensitive_values(value: Any, key_name: str = "") -> Any:
    sensitive = any(token in key_name.lower() for token in ("v_data", "password", "passwd", "secret", "token", "credential", "privatekey", "private_key"))
    if sensitive and isinstance(value, (bytes, str)):
        raw = value if isinstance(value, bytes) else value.encode("utf-8", "ignore")
        return {"redacted": True, "value_length": len(raw), "value_sha256": hashlib.sha256(raw).hexdigest(), "redaction_reason": "credential-or-secret-like plist field"}
    if isinstance(value, dict):
        return {key: redact_sensitive_values(item, str(key)) for key, item in value.items()}
    if isinstance(value, list):
        return [redact_sensitive_values(item, key_name) for item in value]
    return value


def scan_keyed_archive_file(path: Path, relative: str) -> list[dict[str, Any]]:
    try:
        data = path.read_bytes()
    except OSError:
        return []
    if not data.startswith((b"bplist00", b"<?xml", b"<plist")):
        return []
    try:
        plist = plistlib.loads(data)
    except Exception:
        return []
    is_keyed = isinstance(plist, dict) and plist.get("$archiver") == "NSKeyedArchiver"
    decoded = decode_nskeyedarchiver(data) if is_keyed else plist
    decoded = redact_sensitive_values(decoded)
    flattened = flatten_decoded(decoded)
    interesting = any(any(token in key.lower() for token in ("time", "date", "url", "user", "account", "token", "message", "latitude", "longitude", "phone", "mail")) or isinstance(value, str) and len(value) > 3 for key, value in flattened.items())
    if not flattened or not interesting:
        return []
    return [{
        "record_type": "apple_keyed_archive" if is_keyed else "apple_plist_record",
        "file": relative,
        "keyed_archive": is_keyed,
        "decoded_values": flattened,
        "decoded_value_count": len(flattened),
        "manual_next_step": "Apple plist/NSKeyedArchiver object graph decoded into dotted scalar fields. Object class names are omitted from values; validate timestamps (often Apple epoch seconds), identifiers and nested data against the original plist before attribution.",
    }]


def decode_blob_fields(value: bytes) -> dict[str, Any]:
    decoded = decode_nskeyedarchiver(value)
    if decoded is None:
        return {}
    flattened = flatten_decoded(decoded)
    result = {"apple_plist_values": flattened}
    if isinstance(decoded, dict) or isinstance(decoded, list):
        result["apple_keyed_archive"] = True
    return result
