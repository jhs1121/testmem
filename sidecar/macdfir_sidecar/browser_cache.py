from __future__ import annotations

import gzip
import hashlib
import json
import re
import zlib
from pathlib import Path
from typing import Any

MAGIC_EXTENSIONS = [
    (b"\x89PNG\r\n\x1a\n", ".png", "image/png"),
    (b"\xff\xd8\xff", ".jpg", "image/jpeg"),
    (b"GIF87a", ".gif", "image/gif"),
    (b"GIF89a", ".gif", "image/gif"),
    (b"%PDF-", ".pdf", "application/pdf"),
    (b"PK\x03\x04", ".zip", "application/zip"),
]


def safe_name(text: str, limit: int = 80) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", text).strip("._")
    return (cleaned or "cache-entry")[:limit]


def detect_extension(data: bytes, content_type: str = "") -> tuple[str, str]:
    for magic, extension, mime in MAGIC_EXTENSIONS:
        if data.startswith(magic):
            return extension, mime
    lowered = content_type.lower().split(";", 1)[0].strip()
    mapping = {
        "text/html": (".html", "text/html"), "application/json": (".json", "application/json"), "text/plain": (".txt", "text/plain"),
        "image/png": (".png", "image/png"), "image/jpeg": (".jpg", "image/jpeg"), "image/gif": (".gif", "image/gif"),
        "application/javascript": (".js", "application/javascript"), "text/javascript": (".js", "text/javascript"), "text/css": (".css", "text/css"),
        "application/pdf": (".pdf", "application/pdf"), "image/webp": (".webp", "image/webp"), "image/svg+xml": (".svg", "image/svg+xml"),
    }
    if lowered in mapping:
        return mapping[lowered]
    if data[:100].lstrip().lower().startswith((b"<!doctype html", b"<html")):
        return ".html", "text/html"
    if data[:1] in {b"{", b"["}:
        return ".json", "application/json"
    if data and sum(byte in b"\t\n\r" or 32 <= byte < 127 for byte in data[:512]) / min(len(data), 512) > 0.9:
        return ".txt", "text/plain"
    return ".bin", content_type or "application/octet-stream"


def decode_cached_body(data: bytes, encoding: str) -> tuple[bytes, str]:
    lowered = encoding.lower().strip()
    try:
        if lowered == "gzip" or data.startswith(b"\x1f\x8b"):
            return gzip.decompress(data), "gzip"
        if lowered in {"deflate", "zlib"}:
            try:
                return zlib.decompress(data), "deflate"
            except zlib.error:
                return zlib.decompress(data, -15), "raw-deflate"
        if lowered == "br":
            try:
                import brotli  # type: ignore
                return brotli.decompress(data), "brotli"
            except Exception:
                return data, "brotli-unavailable-or-failed"
    except Exception:
        return data, f"{lowered or 'unknown'}-failed"
    return data, "identity"


def parse_cache_directory(cache_dir: Path, output_root: Path, max_entries: int = 500, max_entry_bytes: int = 5 * 1024 * 1024) -> list[dict[str, Any]]:
    try:
        from ccl_chromium_reader.ccl_chromium_cache import guess_cache_class  # type: ignore
    except Exception as exc:
        return [{"record_type": "browser_cache_error", "cache_directory": str(cache_dir), "error": f"ccl_chromium_reader unavailable: {exc}"[:300]}]
    cache_type = guess_cache_class(cache_dir)
    if cache_type is None:
        return []
    rows: list[dict[str, Any]] = []
    export_dir = output_root / safe_name(str(cache_dir.parent.name + "_" + cache_dir.name))
    export_dir.mkdir(parents=True, exist_ok=True)
    try:
        with cache_type(cache_dir) as cache:
            keys = list(cache.keys())
            try:
                parsed_keys = list(cache.cache_keys())
            except Exception:
                parsed_keys = []
            for key_index, raw_key in enumerate(keys[:max_entries], 1):
                key_obj = parsed_keys[key_index - 1] if key_index - 1 < len(parsed_keys) else None
                url = getattr(key_obj, "url", "") or raw_key
                try:
                    metas = cache.get_metadata(raw_key)
                    datas = cache.get_cachefile(raw_key)
                    data_locations = [str(item) for item in cache.get_location_for_cachefile(raw_key)]
                    metadata_locations = [str(item) for item in cache.get_location_for_metadata(raw_key)]
                except Exception as exc:
                    rows.append({"record_type": "browser_cache_entry_error", "cache_directory": str(cache_dir), "cache_key": raw_key, "error": str(exc)[:300]})
                    continue
                for version_index, (meta, data) in enumerate(zip(metas, datas), 1):
                    if data is None:
                        continue
                    if len(data) > max_entry_bytes:
                        data = data[:max_entry_bytes]
                        truncated = True
                    else:
                        truncated = False
                    attributes: dict[str, list[str]] = {}
                    request_time = response_time = ""
                    if meta is not None:
                        for header, value in meta.http_header_attributes:
                            attributes.setdefault(header, []).append(value)
                        request_time = meta.request_time.isoformat()
                        response_time = meta.response_time.isoformat()
                    content_type_values = attributes.get("content-type", [])
                    encoding_values = attributes.get("content-encoding", [""])
                    content_type = content_type_values[0] if content_type_values else ""
                    decoded, encoding = decode_cached_body(data, encoding_values[0] if encoding_values else "")
                    extension, detected_mime = detect_extension(decoded, content_type)
                    base = f"{key_index:04d}_{version_index}_{hashlib.sha256(raw_key.encode()).hexdigest()[:12]}"
                    raw_path = export_dir / (base + ".raw" + extension)
                    decoded_path = export_dir / (base + extension)
                    raw_path.write_bytes(data)
                    if decoded != data:
                        decoded_path.write_bytes(decoded)
                    else:
                        decoded_path = raw_path
                    rows.append({
                        "record_type": "browser_cache_entry",
                        "cache_directory": str(cache_dir),
                        "cache_format": cache_type.__name__,
                        "cache_key": raw_key,
                        "url": url,
                        "key_index": key_index,
                        "version_index": version_index,
                        "request_time": request_time,
                        "response_time": response_time,
                        "headers": attributes,
                        "content_type": content_type or detected_mime,
                        "content_encoding": encoding,
                        "payload_bytes": len(data),
                        "decoded_bytes": len(decoded),
                        "payload_sha256": hashlib.sha256(data).hexdigest(),
                        "decoded_sha256": hashlib.sha256(decoded).hexdigest(),
                        "raw_export_path": str(raw_path),
                        "decoded_export_path": str(decoded_path),
                        "truncated": truncated,
                        "data_locations": data_locations,
                        "metadata_locations": metadata_locations,
                        "manual_next_step": "Chromium cache entry exported byte-for-byte. Inspect decoded_export_path as a page/image/script/resource; use request/response times, exact URL/isolation key, original cache file location and hashes for attribution.",
                    })
            if len(keys) > max_entries:
                rows.append({"record_type": "browser_cache_summary", "cache_directory": str(cache_dir), "cache_keys": len(keys), "parsed_entries": max_entries, "manual_next_step": "Cache was capped. Increase max_entries or query the cache directory directly for later keys."})
    except Exception as exc:
        rows.append({"record_type": "browser_cache_error", "cache_directory": str(cache_dir), "error": str(exc)[:500]})
    return rows


def scan_browser_caches(root_path: Path, output_dir: Path, max_directories: int = 20, max_entries: int = 500) -> list[dict[str, Any]]:
    candidates: list[Path] = []
    if root_path.is_dir():
        for path in sorted(root_path.rglob("*")):
            if len(candidates) >= max_directories:
                break
            if not path.is_dir():
                continue
            lowered = str(path).replace("\\", "/").lower()
            if path.name.lower() in {"cache", "cache_data", "code cache"} and any(token in lowered for token in ["chrome", "chromium", "edge", "brave", "profile", "user data"]):
                candidates.append(path)
    rows: list[dict[str, Any]] = []
    export_root = output_dir / "browser_cache_exports"
    for cache_dir in candidates:
        rows.extend(parse_cache_directory(cache_dir, export_root, max_entries=max_entries))
    return rows
