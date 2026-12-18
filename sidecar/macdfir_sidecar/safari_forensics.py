from __future__ import annotations

import hashlib
import json
import plistlib
import re
import sqlite3
import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

APPLE_EPOCH = datetime(2001, 1, 1, tzinfo=timezone.utc)


def apple_time(value: Any) -> str:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return ""
    try:
        return datetime.fromtimestamp(number + APPLE_EPOCH.timestamp(), tz=timezone.utc).isoformat()
    except (OSError, OverflowError, ValueError):
        return ""


def iso_time(value: Any) -> str:
    if isinstance(value, datetime):
        return (value if value.tzinfo else value.replace(tzinfo=timezone.utc)).isoformat()
    try:
        number = float(value)
    except (TypeError, ValueError):
        return ""
    if number < 1000000000:
        return apple_time(number)
    try:
        return datetime.fromtimestamp(number, tz=timezone.utc).isoformat()
    except (OSError, OverflowError, ValueError):
        return ""


def sqlite_readonly(path: Path) -> sqlite3.Connection:
    import urllib.parse
    conn = sqlite3.connect("file:" + urllib.parse.quote(str(path), safe="/") + "?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def parse_safari_history_db(path: Path, source: str, max_rows: int = 10000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        conn = sqlite_readonly(path)
    except Exception:
        return rows
    try:
        tables = {str(row[0]) for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"history_items", "history_visits"} <= tables:
            return rows
        item_columns = {str(col[1]) for col in conn.execute("PRAGMA table_info(history_items)")}
        visit_columns = {str(col[1]) for col in conn.execute("PRAGMA table_info(history_visits)")}
        status_expr = "i.status_code" if "status_code" in item_columns else "NULL AS status_code"
        query = f"""
        SELECT v.id AS visit_id, v.history_item AS history_item_id, v.visit_time, v.title, v.load_successful,
               i.url, i.domain_expansion, i.visit_count, {status_expr}
        FROM history_visits v JOIN history_items i ON i.id = v.history_item
        ORDER BY v.visit_time LIMIT ?
        """
        for item in conn.execute(query, (max_rows,)):
            rows.append({
                "record_type": "safari_history_visit",
                "database": source,
                "visit_id": item["visit_id"],
                "history_item_id": item["history_item_id"],
                "timestamp": item["visit_time"],
                "timestamp_utc": apple_time(item["visit_time"]),
                "url": item["url"] or "",
                "title": item["title"] or "",
                "domain": item["domain_expansion"] or "",
                "visit_count": item["visit_count"],
                "load_successful": bool(item["load_successful"]),
                "status_code": item["status_code"],
                "manual_next_step": "Safari history visit. visit_time is Apple Core Animation seconds since 2001-01-01 UTC; correlate title/url with history_items aggregated visit_count and cached page artifacts.",
            })
        if "history_tombstones" in tables:
            try:
                for tombstone in conn.execute("SELECT id,url,generation,created FROM history_tombstones ORDER BY created LIMIT ?", (max_rows,)):
                    rows.append({
                        "record_type": "safari_history_tombstone",
                        "database": source,
                        "tombstone_id": tombstone["id"],
                        "url": tombstone["url"] or "",
                        "generation": tombstone["generation"],
                        "timestamp": tombstone["created"],
                        "timestamp_utc": apple_time(tombstone["created"]),
                        "manual_next_step": "Safari history tombstone marks a deleted/sync-suppressed URL. Treat it as deletion metadata, not a normal visit; correlate generation/time with live history and SQLite WAL/freelist evidence.",
                    })
            except Exception:
                pass
    except Exception:
        return rows
    finally:
        conn.close()
    return rows


def walk_plist_urls(value: Any, key_path: str = "") -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if isinstance(value, dict):
        url_keys = [key for key in value if "url" in str(key).lower()]
        for key in url_keys:
            url = value.get(key)
            if isinstance(url, str) and ("://" in url or url.startswith("file:")):
                rows.append({
                    "key_path": key_path,
                    "url": url,
                    "title": str(value.get("title") or value.get("Title") or value.get("name") or value.get("Name") or ""),
                    "date": next((value.get(candidate) for candidate in ["DownloadEntryDateAddedKey", "date", "Date", "LastVisitedDate", "added"] if candidate in value), ""),
                    "raw_keys": sorted(str(item) for item in value.keys())[:80],
                    "entry": {str(item_key): item_value for item_key, item_value in value.items() if isinstance(item_value, (str, int, float, bool, datetime))},
                })
        for key, child in value.items():
            rows.extend(walk_plist_urls(child, f"{key_path}.{key}" if key_path else str(key)))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            rows.extend(walk_plist_urls(child, f"{key_path}[{index}]"))
    return rows


def parse_safari_plist(path: Path, source: str) -> list[dict[str, Any]]:
    try:
        with path.open("rb") as handle:
            value = plistlib.load(handle)
    except Exception:
        return []
    lowered = path.name.lower()
    rows: list[dict[str, Any]] = []
    if lowered in {"bookmarks.plist", "bookmarks.plist.plist"} or "bookmark" in lowered:
        def walk(node: Any, folder: str = "") -> None:
            if isinstance(node, dict):
                title = str(node.get("Title") or node.get("title") or "")
                children = node.get("Children") if isinstance(node.get("Children"), list) else []
                url = str((node.get("URLString") or node.get("URL") or ""))
                if url:
                    uri_dictionary = node.get("URIDictionary") if isinstance(node.get("URIDictionary"), dict) else node.get("URlDictionary") if isinstance(node.get("URlDictionary"), dict) else {}
                    reading_list = node.get("ReadingList") if isinstance(node.get("ReadingList"), dict) else {}
                    rows.append({
                        "record_type": "safari_bookmark",
                        "database": source,
                        "url": url,
                        "title": str(uri_dictionary.get("title") or title),
                        "folder": folder,
                        "bookmark_uuid": str(node.get("WebBookmarkUUID") or ""),
                        "bookmark_type": str(node.get("WebBookmarkType") or ""),
                        "reading_list_added_utc": iso_time(reading_list.get("DateAdded")),
                        "reading_list_preview": str(reading_list.get("PreviewText") or "")[:1000],
                        "sync_data": bool(node.get("Sync")),
                        "manual_next_step": "Safari bookmark. Folder path is reconstructed recursively; UUID/ReadingList metadata is preserved, and sync/WebBookmarkType fields should be inspected when attribution matters.",
                    })
                next_folder = (folder + "/" + title).strip("/") if title else folder
                for child in children:
                    walk(child, next_folder)
            elif isinstance(node, list):
                for child in node:
                    walk(child, folder)
        walk(value)
    if "download" in lowered:
        for hit in walk_plist_urls(value):
            rows.append({
                "record_type": "safari_download",
                "database": source,
                "url": hit["url"],
                "title": hit["title"],
                "timestamp_utc": iso_time(hit["date"]),
                "finished_timestamp_utc": iso_time(hit.get("entry", {}).get("DownloadEntryDateFinishedKey")),
                "download_path": str(hit.get("entry", {}).get("DownloadEntryPath") or ""),
                "bytes_so_far": hit.get("entry", {}).get("DownloadEntryProgressBytesSoFar"),
                "total_bytes": hit.get("entry", {}).get("DownloadEntryProgressTotalToLoad"),
                "key_path": hit["key_path"],
                "raw_keys": hit["raw_keys"],
                "manual_next_step": "Safari Downloads.plist URL entry. Key names vary by macOS/iOS version; inspect source plist entry at key_path for destination/path/progress metadata.",
            })
    if lowered == "extensions.plist" and isinstance(value, dict):
        for index, item in enumerate(value.get("Installed Extensions") or []):
            if not isinstance(item, dict):
                continue
            rows.append({
                "record_type": "safari_installed_extension",
                "database": source,
                "index": index,
                "archive_file_name": str(item.get("Archive File Name") or ""),
                "bundle_identifier": str(item.get("Bundle Directory Name") or ""),
                "enabled": bool(item.get("Enabled")),
                "raw_keys": sorted(str(key) for key in item.keys()),
                "manual_next_step": "Legacy Safari extension inventory entry. Locate the corresponding .safariextz archive or bundle when present and review contained scripts before assessing capability.",
            })
    if lowered == "lastsession.plist" and isinstance(value, dict):
        for window_index, window in enumerate(value.get("SessionWindows") or []):
            if not isinstance(window, dict):
                continue
            for tab_index, tab in enumerate(window.get("TabStates") or []):
                if not isinstance(tab, dict):
                    continue
                rows.append({
                    "record_type": "safari_last_session_tab",
                    "database": source,
                    "window_index": window_index,
                    "tab_index": tab_index,
                    "selected_tab": tab_index == window.get("SelectedTabIndex"),
                    "private_window": bool(window.get("IsPrivate")),
                    "window_uuid": str(window.get("WindowUUID") or ""),
                    "tab_uuid": str(tab.get("TabUUID") or ""),
                    "url": str(tab.get("TabURL") or ""),
                    "title": str(tab.get("TabTitle") or ""),
                    "timestamp_utc": iso_time(tab.get("LastVisitTime")),
                    "app_initiated": bool(tab.get("isAppInitiated")),
                    "manual_next_step": "Safari LastSession tab state. This is last-open session evidence, not necessarily a history visit; correlate UUID/title/time with History.db and cache bodies.",
                })
    if lowered == "topsites.plist" and isinstance(value, dict):
        for index, item in enumerate(value.get("TopSites") or []):
            if not isinstance(item, dict):
                continue
            rows.append({
                "record_type": "safari_top_site",
                "database": source,
                "index": index,
                "url": str(item.get("TopSiteURLString") or ""),
                "title": str(item.get("TopSiteTitle") or ""),
                "built_in": bool(item.get("TopSiteIsBuiltIn")),
                "displayed_sites_modified_utc": iso_time(value.get("DisplayedSitesLastModified")),
                "manual_next_step": "Safari TopSites entry reflects frequently/displayed sites and may include Apple built-ins; use built_in flag and modification timestamp rather than treating every entry as deliberate user activity.",
            })
    return rows


def read_cstring(data: bytes, offset: int, end: int) -> str:
    if offset < 0 or end <= offset or end > len(data):
        return ""
    raw = data[offset:end]
    raw = raw.split(b"\x00", 1)[0]
    return raw.decode("utf-8", "replace")


def parse_safari_binarycookies(path: Path, source: str, max_cookies: int = 10000) -> list[dict[str, Any]]:
    """Parse Cookies.binarycookies using the documented page/cookie layout.

    Format logic follows the MIT-licensed binarycookies project: big-endian page
    count/sizes in the file header, little-endian cookie offsets/sizes inside each
    page, and little-endian float Mac-epoch timestamps.
    """
    data = path.read_bytes()
    rows: list[dict[str, Any]] = []
    if len(data) < 8 or not data.startswith(b"cook"):
        return rows
    try:
        page_count = struct.unpack_from(">i", data, 4)[0]
        if page_count < 0 or page_count > 1000 or 8 + page_count * 4 > len(data):
            return rows
        page_sizes = [struct.unpack_from(">i", data, 8 + index * 4)[0] for index in range(page_count)]
        pos = 8 + page_count * 4
        cookie_index = 0
        for page_size in page_sizes:
            if page_size <= 0 or pos + page_size > len(data):
                break
            page = data[pos:pos + page_size]
            pos += page_size
            if len(page) < 8:
                continue
            try:
                count = struct.unpack_from("<i", page, 4)[0]
            except struct.error:
                continue
            if count < 0 or count > 100000 or 8 + count * 4 > len(page):
                continue
            offsets = [struct.unpack_from("<i", page, 8 + index * 4)[0] for index in range(count)]
            for offset in offsets:
                if cookie_index >= max_cookies or offset < 0 or offset + 4 > len(page):
                    continue
                try:
                    cookie_size = struct.unpack_from("<i", page, offset)[0]
                except struct.error:
                    continue
                if cookie_size < 56 or offset + cookie_size > len(page):
                    continue
                cookie = page[offset:offset + cookie_size]
                layouts = []
                try:
                    layouts.append(("modern", struct.unpack_from("<i", cookie, 8)[0], struct.unpack_from("<i", cookie, 16)[0], struct.unpack_from("<i", cookie, 20)[0], struct.unpack_from("<i", cookie, 24)[0], struct.unpack_from("<i", cookie, 28)[0], struct.unpack_from("<d", cookie, 40)[0], struct.unpack_from("<d", cookie, 48)[0]))
                    layouts.append(("legacy", struct.unpack_from("<i", cookie, 4)[0], struct.unpack_from("<i", cookie, 8)[0], struct.unpack_from("<i", cookie, 12)[0], struct.unpack_from("<i", cookie, 16)[0], struct.unpack_from("<i", cookie, 20)[0], struct.unpack_from("<d", cookie, 32)[0], struct.unpack_from("<d", cookie, 40)[0]))
                except struct.error:
                    continue
                selected = None
                for layout in layouts:
                    _label, test_flags, test_url, test_name, test_path, test_value, test_expiry, test_create = layout
                    if 0 < test_url < test_name < test_path < test_value <= cookie_size:
                        test_domain = read_cstring(cookie, test_url, test_name)
                        test_cookie_name = read_cstring(cookie, test_name, test_path)
                        if test_domain and test_cookie_name and "/" in read_cstring(cookie, test_path, test_value):
                            selected = layout
                            break
                if selected is None:
                    continue
                layout_name, flags, url_offset, name_offset, path_offset, value_offset, expiry_raw, create_raw = selected
                domain = read_cstring(cookie, url_offset, name_offset)
                name = read_cstring(cookie, name_offset, path_offset)
                cookie_path = read_cstring(cookie, path_offset, value_offset)
                value = read_cstring(cookie, value_offset, cookie_size)
                if not domain or not name:
                    continue
                cookie_index += 1
                rows.append({
                    "record_type": "safari_cookie",
                    "database": source,
                    "cookie_index": cookie_index,
                    "domain": domain,
                    "name": name,
                    "value": value,
                    "path": cookie_path,
                    "secure": bool(flags & 0x1),
                    "httponly": bool(flags & 0x4),
                    "raw_flags": flags,
                    "creation_timestamp_utc": apple_time(create_raw),
                    "expires_timestamp_utc": apple_time(expiry_raw),
                    "cookie_layout": layout_name,
                    "cookie_offset": offset,
                    "cookie_bytes": cookie_size,
                    "manual_next_step": "Safari binary cookie parsed structurally. Value is plaintext in this format; validate domain/path/flags and exact offsets before using it as session evidence.",
                })
    except Exception:
        return rows
    return rows


def plist_value(data: Any) -> Any:
    if isinstance(data, (bytes, bytearray)):
        try:
            return plistlib.loads(bytes(data))
        except Exception:
            return None
    return data


def flatten_header_plist(value: Any) -> dict[str, Any]:
    value = plist_value(value)
    output: dict[str, Any] = {}

    def merge(node: Any) -> None:
        if isinstance(node, dict):
            for key, item in node.items():
                if isinstance(item, (dict, list, tuple)):
                    merge(item)
                else:
                    output[str(key)] = item
        elif isinstance(node, (list, tuple)):
            for item in node:
                merge(item)

    merge(value)
    return output


def parse_safari_cache_db(path: Path, source: str, output_dir: Path | None = None, max_entries: int = 1000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        conn = sqlite_readonly(path)
    except Exception:
        return rows
    try:
        tables = {str(row[0]) for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "cfurl_cache_response" not in tables:
            return rows
        export_root = (output_dir or path.parent) / "safari_cache_bodies"
        query = """
        SELECT r.entry_ID,r.hash_value,r.storage_policy,r.request_key,r.time_stamp,r.partition,
               b.response_object,b.request_object,b.proto_props,b.user_info,
               d.isDataOnFS,d.receiver_data
        FROM cfurl_cache_response r
        LEFT JOIN cfurl_cache_blob_data b ON b.entry_ID=r.entry_ID
        LEFT JOIN cfurl_cache_receiver_data d ON d.entry_ID=r.entry_ID
        ORDER BY r.time_stamp LIMIT ?
        """
        for item in conn.execute(query, (max_entries,)):
            row = dict(item)
            response_headers = flatten_header_plist(row.get("response_object"))
            request_headers = flatten_header_plist(row.get("request_object"))
            body = row.get("receiver_data") or b""
            if isinstance(body, memoryview):
                body = body.tobytes()
            if not isinstance(body, (bytes, bytearray)):
                body = bytes(str(body), "utf-8", "replace")
            body = bytes(body)
            export_path = ""
            sha256 = hashlib.sha256(body).hexdigest() if body else ""
            if body and output_dir is not None:
                export_root.mkdir(parents=True, exist_ok=True)
                safe_url = re.sub(r"[^A-Za-z0-9._-]+", "_", str(row.get("request_key") or "body"))[:120]
                target = export_root / f"entry_{row.get('entry_ID')}_{safe_url}"
                target.write_bytes(body)
                export_path = str(target)
            rows.append({
                "record_type": "safari_cache_entry",
                "database": source,
                "entry_id": row.get("entry_ID"),
                "url": row.get("request_key") or "",
                "timestamp": row.get("time_stamp"),
                "partition": row.get("partition") or "",
                "storage_policy": row.get("storage_policy"),
                "hash_value": row.get("hash_value"),
                "response_headers": response_headers,
                "request_headers": request_headers,
                "status_code": response_headers.get("statusCode") or response_headers.get("status") or "",
                "content_type": response_headers.get("Content-Type") or response_headers.get("content-type") or "",
                "body_on_filesystem": bool(row.get("isDataOnFS")),
                "body_bytes": len(body),
                "body_sha256": sha256,
                "body_export_path": export_path,
                "body_preview": body[:300].decode("utf-8", "replace") if body else "",
                "manual_next_step": "Safari Cache.db entry joined across response/blob/receiver tables. Review exported body bytes and plist-decoded response/request headers; isDataOnFS entries may require correlating adjacent cache data files when receiver_data is only a filesystem reference.",
            })
    except Exception:
        return rows
    finally:
        conn.close()
    return rows


def binarycookies_inventory(path: Path, source: str) -> dict[str, Any]:
    data = path.read_bytes()[:4096]
    row = {
        "record_type": "safari_binarycookies_container",
        "database": source,
        "size_bytes": path.stat().st_size,
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "magic_valid": data.startswith(b"cook"),
        "manual_next_step": "Safari Cookies.binarycookies container identified and hashed. If binarycookies parsing is unavailable, preserve/export this file and parse with a validated binarycookies parser; do not infer cookie plaintext without structural validation.",
    }
    try:
        import binarycookies  # type: ignore
        with path.open("rb") as handle:
            jar = binarycookies.load(handle)
        row["cookie_count"] = len(list(jar))
        row["parser"] = "binarycookies"
    except Exception as exc:
        row["parser_error"] = str(exc)[:300]
    return row


def scan_safari_root(root_path: Path, max_rows: int = 10000, output_dir: Path | None = None) -> list[dict[str, Any]]:
    files = [root_path] if root_path.is_file() else sorted(path for path in root_path.rglob("*") if path.is_file())
    rows: list[dict[str, Any]] = []
    for path in files[:3000]:
        name = path.name.lower()
        try:
            relative = path.name if root_path.is_file() else path.relative_to(root_path).as_posix()
        except Exception:
            relative = path.name
        lowered = relative.lower()
        if name == "history.db" and ("safari" in lowered or "/library/safari" in lowered or root_path.is_file()):
            rows.extend(parse_safari_history_db(path, relative, max_rows))
        elif name in {"bookmarks.plist", "downloads.plist", "extensions.plist", "lastsession.plist", "topsites.plist"} and ("safari" in lowered or root_path.is_file()):
            rows.extend(parse_safari_plist(path, relative))
        elif name == "cache.db" and ("safari" in lowered or "cache" in lowered or root_path.is_file()):
            rows.extend(parse_safari_cache_db(path, relative, output_dir))
        elif name == "cookies.binarycookies":
            try:
                cookie_rows = parse_safari_binarycookies(path, relative)
                if cookie_rows:
                    rows.extend(cookie_rows)
                else:
                    rows.append(binarycookies_inventory(path, relative))
            except Exception:
                pass
    return rows
