from __future__ import annotations

import xml.etree.ElementTree as ET
import sqlite3
import urllib.parse
import hashlib
from pathlib import Path
from typing import Any


def decode_android_hex_time(value: str) -> str:
    from datetime import datetime, timezone
    try:
        number = int(str(value), 16)
    except (TypeError, ValueError):
        return ""
    # packages.xml often stores milliseconds since Unix epoch in hex.
    try:
        return datetime.fromtimestamp(number / 1000, tz=timezone.utc).isoformat()
    except (OSError, OverflowError, ValueError):
        return ""


def parse_android_packages_xml(path: Path, source: str, max_packages: int = 1000) -> list[dict[str, Any]]:
    try:
        root = ET.parse(path).getroot()
    except Exception:
        return []
    rows: list[dict[str, Any]] = []
    for index, package in enumerate(root.findall(".//package")[:max_packages], 1):
        permissions = []
        for item in package.findall(".//perms/item") + package.findall(".//proper-permissions/item") + package.findall(".//app-op"):
            name = item.attrib.get("name", "")
            if name:
                permissions.append({"name": name, "granted": item.attrib.get("granted", item.attrib.get("mode", ""))})
        installer = ""
        for child in package.iter():
            if child.tag.endswith("installer"):
                installer = child.attrib.get("value", child.attrib.get("name", ""))
        rows.append({
            "record_type": "android_package",
            "database": source,
            "package_index": index,
            "package_name": package.attrib.get("name", ""),
            "code_path": package.attrib.get("codePath", package.attrib.get("codepath", "")),
            "resource_path": package.attrib.get("resourcePath", ""),
            "version": package.attrib.get("version", package.attrib.get("versionCode", "")),
            "version_name": package.attrib.get("versionName", ""),
            "user_id": package.attrib.get("userId", package.attrib.get("userIdKey", "")),
            "first_install_hex": package.attrib.get("ft", ""),
            "install_timestamp_utc": decode_android_hex_time(package.attrib.get("ft", "")),
            "last_update_hex": package.attrib.get("ut", ""),
            "last_update_timestamp_utc": decode_android_hex_time(package.attrib.get("ut", "")),
            "flags": package.attrib.get("flags", ""),
            "private_flags": package.attrib.get("privateFlags", ""),
            "permissions": permissions[:300],
            "permission_count": len(permissions),
            "installer": installer,
            "signing_certificate_sha256": next((child.attrib.get("sha256", "") for child in package.iter() if child.tag.endswith("cert")), ""),
            "manual_next_step": "Android packages.xml package inventory. ft/ut values are hexadecimal millisecond Unix timestamps on many Android versions; validate codePath, signer and installer before treating install time or package provenance as final attribution.",
        })
    return rows


def android_iso_ms(value: object) -> str:
    from datetime import datetime, timezone
    try:
        number = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return ""
    if number > 10_000_000_000:
        number /= 1000
    try:
        return datetime.fromtimestamp(number, tz=timezone.utc).isoformat()
    except (OSError, OverflowError, ValueError):
        return ""


def parse_android_accounts_database(path: Path, source: str, max_rows: int = 2000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        conn = sqlite3.connect("file:" + urllib.parse.quote(str(path), safe="/") + "?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
    except Exception:
        return rows
    try:
        tables = {str(row[0]) for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "accounts" in tables:
            columns = [str(row[1]) for row in conn.execute("PRAGMA table_info(accounts)")]
            select = ",".join(f'"{column}"' for column in columns)
            for item in conn.execute(f"SELECT {select} FROM accounts LIMIT ?", (max_rows,)):
                row = dict(item)
                token = str(row.get("auth_token") or "")
                password = str(row.get("password") or "")
                rows.append({
                    "record_type": "android_account",
                    "database": source,
                    "row_id": row.get("_id"),
                    "name": str(row.get("name") or ""),
                    "account_type": str(row.get("type") or ""),
                    "has_password": bool(password),
                    "password_length": len(password),
                    "password_sha256": hashlib.sha256(password.encode()).hexdigest() if password else "",
                    "has_auth_token": bool(token),
                    "auth_token_length": len(token),
                    "auth_token_sha256": hashlib.sha256(token.encode()).hexdigest() if token else "",
                    "raw_keys": sorted(str(key) for key in row.keys()),
                    "manual_next_step": "Android account row. Token/password plaintext is not duplicated into derived output; use hashes/lengths for correlation and return to the original evidence under case control if a competition requires secret recovery.",
                })
        if "authtokens" in tables:
            columns = [str(row[1]) for row in conn.execute("PRAGMA table_info(authtokens)")]
            select = ",".join(f'"{column}"' for column in columns)
            for item in conn.execute(f"SELECT {select} FROM authtokens LIMIT ?", (max_rows,)):
                row = dict(item)
                token = str(row.get("authtoken") or row.get("token") or "")
                rows.append({
                    "record_type": "android_auth_token",
                    "database": source,
                    "row_id": row.get("_id"),
                    "account_id": row.get("accounts_id") or row.get("account_id") or "",
                    "type": str(row.get("type") or ""),
                    "token_length": len(token),
                    "token_sha256": hashlib.sha256(token.encode()).hexdigest() if token else "",
                    "raw_keys": sorted(str(key) for key in row.keys()),
                    "manual_next_step": "Android authtoken inventory. Plaintext tokens are intentionally hashed in derived rows; correlate account_id/type before returning to controlled evidence for recovery.",
                })
        if "extras" in tables:
            columns = [str(row[1]) for row in conn.execute("PRAGMA table_info(extras)")]
            select = ",".join(f'"{column}"' for column in columns)
            for item in conn.execute(f"SELECT {select} FROM extras LIMIT ?", (max_rows,)):
                row = dict(item)
                rows.append({
                    "record_type": "android_account_extra",
                    "database": source,
                    "row_id": row.get("_id"),
                    "account_id": row.get("accounts_id") or row.get("account_id") or "",
                    "key": str(row.get("key") or ""),
                    "value_preview": str(row.get("value") or "")[:1000],
                    "value_sha256": hashlib.sha256(str(row.get("value") or "").encode()).hexdigest() if row.get("value") else "",
                    "manual_next_step": "Android account extras can contain user/profile metadata; values are previewed and hashed with source row ids preserved.",
                })
    except Exception:
        return rows
    finally:
        conn.close()
    return rows
