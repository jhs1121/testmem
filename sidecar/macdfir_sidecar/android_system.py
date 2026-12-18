from __future__ import annotations

import xml.etree.ElementTree as ET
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
