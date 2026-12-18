from __future__ import annotations

import hashlib
import plistlib
from pathlib import Path
from typing import Any


def parse_ios_wifi_plist(path: Path, source: str, max_rows: int = 5000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        plist = plistlib.loads(path.read_bytes())
    except Exception:
        return rows
    seen = set()

    def emit(item: dict[str, Any], container: str) -> None:
        if len(rows) >= max_rows or not isinstance(item, dict):
            return
        lower = {str(key).lower(): key for key in item}
        ssid_key = next((lower[name] for name in ["ssid_str", "ssid", "ssidstring"] if name in lower), None)
        bssid_key = next((lower[name] for name in ["bssid", "bssid_str"] if name in lower), None)
        if not ssid_key and not bssid_key:
            return
        ssid = str(item.get(ssid_key, "")) if ssid_key else ""
        bssid = str(item.get(bssid_key, "")) if bssid_key else ""
        marker = (ssid, bssid, container)
        if marker in seen:
            return
        seen.add(marker)
        password_keys = [key for key in item if any(token in str(key).lower() for token in ["password", "passphrase", "psk"])]
        secret_meta=[]
        for key in password_keys:
            value=str(item.get(key) or "")
            secret_meta.append({"key":str(key),"length":len(value),"sha256":hashlib.sha256(value.encode(errors="ignore")).hexdigest() if value else ""})
        rows.append({
            "record_type": "ios_wifi_known_network",
            "source_file": source,
            "container": container,
            "ssid": ssid,
            "bssid": bssid,
            "last_joined_auto": str(item.get(lower.get("lastjoinedauto", ""), "")) if lower.get("lastjoinedauto") else str(item.get("lastJoinedAuto", "")),
            "last_joined_manual": str(item.get(lower.get("lastjoinedmanual", ""), "")) if lower.get("lastjoinedmanual") else str(item.get("lastJoinedManual", "")),
            "last_updated": str(item.get(lower.get("lastupdated", ""), "")) if lower.get("lastupdated") else str(item.get("lastUpdated", "")),
            "network_type": str(item.get(lower.get("networktype", ""), "")) if lower.get("networktype") else "",
            "security_type": str(item.get(lower.get("securitytype", ""), "")) if lower.get("securitytype") else "",
            "hidden": bool(item.get(lower.get("hidden", ""), False)) if lower.get("hidden") else "",
            "password_metadata": secret_meta,
            "manual_next_step": "iOS WiFi known-network plist row. Password/PSK material is fingerprinted but not duplicated; timestamps are plist date/string values preserved textually because key capitalization and container layouts vary across iOS versions.",
        })

    def walk(value: Any, container: str = "root") -> None:
        if len(rows) >= max_rows:
            return
        if isinstance(value, dict):
            emit(value, container)
            for key, child in value.items():
                walk(child, str(key))
        elif isinstance(value, list):
            for child in value:
                walk(child, container)

    walk(plist)
    return rows
