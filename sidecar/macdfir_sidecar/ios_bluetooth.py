from __future__ import annotations

import plistlib
from pathlib import Path
from typing import Any

MAC_TOKENS = (":", "-")


def looks_like_mac(value: Any) -> bool:
    text = str(value or "").strip()
    return len(text) in {12, 17} and any(token in text for token in MAC_TOKENS) or (len(text) == 12 and all(char in "0123456789abcdefABCDEF" for char in text))


def parse_ios_bluetooth_plist(path: Path, source: str, max_rows: int = 5000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        plist = plistlib.loads(path.read_bytes())
    except Exception:
        return rows
    seen=set()
    def emit(item: dict[str,Any], container: str, inherited_mac: str="") -> None:
        if len(rows)>=max_rows or not isinstance(item,dict):return
        lower={str(key).lower():key for key in item}
        mac=str(item.get(lower.get("address",""),"") or item.get(lower.get("macaddress",""),"") or inherited_mac or "")
        name=str(item.get(lower.get("name",""),"") or item.get(lower.get("devicename",""),"") or "")
        if not (looks_like_mac(mac) or (name and any(key in lower for key in ["lastseen","lastconnected","paired","classofdevice","deviceclass"]))):return
        marker=(mac,name,container)
        if marker in seen:return
        seen.add(marker)
        rows.append({"record_type":"ios_bluetooth_device","source_file":source,"container":container,"address":mac,"name":name,"device_class":str(item.get(lower.get("classofdevice",""),item.get(lower.get("deviceclass",""),"") or "")),"last_seen":str(item.get(lower.get("lastseen",""),"")),"last_connected":str(item.get(lower.get("lastconnected",""),"")),"paired":bool(item.get(lower.get("paired",""),False)) if lower.get("paired") else "","manual_next_step":"iOS Bluetooth plist row reconstructed recursively. Randomized/private addresses and key capitalization vary; use exact plist paths and timestamps textually rather than assuming persistent MAC identity."})
    def walk(value:Any,container:str="root",inherited_mac:str="") -> None:
        if len(rows)>=max_rows:return
        if isinstance(value,dict):
            emit(value,container,inherited_mac)
            for key,child in value.items():
                child_mac=str(key) if looks_like_mac(key) else inherited_mac
                walk(child,str(key),child_mac)
        elif isinstance(value,list):
            for child in value:walk(child,container,inherited_mac)
    walk(plist)
    return rows
