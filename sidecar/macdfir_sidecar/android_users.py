"""Android user/profile XML evidence projection."""
from __future__ import annotations

import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

FLAG_NAMES=((0x10,"MANAGED_PROFILE"),(0x40,"DISABLED"),(0x100,"QUIET_MODE_ENABLED"),(0x400,"CLONE_PROFILE"))


def xml_time(value:str)->str:
    try:number=int(value)
    except Exception:return ""
    if number>10_000_000_000:number//=1000
    if 946684800<=number<=4102444800:return datetime.fromtimestamp(number,timezone.utc).isoformat()
    return ""


def scan_android_user_xml(files:list[Path],root_path:Path,max_rows:int=300)->list[dict[str,Any]]:
    rows=[];root_is_file=root_path.is_file()
    for path in files:
        name=path.name.lower()
        lowered=str(path).lower()
        if name not in {"userlist.xml"} and not (name.endswith(".xml") and "/system/users/" in lowered):continue
        try:
            relative=path.name if root_is_file else path.relative_to(root_path).as_posix()
            root=ET.parse(path).getroot()
        except Exception:continue
        if root.tag=="users":
            for user in root.findall("user")[:100]:
                rows.append({"record_type":"android_userlist_entry","source_file":relative,"user_id":user.get("id",""),"flags_stored":user.get("flags",""),"created_utc":xml_time(user.get("created","")),"last_logged_in_utc":xml_time(user.get("lastLoggedIn","")),"manual_next_step":"Android userlist entry. User IDs must be correlated with per-user XML, package inventory and path artifacts before assigning Secure Folder/private-space semantics."})
        elif root.tag=="user":
            try:flags=int(root.get("flags","0"),0)
            except Exception:flags=0
            interpretations=[label for bit,label in FLAG_NAMES if flags&bit]
            user_id=root.get("id","")
            if user_id=="150" or user_id=="95":interpretations.append("possible-oem-secure-folder-id-heuristic")
            elif user_id=="999":interpretations.append("possible-oem-private-second-space-id-heuristic")
            rows.append({"record_type":"android_user_profile","source_file":relative,"user_id":user_id,"name":root.get("name",""),"flags_stored":root.get("flags",""),"flag_interpretations":interpretations,"created_utc":xml_time(root.get("created","")),"last_logged_in_utc":xml_time(root.get("lastLoggedIn","")),"serial_number":root.get("serialNumber",""),"manual_next_step":"Android per-user profile XML. Flag bit meanings are AOSP-level; OEM private space/Secure Folder attribution remains heuristic and requires corroborating packages/artifacts."})
        if len(rows)>=max_rows:break
    return rows[:max_rows]
