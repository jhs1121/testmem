from __future__ import annotations

import configparser
import hashlib
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

MAC_RE=re.compile(r"^(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")


def secret_meta(value: str) -> dict[str, Any]:
    return {"secret_present":bool(value),"secret_length":len(value),"secret_sha256":hashlib.sha256(value.encode(errors="ignore")).hexdigest() if value else ""}


def parse_android_bt_config(path: Path, source: str, max_rows: int=5000) -> list[dict[str,Any]]:
    rows=[]
    try:text=path.read_text(errors="replace")
    except Exception:return rows
    parser=configparser.ConfigParser(interpolation=None,strict=False)
    parser.optionxform=str
    try:parser.read_string(text)
    except Exception:return rows
    for section in parser.sections()[:max_rows]:
        values=dict(parser.items(section))
        lower={key.lower():value for key,value in values.items()}
        is_device=bool(MAC_RE.match(section)) or "linkkey" in lower or "name" in lower
        row={
            "record_type":"android_bluetooth_config",
            "source_file":source,
            "section":section,
            "device_address":section if MAC_RE.match(section) else "",
            "name":lower.get("name",""),
            "device_class":lower.get("devtype",lower.get("class","")),
            "manufacturer":lower.get("manufacturer",""),
            "timestamp_key_types":sorted(values.keys()),
        }
        row.update(secret_meta(lower.get("linkkey","")))
        row["link_key_field_present"]="linkkey" in lower
        row["manual_next_step"]="Android bt_config.conf section. Device name/address/identity metadata is plaintext; LinkKey is hashed and measured rather than duplicated, so manual cryptographic use requires controlled return to original evidence."
        rows.append(row)
    return rows


def parse_android_xml_config(path: Path, source: str, max_rows: int=10000) -> list[dict[str,Any]]:
    rows=[]
    try:
        root=ET.parse(path).getroot()
    except Exception:
        return rows
    count=0
    def emit(node:ET.Element,path_parts:list[str]) -> None:
        nonlocal count
        if count>=max_rows:return
        name=node.attrib.get("name") or node.attrib.get("key") or node.tag.split("}")[-1]
        value=(node.text or "").strip()
        if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
            value = value[1:-1]
        attr_name = node.attrib.get("name") or node.attrib.get("key")
        attr_value = node.attrib.get("value")
        if attr_name and attr_value is not None:
            sensitive = any(word in attr_name.lower() for word in ["password","passphrase","psk","key"])
            rows.append({
                "record_type":"android_xml_config_item",
                "source_file":source,
                "xml_path":"/".join(path_parts+[attr_name]),
                "key":attr_name,
                "value":"" if sensitive else str(attr_value)[:2000],
                "value_length":len(str(attr_value)),
                "value_sha256":hashlib.sha256(str(attr_value).encode(errors="ignore")).hexdigest(),
                "sensitive":sensitive,
                "manual_next_step":"Android XML attribute setting. Sensitive values are hashed and measured rather than duplicated; use exact XML path/key to validate settings semantics per Android version.",
            })
            rows[-1]["xml_element"]=node.tag.split("}")[-1]
        if value and node.tag.split("}")[-1] in {"string","int","long","boolean","value"}:
            key_path="/".join(path_parts+[name])
            lower=name.lower()
            sensitive=any(word in lower for word in ["presharedkey","password","passphrase","psk","key_mgmt","wep_key"])
            row={
                "record_type":"android_xml_config_item",
                "source_file":source,
                "xml_path":key_path,
                "key":name,
                "value":"" if sensitive else value[:2000],
                "value_length":len(value),
                "value_sha256":hashlib.sha256(value.encode(errors="ignore")).hexdigest(),
                "sensitive":sensitive,
                "manual_next_step":"Android XML configuration leaf. Sensitive keys/passwords are hashed and measured rather than duplicated; use the exact XML path to return to original evidence when credential recovery is authorized.",
            }
            rows.append(row);count+=1
        for child in list(node):emit(child,path_parts+[name])
    emit(root,[])
    # Semantic WiFi network pivot from collected leaf values. Android XML layouts vary,
    # so group by nearest path segment while retaining exact paths in leaf rows.
    wifi={}
    for row in rows:
        key=row["key"].lower()
        parts=row["xml_path"].split("/")
        group="/".join(parts[:-2]) if len(parts)>2 else "root"
        entry=wifi.setdefault(group,{})
        if key in {"ssid","fqdn"}:entry["ssid_or_fqdn"]=row.get("value") or entry.get("ssid_or_fqdn","")
        elif key in {"bssid","macaddress"}:entry["bssid"]=row.get("value") or entry.get("bssid","")
        elif key in {"creatorname","creatoruid","creatoruid_key"}:entry[key]=row.get("value") or entry.get(key,"")
        elif "presharedkey" in key or key in {"password","psk"}:entry.update({"credential_hash":row["value_sha256"],"credential_length":row["value_length"],"credential_present":row["value_length"]>0})
    for group,entry in list(wifi.items()):
        if entry.get("ssid_or_fqdn") or entry.get("credential_present"):
            rows.append({"record_type":"android_wifi_network","source_file":source,"xml_group":group,"ssid_or_fqdn":entry.get("ssid_or_fqdn",""),"bssid":entry.get("bssid",""),"creator":entry.get("creatorname") or entry.get("creatoruid") or entry.get("creatoruid_key") or "","credential_present":bool(entry.get("credential_present")),"credential_length":entry.get("credential_length",0),"credential_sha256":entry.get("credential_hash",""),"manual_next_step":"Android WiFi network pivot reconstructed from XML leaf paths. Credential material is hash/length-only here; verify network grouping against original WifiConfigStore.xml because Android versions use different nesting."})
    return rows


def parse_android_connectivity_file(path: Path, source: str) -> list[dict[str,Any]]:
    name=path.name.lower()
    if name=="bt_config.conf" or name.endswith("bt_config.conf"):
        return parse_android_bt_config(path,source)
    if name in {"wificonfigstore.xml","bt_config.xml"} or name.startswith("settings_") and name.endswith(".xml") or ("wifi" in name and name.endswith(".xml")) or ("bluetooth" in name and name.endswith(".xml")):
        return parse_android_xml_config(path,source)
    return []
