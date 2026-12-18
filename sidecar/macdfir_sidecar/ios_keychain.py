from __future__ import annotations

import hashlib
import plistlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

TEXT_KEYS=("acct","svce","agrp","labl","musr","cdmn","pdmn")
DATE_KEYS=("cdat","mdat","persistref")
SECRET_KEYS=("v_Data","data","encrptd","encrypted_data","wData")


def apple_time(value:Any)->str:
    if isinstance(value,datetime):
        return value.replace(tzinfo=value.tzinfo or timezone.utc).isoformat()
    return ""


def blob_meta(value:Any)->dict[str,Any]:
    if not isinstance(value,(bytes,bytearray,memoryview)):
        return {"payload_present":bool(value),"payload_length":len(value) if isinstance(value,str) else 0}
    raw=bytes(value)
    return {"payload_present":bool(raw),"payload_length":len(raw),"payload_sha256":hashlib.sha256(raw).hexdigest() if raw else ""}


def parse_ios_keychain_backup(path:Path,source:str,max_rows:int=10000)->list[dict[str,Any]]:
    rows=[]
    try:data=plistlib.loads(path.read_bytes())
    except Exception:return rows
    rows.append({
        "record_type":"ios_keychain_backup_container",
        "source_file":source,
        "sha256":hashlib.sha256(path.read_bytes()).hexdigest(),
        "top_level_keys":sorted(str(key) for key in data.keys()) if isinstance(data,dict) else [],
        "top_level_type":type(data).__name__,
        "manual_next_step":"iOS keychain backup plist inventoried. Payload/keybag bytes are encrypted and preserved only as hashes/lengths here; recovery requires the correct backup keybag/class-key workflow and controlled plaintext handling.",
    })
    seen=set()
    def walk(value:Any,path_parts:list[str])->None:
        if len(rows)>=max_rows:return
        if isinstance(value,dict):
            keys={str(key) for key in value.keys()}
            if keys.intersection(TEXT_KEYS) or keys.intersection({"v_Data","data"}):
                ident=repr(sorted((str(k),str(v)[:50]) for k,v in value.items() if isinstance(v,(str,int,float))))
                if ident not in seen:
                    seen.add(ident)
                    row={"record_type":"ios_keychain_item","source_file":source,"plist_path":"/".join(path_parts) or "root"}
                    for key in TEXT_KEYS:
                        val=value.get(key)
                        if isinstance(val,bytes):
                            try:val=val.decode("utf-8")
                            except Exception:val=""
                        row[{"acct":"account","svce":"service","agrp":"access_group","labl":"label","musr":"server","cdmn":"comment","pdmn":"protection_class"}[key]]=str(val)[:1000] if val is not None else ""
                    for key in DATE_KEYS:
                        converted=apple_time(value.get(key))
                        if converted:row[{"cdat":"created_utc","mdat":"modified_utc","persistref":"persistent_reference"}[key]]=converted
                    for key in SECRET_KEYS:
                        if key in value:row.update(blob_meta(value.get(key)));row["payload_field"]=key;break
                    row["keychain_class"]=str(value.get("kcls") or value.get("class") or "")
                    row["raw_key_names"]=sorted(str(key) for key in value.keys())
                    row["manual_next_step"]="iOS keychain item metadata. Account/service/access-group/protection-class fields are retained when plaintext metadata is available; v_Data/key material is hash/length-only because encrypted keychain bytes require correct class-key decryption and controlled handling."
                    rows.append(row)
            for key,child in value.items():walk(child,path_parts+[str(key)])
        elif isinstance(value,list):
            for index,child in enumerate(value):walk(child,path_parts+[str(index)])
    walk(data,[])
    return rows
