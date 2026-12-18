"""Legacy iOS Screen Time/Restrictions PIN recovery from controlled keychain exports."""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any


def bytesish(value:Any)->bytes:
    if isinstance(value,(bytes,bytearray)):return bytes(value)
    if isinstance(value,dict):
        for key in ("base16","hex","base64","data"):
            if key in value:return bytesish(value[key])
        return b""
    if isinstance(value,str):
        text=value.strip()
        try:
            raw=base64.b64decode(text,validate=True)
            if raw:return raw
        except Exception:pass
        try:return bytes.fromhex(text)
        except Exception:return b""
    return b""


def find_restrictions_material(value:Any,path:str="") -> list[dict[str,Any]]:
    found=[]
    if isinstance(value,dict):
        lower={str(k).lower():k for k in value.keys()}
        key_field=next((lower[name] for name in ("restrictionspasswordkey","restrictions_password_key") if name in lower),None)
        salt_field=next((lower[name] for name in ("restrictionspasswordsalt","restrictions_password_salt") if name in lower),None)
        if key_field and salt_field:
            key=bytesish(value.get(key_field));salt=bytesish(value.get(salt_field))
            if key and salt:found.append({"key":key,"salt":salt,"path":path})
        for child_key,child in value.items():found.extend(find_restrictions_material(child,path+"/"+str(child_key)))
    elif isinstance(value,list):
        for index,child in enumerate(value):found.extend(find_restrictions_material(child,path+f"/{index}"))
    return found


def crack_restrictions_pin(key:bytes,salt:bytes,max_pin:int=9999)->dict[str,Any]:
    for number in range(max_pin+1):
        pin=f"{number:04d}"
        if hashlib.pbkdf2_hmac("sha1",pin.encode(),salt,1000,20)==key:
            return {"cracked":True,"pin":pin,"candidates_tested":number+1,"algorithm":"PBKDF2-HMAC-SHA1, 1000 iterations, 20-byte legacy RestrictionsPasswordKey"}
    return {"cracked":False,"candidates_tested":max_pin+1,"algorithm":"PBKDF2-HMAC-SHA1 legacy restrictions PIN"}


def scan_ios_restrictions_material(output_dir:Path)->list[dict[str,Any]]:
    candidates=[]
    files=[]
    direct=output_dir/"ios_keychain_decrypted_entries.json"
    if direct.exists():files.append(direct)
    controlled=output_dir/"itunes_keychain"
    if controlled.exists():files.extend(sorted(controlled.glob("*.json"))[:20])
    rows=[]
    for path in files:
        try:data=json.loads(path.read_text(encoding="utf-8"))
        except Exception:continue
        for index,item in enumerate(find_restrictions_material(data)):
            result=crack_restrictions_pin(item["key"],item["salt"])
            rows.append({"record_type":"ios_restrictions_password_recovery","source_export":str(path),"material_path":item["path"],"candidate_index":index,"key_sha256":hashlib.sha256(item["key"]).hexdigest(),"salt_sha256":hashlib.sha256(item["salt"]).hexdigest(),**result,"manual_next_step":"Legacy iOS Restrictions/Screen Time PIN recovered only from controlled keychain plaintext exports. Treat PIN as sensitive case evidence; iOS 13.4+ stores this material under SEP protection and cannot be recovered by this offline PBKDF2 path."})
    return rows
