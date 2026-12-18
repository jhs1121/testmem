from __future__ import annotations

import hashlib
import json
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




def resolve_archive_bytes(value: Any, objects: list[Any], seen: frozenset[int] = frozenset()) -> Any:
    """Resolve NSKeyedArchiver object references while preserving raw bytes."""
    if isinstance(value, plistlib.UID):
        index = int(value.data)
        if index in seen or index >= len(objects):
            return None
        return resolve_archive_bytes(objects[index], objects, seen | {index})
    if isinstance(value, dict):
        if "NS.keys" in value and "NS.objects" in value:
            keys = [resolve_archive_bytes(item, objects, seen) for item in value.get("NS.keys") or []]
            values = [resolve_archive_bytes(item, objects, seen) for item in value.get("NS.objects") or []]
            return {str(key): val for key, val in zip(keys, values)}
        if "NS.objects" in value and len(value) <= 2:
            return [resolve_archive_bytes(item, objects, seen) for item in value.get("NS.objects") or []]
        if "NS.string" in value:
            return resolve_archive_bytes(value["NS.string"], objects, seen)
        if "NS.data" in value:
            return resolve_archive_bytes(value["NS.data"], objects, seen)
        return {str(key): resolve_archive_bytes(item, objects, seen) for key, item in value.items() if key != "$class"}
    if isinstance(value, list):
        return [resolve_archive_bytes(item, objects, seen) for item in value]
    return value


def plist_payload(data: Any) -> Any:
    if not isinstance(data, (bytes, bytearray)):
        return None
    try:
        parsed = plistlib.loads(bytes(data))
    except Exception:
        return None
    if isinstance(parsed, dict) and parsed.get("$archiver") == "NSKeyedArchiver":
        objects = parsed.get("$objects") or []
        root = (parsed.get("$top") or {}).get("root") if isinstance(parsed.get("$top"), dict) else None
        if root is not None:
            return resolve_archive_bytes(root, objects)
    return parsed


def der_length(data: bytes, pos: int) -> tuple[int, int]:
    if pos >= len(data):
        raise ValueError("truncated DER length")
    first = data[pos]; pos += 1
    if not first & 0x80:
        return first, pos
    count = first & 0x7F
    if not count or count > len(data) - pos:
        raise ValueError("invalid DER length")
    return int.from_bytes(data[pos:pos + count], "big"), pos + count


def der_value(data: bytes, pos: int) -> tuple[int, bytes, int]:
    if pos >= len(data):
        raise ValueError("truncated DER value")
    tag = data[pos]; pos += 1
    length, pos = der_length(data, pos)
    if pos + length > len(data):
        raise ValueError("truncated DER content")
    return tag, data[pos:pos + length], pos + length


def decode_keychain_der(data: bytes) -> dict[str, Any]:
    """Decode the simple SEQUENCE/SET key-value DER records used in keychain dumps."""
    result: dict[str, Any] = {}
    if not data:
        return result
    pos = 0
    end = len(data)
    if data[0] in (0x30, 0x31):
        pos = 1
        outer, pos = der_length(data, pos)
        end = min(pos + outer, len(data))
    while pos + 2 <= end:
        try:
            tag, sequence, pos = der_value(data, pos)
        except ValueError:
            break
        if tag not in (0x30, 0x31):
            continue
        key = None; value = None; inner = 0
        while inner < len(sequence):
            try:
                item_tag, item, inner = der_value(sequence, inner)
            except ValueError:
                break
            if item_tag == 0x0C:
                text = item.decode("utf-8", "replace")
                if key is None:key = text
                else:value = text
            elif item_tag == 0x02:
                value = int.from_bytes(item, "big")
            elif item_tag == 0x04:
                value = item
            elif item_tag == 0x18:
                value = item.decode("ascii", "replace")
        if key is not None:
            result[str(key)] = value
    return result


def aes_gcm_open(ciphertext: bytes, key: bytes, iv: bytes, tag: bytes) -> bytes | None:
    try:
        from Crypto.Cipher import AES
        cipher = AES.new(key[:32], AES.MODE_GCM, nonce=iv)
        return cipher.decrypt_and_verify(ciphertext, tag)
    except Exception:
        return None


def decrypt_wrapped_keychain_entries(parsed: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Decrypt UFED/KeychainDump v2 entries whose per-entry keys are supplied in the plist.

    This does not bypass encryption: the export format carries unwrapped data keys
    and metadata class keys. Authentication failure is reported, never treated as plaintext.
    """
    class_keys = parsed.get("classKeyIdxToUnwrappedMetadataClassKey") or {}
    entries = parsed.get("keychainEntries") or []
    output=[];failures=0
    if not isinstance(class_keys,dict) or not isinstance(entries,list):
        return output,{"entries":0,"failures":0,"format_supported":False}
    for index,entry in enumerate(entries):
        if not isinstance(entry,dict) or "rawData" in entry:continue
        try:
            metadata_part=entry.get("metadata") or {};data_part=entry.get("data") or {}
            class_key=class_keys.get(str(entry.get("classKeyIdx")))
            if not isinstance(class_key,(bytes,bytearray)):raise ValueError("missing metadata class key")
            wrapped=plist_payload(metadata_part.get("wrappedKey")) or {}
            metadata_key=aes_gcm_open(wrapped.get("SFCiphertext") or b"",bytes(class_key),wrapped.get("SFInitializationVector") or b"",wrapped.get("SFAuthenticationCode") or b"")
            if metadata_key is None:raise ValueError("metadata key authentication failed")
            encrypted_meta=plist_payload(metadata_part.get("ciphertext")) or {}
            metadata_plain=aes_gcm_open(encrypted_meta.get("SFCiphertext") or b"",metadata_key,encrypted_meta.get("SFInitializationVector") or b"",encrypted_meta.get("SFAuthenticationCode") or b"")
            if metadata_plain is None:raise ValueError("metadata authentication failed")
            fields=decode_keychain_der(metadata_plain)
            data_key=data_part.get("unwrappedKey")
            encrypted_data=plist_payload(data_part.get("ciphertext")) or {}
            if not isinstance(data_key,(bytes,bytearray)):raise ValueError("missing unwrapped data key")
            data_plain=aes_gcm_open(encrypted_data.get("SFCiphertext") or b"",bytes(data_key),encrypted_data.get("SFInitializationVector") or b"",encrypted_data.get("SFAuthenticationCode") or b"")
            if data_plain is None:raise ValueError("data authentication failed")
            fields.update(decode_keychain_der(data_plain))
            fields["_table"]=entry.get("table") or ""
            fields["_row_index"]=index
            output.append(fields)
        except Exception:
            failures+=1
    return output,{"entries":len(entries),"decrypted":len(output),"failures":failures,"format_supported":True}


def secret_redacted_fields(fields: dict[str, Any]) -> dict[str, Any]:
    row={}
    for key,value in fields.items():
        lowered=str(key).lower()
        if isinstance(value,(bytes,bytearray)):
            raw=bytes(value)
            if any(token in lowered for token in ("v_data","data","password","secret","key","token")):
                row[str(key)]={"redacted":True,"value_length":len(raw),"value_sha256":hashlib.sha256(raw).hexdigest()}
            else:
                try:row[str(key)]=raw.decode("utf-8")
                except Exception:row[str(key)]={"bytes_length":len(raw),"hex_preview":raw[:32].hex()}
        elif isinstance(value,str) and any(token in lowered for token in ("v_data","password","secret","token","privatekey")):
            raw=value.encode("utf-8","ignore");row[str(key)]={"redacted":True,"value_length":len(raw),"value_sha256":hashlib.sha256(raw).hexdigest()}
        else:row[str(key)]=value
    return row

def parse_ios_keychain_backup(path:Path,source:str,max_rows:int=10000,output_dir:Path|None=None)->list[dict[str,Any]]:
    rows=[]
    try:data=plistlib.loads(path.read_bytes())
    except Exception:return rows
    if isinstance(data,dict) and isinstance(data.get("keychainEntries"),list):
        decrypted,decrypt_meta=decrypt_wrapped_keychain_entries(data)
        export_path=""
        if decrypted and output_dir is not None:
            output_dir.mkdir(parents=True,exist_ok=True)
            target=output_dir/"ios_keychain_decrypted_entries.json"
            serializable=[]
            for fields in decrypted:
                def clean(value:Any)->Any:
                    if isinstance(value,(bytes,bytearray)):
                        try:return bytes(value).decode("utf-8")
                        except Exception:return {"base16":bytes(value).hex()}
                    if isinstance(value,dict):return {str(k):clean(v) for k,v in value.items()}
                    if isinstance(value,list):return [clean(v) for v in value]
                    return value
                serializable.append({str(k):clean(v) for k,v in fields.items()})
            target.write_text(json.dumps(serializable,ensure_ascii=False,indent=2),encoding="utf-8")
            export_path=str(target)
        rows.append({
            "record_type":"ios_keychain_encrypted_dump_summary",
            "source_file":source,
            **decrypt_meta,
            "decrypted_entries_export":export_path,
            "manual_next_step":"UFED/KeychainDump encrypted entries were opened only because unwrapped data keys/class keys are present in the export and every AES-GCM payload authenticated. Review the controlled decrypted_entries export for plaintext secrets; row values remain redacted/hash-only.",
        })
        for fields in decrypted[:max_rows]:
            row={"record_type":"ios_keychain_decrypted_item","source_file":source,"keychain_table":fields.get("_table",""),"row_index":fields.get("_row_index"),"decrypted_fields":secret_redacted_fields({k:v for k,v in fields.items() if not str(k).startswith('_')}),"decrypted_entries_export":export_path,"manual_next_step":"Authenticated decrypted keychain item. Secret bytes are redacted in this row; use the controlled export only inside the case workspace and correlate service/account/access group before treating a value as a credential."}
            rows.append(row)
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


def plaintext_keychain_entries(path: Path) -> list[dict[str, Any]]:
    """Return in-memory plaintext entries for supported exported keychain formats."""
    try:
        parsed = plistlib.loads(path.read_bytes())
    except Exception:
        return []
    if not isinstance(parsed, dict):
        return []
    if isinstance(parsed.get("keychainEntries"), list):
        entries, _meta = decrypt_wrapped_keychain_entries(parsed)
        return entries
    entries=[]
    for table in ("genp","inet","keys"):
        values=parsed.get(table)
        if isinstance(values,list):
            for item in values:
                if isinstance(item,dict):
                    copied=dict(item);copied["_table"]=table;entries.append(copied)
    return entries
