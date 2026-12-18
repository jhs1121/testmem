"""Realm database identification, string handoff and encrypted-container decryption.

Independent implementation from the publicly documented Realm Core format:
4096-byte logical pages, one metadata page per 64 data pages, per-page
AES-256-CBC with HMAC-SHA224 and two crash-safe IV/HMAC generations.
"""
from __future__ import annotations

import hashlib
import hmac as hmac_mod
import json
import re
import struct
from pathlib import Path
from typing import Any

PAGE_SIZE = 4096
IVTABLE_ENTRY_SIZE = 64
PAGES_PER_BLOCK = 64
REALM_MNEMONIC = b"T-DB"


def is_plaintext_realm(data: bytes) -> bool:
    return len(data) >= 24 and data[16:20] == REALM_MNEMONIC


def realm_header(data: bytes) -> dict[str, Any]:
    if not is_plaintext_realm(data):
        return {}
    return {
        "top_ref_0": int.from_bytes(data[:8], "little"),
        "top_ref_1": int.from_bytes(data[8:16], "little"),
        "format_top_ref_0": data[20],
        "format_top_ref_1": data[21],
        "active_top_reference": data[23] & 1,
    }


def extract_realm_strings(data: bytes, min_length: int = 5, max_strings: int = 2000) -> list[dict[str, Any]]:
    rows=[]
    pattern=re.compile(rb"[\x20-\x7e]{%d,}" % min_length)
    for match in pattern.finditer(data):
        if len(rows)>=max_strings:break
        value=match.group(0).decode("utf-8","replace")
        rows.append({"offset":match.start(),"length":len(match.group(0)),"text":value,"kind":"ascii"})
    # UTF-16LE is common enough in application data to preserve as a second
    # intermediate channel; keep conservative length and deduplicate overlap.
    utf16=re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_length)
    seen={row["offset"] for row in rows}
    for match in utf16.finditer(data):
        if len(rows)>=max_strings:break
        if any(abs(match.start()-off)<4 for off in seen):continue
        try:value=match.group(0).decode("utf-16le","replace")
        except Exception:continue
        rows.append({"offset":match.start(),"length":len(match.group(0)),"text":value,"kind":"utf16le"})
    return sorted(rows,key=lambda row:row["offset"])


def decrypt_realm_file(encrypted: bytes,key: bytes) -> bytes:
    """Decrypt a Realm encrypted file using its raw 64-byte application key."""
    from Crypto.Cipher import AES  # type: ignore
    if len(key)!=64:raise ValueError("Realm encryption key must be exactly 64 bytes")
    aes_key,hmac_key=key[:32],key[32:]
    out=bytearray();pos=0;data_pos=0;total=len(encrypted)
    while pos+PAGE_SIZE<=total:
        iv_table=encrypted[pos:pos+PAGE_SIZE];pos+=PAGE_SIZE
        for entry_index in range(PAGES_PER_BLOCK):
            if pos+PAGE_SIZE>total:break
            off=entry_index*IVTABLE_ENTRY_SIZE
            iv1=int.from_bytes(iv_table[off:off+4],"little");hmac1=iv_table[off+4:off+32]
            iv2=int.from_bytes(iv_table[off+32:off+36],"little");hmac2=iv_table[off+36:off+64]
            ciphertext=encrypted[pos:pos+PAGE_SIZE];pos+=PAGE_SIZE
            if iv1==0:
                out.extend(b"\x00"*PAGE_SIZE);data_pos+=PAGE_SIZE;continue
            computed=hmac_mod.new(hmac_key,ciphertext,hashlib.sha224).digest()
            use_iv=iv1
            if not hmac_mod.compare_digest(computed,hmac1):
                if iv2 and hmac_mod.compare_digest(computed,hmac2):use_iv=iv2
                elif not any(ciphertext):
                    out.extend(b"\x00"*PAGE_SIZE);data_pos+=PAGE_SIZE;continue
                else:raise ValueError("Realm page HMAC verification failed")
            iv=use_iv.to_bytes(4,"little")+data_pos.to_bytes(8,"little")+b"\x00"*4
            out.extend(AES.new(aes_key,AES.MODE_CBC,iv=iv).decrypt(ciphertext));data_pos+=PAGE_SIZE
    return bytes(out)



def _jsonable(value: Any) -> Any:
    if isinstance(value,(bytes,bytearray,memoryview)):return {"base16":bytes(value).hex(),"bytes":len(value)}
    if isinstance(value,(str,int,float,bool)) or value is None:return value
    if isinstance(value,dict):return {str(k):_jsonable(v) for k,v in value.items()}
    if isinstance(value,(list,tuple)):return [_jsonable(v) for v in value]
    return str(value)


def parse_realm_logical(data: bytes, output_dir: Path | None = None, stem: str = "realm", max_tables: int = 50, max_rows_per_table: int = 1000) -> dict[str, Any]:
    """Decode logical Realm tables using the vendored Apache-2.0 crush parser.

    The parser implementation is byte-oriented and schema-declared; output is a
    controlled intermediate JSONL projection, not a claim that application
    semantics are known.
    """
    vendor=Path(__file__).resolve().parents[1]/"vendor"
    if str(vendor) not in __import__("sys").path:__import__("sys").path.insert(0,str(vendor))
    result:dict[str,Any]={"tables":[],"parse_errors":[]}
    try:
        from crush.parsers.realm_parser import _parse_realm_header,_resolve_streaming_form,_extract_schema,_extract_table_data,_extract_pre_cluster_tables_data,_build_table_key_map
        header=_parse_realm_header(data)
        if not header:return {"tables":[],"parse_errors":["realm.header_not_detected"]}
        result["header"]={str(k):str(v) for k,v in header.items()}
        top0=int.from_bytes(data[:8],"little");active_idx=int(header.get("Active top reference",0));streaming=_resolve_streaming_form(data,top0,active_idx)
        if streaming is not None:
            if not streaming.get("footer_valid"):
                result["parse_errors"].append("realm.streaming_footer_bad");return result
            active_offset=int(streaming.get("top_ref") or 0);active_format=int(header.get("File format (top ref 0)") or 0);result["streaming_form"]=True
        else:
            active_offset=int.from_bytes(data[8:16],"little") if active_idx else top0
            active_format=int(header.get("File format (top ref 1)" if active_idx else "File format (top ref 0)") or 0)
        schema=_extract_schema(data,active_offset,len(data)) if 0<active_offset<len(data) else []
        result["schema"]=schema
        if not schema:return result
        if active_format<10:
            tables,reason=_extract_pre_cluster_tables_data(data,active_offset,schema,len(data))
        else:
            key_map=_build_table_key_map(data,active_offset,schema,len(data))
            tables,reason=_extract_table_data(data,active_offset,schema,len(data),key_map)
        result["parse_errors"].extend(str(item) for item in (reason or [])[:20])
        export_dir=None
        if output_dir is not None:
            export_dir=output_dir/"realm_tables";export_dir.mkdir(parents=True,exist_ok=True)
        for table_index,table in enumerate(tables[:max_tables]):
            name=str(table.get("name") or f"table_{table_index}")
            columns=table.get("columns") or {};names=table.get("column_names") or [];types=table.get("column_types") or []
            row_count=int(table.get("row_count") or 0)
            safe=re.sub(r"[^A-Za-z0-9_.-]+","_",name)[:90] or f"table_{table_index}"
            export_path=""
            exported=0
            handle=None
            if export_dir is not None:
                export_path=str(export_dir/(re.sub(r"[^A-Za-z0-9_.-]+","_",stem)[:50]+"."+safe+".jsonl"));handle=open(export_path,"w",encoding="utf-8")
            try:
                limit=min(row_count,max_rows_per_table)
                for row_index in range(limit):
                    values={}
                    for column_index,series in sorted(columns.items(),key=lambda item:int(item[0])):
                        try:value=series[row_index]
                        except Exception:continue
                        column_name=str(names[column_index]) if column_index<len(names) else f"column_{column_index}"
                        values[column_name]=_jsonable(value)
                    row={"table":name,"row_index":row_index,"values":values}
                    obj_key=(table.get("obj_keys") or [])
                    if row_index<len(obj_key):row["object_key"]=_jsonable(obj_key[row_index])
                    if handle:handle.write(json.dumps(row,ensure_ascii=False)+"\n");exported+=1
            finally:
                if handle:handle.close()
            result["tables"].append({"name":name,"row_count":row_count,"column_names":[str(x) for x in names],"column_types":[str(x) for x in types],"rows_exported":exported,"export_path":export_path,"unsupported_columns":[str(x) for x in table.get("unsupported_columns",[])[:20]]})
    except Exception as exc:
        result["parse_errors"].append(str(exc)[:400])
    return result


def scan_realm_file(path: Path,relative: str,output_dir: Path,max_strings: int = 2000) -> list[dict[str, Any]]:
    try:data=path.read_bytes()
    except OSError:return []
    if not is_plaintext_realm(data):return []
    rows=[];header=realm_header(data)
    strings=extract_realm_strings(data,max_strings=max_strings)
    string_dir=output_dir/"realm_strings";string_dir.mkdir(parents=True,exist_ok=True)
    safe=re.sub(r"[^A-Za-z0-9_.-]+","_",relative)[:110]
    export=string_dir/(safe+".strings.jsonl")
    export.write_text("\n".join(json.dumps(row,ensure_ascii=False) for row in strings)+("\n" if strings else ""),encoding="utf-8")
    class_names=sorted({row["text"] for row in strings if row["text"].startswith("class_")})[:100]
    logical=parse_realm_logical(data,output_dir,stem=safe)
    rows.append({"record_type":"realm_database","file":relative,"size_bytes":len(data),**header,"table_name_candidates":class_names,"string_rows":len(strings),"strings_export":str(export),"sha256":hashlib.sha256(data).hexdigest(),"logical_tables":logical.get("tables",[]),"logical_table_count":len(logical.get("tables",[])),"logical_rows_exported":sum(int(t.get("rows_exported") or 0) for t in logical.get("tables",[])),"logical_parse_errors":logical.get("parse_errors",[])[:10],"manual_next_step":"Plaintext Realm database. Logical tables are projected to offset/schema-preserving JSONL when decodable; validate application semantics manually and use exported strings/table rows as intermediate evidence rather than assuming table meaning."})
    return rows


def scan_encrypted_realm_file(path: Path,relative: str,key_candidates: list[dict[str,Any]],output_dir: Path,max_keys: int = 20) -> list[dict[str, Any]]:
    try:data=path.read_bytes()
    except OSError:return []
    if is_plaintext_realm(data) or len(data)<PAGE_SIZE*2 or len(data)%PAGE_SIZE:return []
    # Encrypted Realm files are metadata+data pages and normally high entropy.
    sample=data[:PAGE_SIZE*2]
    if len(set(sample))<32:return []
    rows=[]
    errors=[]
    for index,item in enumerate(key_candidates[:max_keys]):
        key=item.get("key")
        if not isinstance(key,(bytes,bytearray)) or len(bytes(key))!=64:continue
        try:
            plain=decrypt_realm_file(data,bytes(key))
            if not is_plaintext_realm(plain):raise ValueError("decrypted pages do not start with Realm T-DB mnemonic")
            safe=re.sub(r"[^A-Za-z0-9_.-]+","_",relative)[:110]
            target=output_dir/"realm_decrypted"/(safe+".realm");target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(plain)
            row={"record_type":"realm_encrypted_database","file":relative,"encrypted_bytes":len(data),"encrypted_sha256":hashlib.sha256(data).hexdigest(),"decrypted":True,"decrypted_realm":str(target),"decrypted_sha256":hashlib.sha256(plain).hexdigest(),"decrypted_bytes":len(plain),"key_source":item.get("source",""),"key_sha256":hashlib.sha256(bytes(key)).hexdigest(),"key_candidate_index":index,"manual_next_step":"Realm encrypted container authenticated page-by-page with HMAC-SHA224 and decrypted using a raw 64-byte application key. Key bytes are not recorded; review the controlled decrypted Realm as intermediate evidence."}
            row.update({"semantic_rows":scan_realm_file(target,"decrypted/"+relative,output_dir)})
            rows.append(row);break
        except Exception as exc:errors.append(str(exc)[:120])
    if not rows and key_candidates:
        rows.append({"record_type":"realm_encrypted_database","file":relative,"encrypted_bytes":len(data),"encrypted_sha256":hashlib.sha256(data).hexdigest(),"decrypted":False,"key_candidates":len(key_candidates),"last_decrypt_error":errors[0] if errors else "no 64-byte key candidates","manual_next_step":"Encrypted Realm container. Recover the app-generated raw 64-byte key (not a password-derived key) from Keychain/Keystore/secret capture; page HMAC will cryptographically select the correct key."})
    elif not rows:
        rows.append({"record_type":"realm_encrypted_database","file":relative,"encrypted_bytes":len(data),"encrypted_sha256":hashlib.sha256(data).hexdigest(),"decrypted":False,"key_candidates":0,"manual_next_step":"Encrypted Realm-like container with no 64-byte key candidates. Recover the raw application key manually; do not confuse Realm keys with user passwords."})
    return rows
