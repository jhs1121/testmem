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
    rows.append({"record_type":"realm_database","file":relative,"size_bytes":len(data),**header,"table_name_candidates":class_names,"string_rows":len(strings),"strings_export":str(export),"sha256":hashlib.sha256(data).hexdigest(),"manual_next_step":"Plaintext Realm database. Logical decoding is not the same as SQLite; use exported offset-preserving strings and class_/table candidates for manual review, or open in a Realm-aware forensic viewer. Offsets refer to the original file bytes."})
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
