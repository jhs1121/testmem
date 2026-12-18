from __future__ import annotations

import hashlib
import json
import sqlite3
import struct
from pathlib import Path
from typing import Any, BinaryIO, Iterable

try:
    from cryptography.hazmat.primitives import hashes, hmac
    from cryptography.hazmat.primitives.ciphers import Cipher
    from cryptography.hazmat.primitives.ciphers.algorithms import AES
    from cryptography.hazmat.primitives.ciphers.modes import CTR
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
except Exception:
    hashes = hmac = Cipher = AES = CTR = HKDF = None


class SignalBackupError(ValueError):
    pass


def read_varint(data: bytes, offset: int = 0) -> tuple[int, int]:
    value = 0
    shift = 0
    while offset < len(data) and shift < 70:
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, offset
        shift += 7
    raise SignalBackupError("invalid protobuf varint")


def protobuf_fields(data: bytes) -> list[tuple[int, int, Any]]:
    fields=[]
    offset=0
    while offset<len(data):
        key,offset=read_varint(data,offset)
        number=key>>3;wire=key&7
        if number<=0:raise SignalBackupError("invalid protobuf field")
        if wire==0:
            value,offset=read_varint(data,offset)
        elif wire==1:
            if offset+8>len(data):raise SignalBackupError("truncated fixed64")
            value=data[offset:offset+8];offset+=8
        elif wire==2:
            length,offset=read_varint(data,offset)
            if length<0 or offset+length>len(data):raise SignalBackupError("truncated protobuf bytes")
            value=data[offset:offset+length];offset+=length
        elif wire==5:
            if offset+4>len(data):raise SignalBackupError("truncated fixed32")
            value=data[offset:offset+4];offset+=4
        else:
            raise SignalBackupError(f"unsupported protobuf wire type {wire}")
        fields.append((number,wire,value))
    return fields


def first_nested(data: bytes, number: int) -> bytes | None:
    for field,wire,value in protobuf_fields(data):
        if field==number and wire==2:return value
    return None


def first_varint(data: bytes, number: int, default: int = 0) -> int:
    for field,wire,value in protobuf_fields(data):
        if field==number and wire==0:return int(value)
    return default


def first_string(data: bytes, number: int) -> str:
    value=first_nested(data,number)
    return value.decode("utf-8","replace") if value is not None else ""


def parse_header(frame: bytes) -> dict[str,Any]:
    nested=first_nested(frame,1)
    if nested is None:raise SignalBackupError("first frame is not a Signal backup header")
    iv=first_nested(nested,1) or b""
    salt=first_nested(nested,2) or b""
    version=first_varint(nested,3,0)
    if len(iv)!=16 or not salt:raise SignalBackupError("invalid backup IV/salt")
    return {"iv":iv,"salt":salt,"version":version or None}


def parse_frame(frame: bytes) -> dict[str,Any]:
    result:dict[str,Any]={}
    for number,wire,value in protobuf_fields(frame):
        if wire!=2 and number!=6:continue
        if number==1:result["header"]=value
        elif number==2:result["statement"]=value
        elif number==3:result["preference"]=value
        elif number==4:result["attachment"]={"row_id":first_varint(value,1),"attachment_id":first_varint(value,2),"length":first_varint(value,3)}
        elif number==5:result["database_version"]=first_varint(value,1)
        elif number==6:result["end"]=bool(value if wire==0 else first_varint(frame,6,1))
        elif number==7:result["avatar"]={"name":first_string(value,1),"length":first_varint(value,2),"recipient_id":first_string(value,3)}
        elif number==8:result["sticker"]={"row_id":first_varint(value,1),"length":first_varint(value,2)}
        elif number==9:result["key_value"]=value
    return result


def sql_parameters(statement_blob: bytes) -> tuple[str,list[Any]]:
    statement=first_string(statement_blob,1)
    params=[]
    for number,wire,value in protobuf_fields(statement_blob):
        if number!=2 or wire!=2:continue
        param=None
        for pnum,pwire,pvalue in protobuf_fields(value):
            if pnum==1 and pwire==2:param=pvalue.decode("utf-8","replace")
            elif pnum==2 and pwire==0:
                integer=int(pvalue)
                if integer & (1<<63):integer |= -1<<63
                param=integer
            elif pnum==3 and pwire==1:param=struct.unpack("<d",pvalue)[0]
            elif pnum==4 and pwire==2:param=pvalue
            elif pnum==5:param=None
        params.append(param)
    return statement,params


def derive_keys(passphrase: str, salt: bytes) -> tuple[bytes,bytes]:
    if hashes is None:raise SignalBackupError("cryptography package unavailable")
    cleaned=passphrase.replace(" ","").encode("ascii")
    digest=cleaned
    for _ in range(250000):
        h=hashes.Hash(hashes.SHA512())
        h.update(salt);h.update(digest);h.update(cleaned)
        digest=h.finalize()
    hkdf=HKDF(algorithm=hashes.SHA256(),length=64,salt=b"",info=b"Backup Export")
    keys=hkdf.derive(digest[:32])
    return keys[:32],keys[32:]


def increment_iv(iv: bytes) -> bytes:
    counter=(struct.unpack(">I",iv[:4])[0]+1)&0xFFFFFFFF
    return struct.pack(">I",counter)+iv[4:]


def decrypt_frame(handle: BinaryIO, iv: bytes, cipher_key: bytes, hmac_key: bytes, version: int | None) -> bytes:
    mac=hmac.HMAC(hmac_key,hashes.SHA256())
    cipher=Cipher(AES(cipher_key),CTR(iv))
    decryptor=cipher.decryptor()
    if version is None:
        raw_len=handle.read(4)
        if len(raw_len)<4:raise EOFError
        length=struct.unpack(">I",raw_len)[0]
    elif version==1:
        encrypted_len=handle.read(4)
        if len(encrypted_len)<4:raise EOFError
        mac.update(encrypted_len)
        length=struct.unpack(">I",decryptor.update(encrypted_len))[0]
    else:raise SignalBackupError(f"unsupported Signal backup header version {version}")
    if length<10 or length>256*1024*1024:raise SignalBackupError(f"unreasonable frame length {length}")
    ciphertext=handle.read(length-10);their_mac=handle.read(10)
    if len(ciphertext)!=length-10 or len(their_mac)!=10:raise SignalBackupError("truncated encrypted frame")
    mac.update(ciphertext)
    if their_mac!=mac.finalize()[:10]:raise SignalBackupError("MAC mismatch; wrong passphrase or corrupted backup")
    return decryptor.update(ciphertext)+decryptor.finalize()


def decrypt_payload(handle: BinaryIO, length: int, iv: bytes, cipher_key: bytes, hmac_key: bytes, target: Path) -> None:
    mac=hmac.HMAC(hmac_key,hashes.SHA256());mac.update(iv)
    decryptor=Cipher(AES(cipher_key),CTR(iv)).decryptor()
    remaining=length
    with target.open("wb") as output:
        while remaining:
            chunk=handle.read(min(1024*1024,remaining))
            if not chunk:raise SignalBackupError("truncated binary payload")
            remaining-=len(chunk);mac.update(chunk);output.write(decryptor.update(chunk))
        their_mac=handle.read(10)
        if their_mac!=mac.finalize()[:10]:raise SignalBackupError("payload MAC mismatch")
        output.write(decryptor.finalize())


def decrypt_signal_backup(backup_path: Path, passphrase: str, output_dir: Path, max_frames: int = 2_000_000) -> dict[str,Any]:
    """Decrypt a Signal Android backup into database.sqlite and media directories.

    The passphrase is never written to the output metadata. Implementation is
    independent but follows the publicly documented Signal Android backup
    format: iterated SHA-512 passphrase KDF, HKDF Backup Export, AES-CTR and
    truncated HMAC-SHA256 per frame/payload.
    """
    output_dir.mkdir(parents=True,exist_ok=True)
    for child in ("attachments","stickers","avatars"):(output_dir/child).mkdir(exist_ok=True)
    database_path=output_dir/"database.sqlite"
    database_path.unlink(missing_ok=True)
    connection=sqlite3.connect(database_path)
    cursor=connection.cursor()
    preferences:dict[str,Any]={};key_values:dict[str,Any]={}
    counts={"frames":0,"sql_statements":0,"attachments":0,"stickers":0,"avatars":0,"preferences":0,"key_values":0}
    with backup_path.open("rb") as handle:
        length_raw=handle.read(4)
        if len(length_raw)<4:raise SignalBackupError("truncated backup header")
        header_len=struct.unpack(">I",length_raw)[0]
        if header_len<=0 or header_len>1024*1024:raise SignalBackupError("invalid backup header length")
        header_frame=parse_header(handle.read(header_len))
        cipher_key,hmac_key=derive_keys(passphrase,header_frame["salt"])
        iv=header_frame["iv"];version=header_frame["version"]
        while counts["frames"]<max_frames:
            try:frame_bytes=decrypt_frame(handle,iv,cipher_key,hmac_key,version)
            except EOFError:break
            iv=increment_iv(iv);counts["frames"]+=1
            frame=parse_frame(frame_bytes)
            if frame.get("end"):break
            if "database_version" in frame:
                cursor.execute(f"PRAGMA user_version = {int(frame['database_version'])}")
            elif "statement" in frame:
                statement,params=sql_parameters(frame["statement"])
                lowered=statement.lower()
                if statement and not lowered.startswith("create table sqlite_") and "sms_fts_" not in statement and "mms_fts_" not in statement:
                    cursor.execute(statement,tuple(params));counts["sql_statements"]+=1
            elif "preference" in frame:
                blob=frame["preference"];file_name=first_string(blob,1);key=first_string(blob,2)
                item:dict[str,Any]={}
                if first_nested(blob,3) is not None:item["value"]=first_string(blob,3)
                if first_varint(blob,4,-1)>=0:item["booleanValue"]=bool(first_varint(blob,4))
                string_set=[]
                for n,w,v in protobuf_fields(blob):
                    if n==5 and w==2:string_set.append(v.decode("utf-8","replace"))
                if first_varint(blob,6):item["stringSetValue"]=string_set
                preferences.setdefault(file_name,{})[key]=item;counts["preferences"]+=1
            elif "key_value" in frame:
                blob=frame["key_value"];key=first_string(blob,1);item={}
                for n,w,v in protobuf_fields(blob):
                    if n==2 and w==2:item["blobValue_sha256"]=hashlib.sha256(v).hexdigest();item["blobValue_length"]=len(v)
                    elif n==3:item["booleanValue"]=bool(v)
                    elif n==5:item["integerValue"]=v if v<(1<<31) else v-(1<<32)
                    elif n==6:item["longValue"]=v if v<(1<<63) else v-(1<<64)
                    elif n==7 and w==2:item["stringValue"]=v.decode("utf-8","replace")
                key_values[key]=item;counts["key_values"]+=1
            else:
                if "attachment" in frame:
                    info=frame["attachment"];target=output_dir/"attachments"/f"{info['row_id']}.bin";length=info["length"];counts["attachments"]+=1
                elif "sticker" in frame:
                    info=frame["sticker"];target=output_dir/"stickers"/f"{info['row_id']}.bin";length=info["length"];counts["stickers"]+=1
                elif "avatar" in frame:
                    info=frame["avatar"];target=output_dir/"avatars"/f"{info.get('recipient_id') or info.get('name') or 'avatar'}.bin";length=info["length"];counts["avatars"]+=1
                else:
                    continue
                decrypt_payload(handle,int(length),iv,cipher_key,hmac_key,target)
                iv=increment_iv(iv)
    connection.commit();connection.close()
    (output_dir/"preferences.json").write_text(json.dumps(preferences,ensure_ascii=False,indent=2),encoding="utf-8")
    (output_dir/"key_value.json").write_text(json.dumps(key_values,ensure_ascii=False,indent=2),encoding="utf-8")
    return {**counts,"database":str(database_path),"database_sha256":hashlib.sha256(database_path.read_bytes()).hexdigest(),"backup_sha256":hashlib.sha256(backup_path.read_bytes()).hexdigest(),"manual_next_step":"Signal Android backup decrypted after MAC authentication. Review database.sqlite plus attachments/stickers/avatars; plaintext output is sensitive and stays in the controlled artifact output directory. Passphrase is intentionally not stored."}
