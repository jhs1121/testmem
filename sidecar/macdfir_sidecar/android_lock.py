"""Legacy Android lock-screen artifact analysis (defensive forensic use)."""
from __future__ import annotations

import hashlib
import itertools
import sqlite3
from pathlib import Path
from typing import Any


def pattern_sequences(max_nodes:int=9):
    nodes=range(max_nodes)
    # Android rules insert skipped intermediate nodes implicitly. Generate the
    # raw node order first; intermediate nodes are represented explicitly in
    # the expanded sequence used for SHA1.
    def expanded(seq):
        out=[]
        for a,b in zip(seq,seq[1:]):
            if not out:out.append(a)
            ax,ay=divmod(a,3);bx,by=divmod(b,3)
            mx,my=(ax+bx)//2,(ay+by)//2
            mid=my*3+mx
            if (ax+bx)%2==0 and (ay+by)%2==0 and (ax,ay)!=(mx,my) and mid not in out:
                out.append(mid)
            out.append(b)
        return out
    for length in range(4,10):
        for seq in itertools.permutations(nodes,length):
            value=expanded(seq)
            if len(value)==length:
                yield value


def crack_gesture_hash(target:bytes,max_candidates:int=1_000_000)->dict[str,Any]:
    target_hex=target.hex().lower()
    tested=0
    for seq in pattern_sequences():
        tested+=1
        if tested>max_candidates:break
        if hashlib.sha1(bytes(seq)).hexdigest()==target_hex:
            return {"cracked":True,"pattern":seq,"pattern_text":"-".join(str(x+1) for x in seq),"candidates_tested":tested,"algorithm":"SHA1(expanded Android pattern node sequence)"}
    return {"cracked":False,"candidates_tested":tested,"algorithm":"SHA1(expanded Android pattern node sequence)","error":"bounded pattern space exhausted"}


def read_locksettings(path:Path)->dict[str,str]:
    values={}
    try:
        conn=sqlite3.connect(f"file:{path}?mode=ro",uri=True)
        tables={row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        table="locksettings" if "locksettings" in tables else next(iter(tables),"")
        if table:
            for row in conn.execute(f'SELECT * FROM "{table}" LIMIT 1000'):
                if len(row)>=2:values[str(row[0])]=str(row[1])
        conn.close()
    except Exception:pass
    return values


def salt_variants(settings:dict[str,str])->list[tuple[str,bytes]]:
    raw=settings.get("lockscreen.password_salt","")
    variants=[]
    try:number=int(raw)
    except Exception:return variants
    for label,value in (("unsigned",number&0xffffffffffffffff),("signed",number)):
        variants.append((label+"-hex",f"{value & 0xffffffffffffffff:016x}".encode()))
        variants.append((label+"-decimal",str(value).encode()))
        variants.append((label+"-little-endian",int(value&0xffffffffffffffff).to_bytes(8,"little")))
        variants.append((label+"-big-endian",int(value&0xffffffffffffffff).to_bytes(8,"big")))
    seen=[];out=[]
    for item in variants:
        if item[1] not in seen:seen.append(item[1]);out.append(item)
    return out


def crack_legacy_password_hash(blob:bytes,settings:dict[str,str],max_pin_digits:int=4)->dict[str,Any]:
    # Legacy Android stores printable concatenated SHA1+MD5 hex, commonly 72 bytes.
    text=blob.decode("ascii","ignore").strip().lower()
    if len(text)<40:return {"cracked":False,"error":"password.key is not printable SHA1/MD5 hex"}
    sha1_target,md5_target=text[:40],text[40:72]
    salts=salt_variants(settings)
    if not salts:salts=[("empty",b"")]
    tested=0
    for width in range(4,max_pin_digits+1):
        for numeric in range(10**width):
            candidate=str(numeric).zfill(width)
            for salt_label,salt in salts:
                for order,secret in (("candidate+salt",candidate.encode()+salt),("salt+candidate",salt+candidate.encode())):
                    tested+=1
                    sha1=hashlib.sha1(secret).hexdigest();md5=hashlib.md5(secret).hexdigest()
                    sha1_ok=sha1==sha1_target
                    md5_ok=not md5_target or md5==md5_target
                    if sha1_ok and md5_ok:
                        return {"cracked":True,"pin":candidate,"algorithm":f"{order}, SHA1+MD5, salt {salt_label}","candidates_tested":tested,"salt_label":salt_label}
    return {"cracked":False,"candidates_tested":tested,"algorithm":"legacy Android PIN SHA1+MD5 numeric bounded brute force","error":f"numeric PIN up to {max_pin_digits} digits not recovered"}


def scan_android_lock_files(files:list[Path],root_path:Path,max_files:int=20)->list[dict[str,Any]]:
    rows=[];root_is_file=root_path.is_file();settings_cache={}
    count=0
    for path in files:
        name=path.name.lower()
        if name not in {"gesture.key","password.key","locksettings.db"}:continue
        try:relative=path.name if root_is_file else path.relative_to(root_path).as_posix()
        except Exception:relative=path.name
        lowered=relative.lower().replace("\\","/")
        if not any(token in lowered for token in ("data/system","system_de","locksettings","gesture.key","password.key")):continue
        count+=1
        if count>max_files:break
        row={"record_type":"android_lockscreen_artifact","source_file":relative,"artifact_kind":name,"manual_next_step":"Legacy Android lock-screen artifact. Recovered PIN/pattern is controlled evidence; Android 6+ Gatekeeper/Weaver cannot be cracked offline because TEE/SEP hardware rate limiting prevents exportable password verification material."}
        if name=="locksettings.db":
            settings=read_locksettings(path);settings_cache[str(path.parent)]=settings
            row.update({"settings":settings,"settings_count":len(settings)})
        else:
            try:blob=path.read_bytes()
            except OSError:continue
            row.update({"sha256":hashlib.sha256(blob).hexdigest(),"size_bytes":len(blob)})
            if name=="gesture.key" and len(blob)==20:
                result=crack_gesture_hash(blob)
                row.update(result)
                if result.get("cracked"):row["manual_next_step"]="Gesture pattern recovered offline from legacy SHA1 artifact. Treat the node sequence as case evidence and corroborate with locksettings/user metadata."
            elif name=="password.key":
                parent=str(path.parent);settings=settings_cache.get(parent)
                if settings is None:
                    candidate_db=path.parent/"locksettings.db";settings=read_locksettings(candidate_db) if candidate_db.exists() else {};settings_cache[parent]=settings
                result=crack_legacy_password_hash(blob,settings)
                row.update(result)
                if result.get("cracked"):row["manual_next_step"]="Legacy numeric lock PIN recovered offline. Treat as controlled evidence and corroborate salt/algorithm fields before reporting."
        rows.append(row)
    return rows
