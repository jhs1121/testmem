from __future__ import annotations

import gzip
import hashlib
import re
import sqlite3
import urllib.parse
import zlib
from pathlib import Path
from typing import Any

from .ios_telephony import apple_time, readonly

PRINTABLE=re.compile(rb'[\x20-\x7e\t\r\n]{8,}')


def text_candidates(raw:bytes)->list[str]:
    candidates=[]
    for data in [raw]:
        try:candidates.append(data.decode('utf-8',errors='ignore'))
        except Exception:pass
    for offset in range(min(len(raw),64)):
        if raw[offset:offset+2]==b'\x1f\x8b':
            try:
                decompressed=gzip.decompress(raw[offset:])
                candidates.append(decompressed.decode('utf-8',errors='ignore'))
                break
            except Exception:pass
        if raw[offset:offset+1]==b'\x78':
            try:
                decompressed=zlib.decompress(raw[offset:])
                candidates.append(decompressed.decode('utf-8',errors='ignore'))
                break
            except Exception:pass
    printable=[]
    for candidate in candidates:
        printable.extend(match.group().decode('utf-8',errors='ignore') for match in PRINTABLE.finditer(candidate.encode('utf-8',errors='ignore')))
    result=[]
    for text in printable:
        clean=' '.join(text.split())
        if len(clean)>=8 and clean not in result:result.append(clean)
    return result[:20]


def parse_ios_notes_database(path:Path,source:str,output_dir:Path|None=None,max_rows:int=10000)->list[dict[str,Any]]:
    rows=[]
    try:conn=readonly(path)
    except Exception:return rows
    blob_dir=output_dir/'ios_note_blobs' if output_dir else None
    try:
        tables={str(row[0]).lower():str(row[0]) for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        object_table=tables.get('ziccloudsyncingobject')
        note_data={}
        data_table=tables.get('zicnotedata')
        if data_table:
            cols={str(row[1]).lower():str(row[1]) for row in conn.execute(f'PRAGMA table_info("{data_table}")')}
            wanted=['z_pk','znote','zdata']
            selected=[cols[c.lower()] for c in wanted if c.lower() in cols]
            if selected:
                for rec in conn.execute(f"SELECT {','.join(chr(34)+c+chr(34) for c in selected)} FROM \"{data_table}\" LIMIT ?",(max_rows,)):
                    item=dict(rec)
                    key=item.get('ZNOTE') or item.get('znote') or item.get('Z_PK') or item.get('z_pk')
                    raw=item.get('ZDATA') or item.get('zdata') or b''
                    note_data[key]=raw
        if object_table:
            cols={str(row[1]).lower():str(row[1]) for row in conn.execute(f'PRAGMA table_info("{object_table}")')}
            wanted=['z_pk','ztitle','ztitle1','zsnippet','zcreationdate','zcreationdate1','zmodificationdate','zmodificationdate1','zfolder','zaccount','zowner','zmarkedfordeletion','zispasswordprotected']
            selected=[cols[c.lower()] for c in wanted if c.lower() in cols]
            for rec in conn.execute(f"SELECT {','.join(chr(34)+c+chr(34) for c in selected)} FROM \"{object_table}\" ORDER BY \"{selected[0]}\" DESC LIMIT ?",(max_rows,)):
                item=dict(rec)
                def val(*names):
                    low={str(k).lower():k for k in item}
                    for name in names:
                        key=low.get(name.lower())
                        if key and item.get(key) not in {None,''}:return item.get(key)
                    return ''
                pk=val('z_pk')
                raw=note_data.get(pk,b'')
                raw_bytes=bytes(raw) if isinstance(raw,(bytes,bytearray,memoryview)) else b''
                export_path='';candidates=[]
                if raw_bytes and blob_dir:
                    blob_dir.mkdir(parents=True,exist_ok=True)
                    target=blob_dir/f'note_{pk or len(rows)}.bin';target.write_bytes(raw_bytes);export_path=str(target)
                    candidates=text_candidates(raw_bytes)
                    if candidates:(blob_dir/f'note_{pk or len(rows)}_strings.txt').write_text('\n'.join(candidates),encoding='utf-8')
                rows.append({'record_type':'ios_note','database':source,'row_id':pk,'title':val('ztitle','ztitle1'),'snippet':val('zsnippet'),'created_utc':apple_time(val('zcreationdate','zcreationdate1')),'modified_utc':apple_time(val('zmodificationdate','zmodificationdate1')),'folder_key':val('zfolder'),'account_key':val('zaccount'),'owner_key':val('zowner'),'marked_for_deletion':bool(val('zmarkedfordeletion')),'password_protected':bool(val('zispasswordprotected')),'note_data_length':len(raw_bytes),'note_data_sha256':hashlib.sha256(raw_bytes).hexdigest() if raw_bytes else '','exported_note_data':export_path,'text_candidates':candidates,'manual_next_step':'iOS Notes row. ZDATA is often protobuf-wrapped and gzip/zlib-compressed; original bytes are exported with hash/length plus conservative plaintext-string candidates, so the analyst can manually validate exact note content rather than trusting heuristic flattening.'})
    except Exception:
        return rows
    finally:
        conn.close()
    return rows
