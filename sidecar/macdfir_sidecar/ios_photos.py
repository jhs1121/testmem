from __future__ import annotations

import sqlite3
import urllib.parse
from pathlib import Path
from typing import Any

from .ios_telephony import apple_time, readonly


def parse_ios_photos_database(path:Path,source:str,max_rows:int=10000)->list[dict[str,Any]]:
    rows=[]
    try:conn=readonly(path)
    except Exception:return rows
    try:
        tables={str(row[0]).lower():str(row[0]) for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        asset=tables.get('zasset')
        if not asset:return rows
        cols={str(row[1]).lower():str(row[1]) for row in conn.execute(f'PRAGMA table_info("{asset}")')}
        wanted=['z_pk','zfilename','zoriginalfilename','zdirectory','zdatecreated','zaddeddate','zmodificationdate','zlatitude','zlongitude','zduration','zwidth','zheight','zkind','zuniformtypeidentifier','ztrashedstate','zhidden','zfavorite','zcloudassetstate','zadjustmentsstate','zreverselocationdataisvalid','zlocationdata']
        selected=[cols[c.lower()] for c in wanted if c.lower() in cols]
        if not selected:return rows
        order=cols.get('zdatecreated') or selected[0]
        for rec in conn.execute(f"SELECT {','.join(chr(34)+c+chr(34) for c in selected)} FROM \"{asset}\" ORDER BY \"{order}\" DESC LIMIT ?",(max_rows,)):
            item=dict(rec)
            def val(*names):
                low={str(k).lower():k for k in item}
                for name in names:
                    key=low.get(name.lower())
                    if key and item.get(key) not in {None,''}:return item.get(key)
                return ''
            directory=str(val('zdirectory') or '')
            filename=str(val('zfilename') or val('zoriginalfilename') or '')
            rows.append({'record_type':'ios_photo_asset','database':source,'row_id':val('z_pk'),'filename':filename,'original_filename':val('zoriginalfilename'),'directory':directory,'device_path':'/'.join(part for part in [directory.strip('/'),filename] if part),'created_utc':apple_time(val('zdatecreated')),'added_utc':apple_time(val('zaddeddate')),'modified_utc':apple_time(val('zmodificationdate')),'latitude':val('zlatitude'),'longitude':val('zlongitude'),'location_data_length':len(val('zlocationdata')) if isinstance(val('zlocationdata'),(bytes,bytearray,memoryview)) else 0,'duration_seconds':val('zduration'),'width':val('zwidth'),'height':val('zheight'),'kind':val('zkind'),'uniform_type':val('zuniformtypeidentifier'),'trashed':bool(val('ztrashedstate')),'hidden':bool(val('zhidden')),'favorite':bool(val('zfavorite')),'adjustments_state':val('zadjustmentsstate'),'manual_next_step':'iOS Photos asset row. directory+filename reconstructs DCIM-relative path for controlled file recovery via Manifest.db or filesystem extraction; latitude/longitude and trash/hidden/adjustment flags require manual interpretation because schema versions and reverse-location validity vary.'})
    except Exception:
        return rows
    finally:conn.close()
    return rows
