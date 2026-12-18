from __future__ import annotations

from pathlib import Path
from typing import Any

from .ios_telephony import apple_time, readonly


def parse_ios_location_database(path:Path,source:str,max_rows:int=10000)->list[dict[str,Any]]:
    rows=[]
    try:conn=readonly(path)
    except Exception:return rows
    try:
        for (table,) in conn.execute("SELECT name FROM sqlite_master WHERE type='table'"):
            cols=[str(row[1]) for row in conn.execute(f'PRAGMA table_info("{table}")')]
            lower={col.lower():col for col in cols}
            lat_col=lower.get('latitude')
            lon_col=lower.get('longitude')
            if not lat_col or not lon_col:continue
            time_col=lower.get('timestamp') or lower.get('time') or lower.get('ztimestamp') or ''
            id_col=lower.get('rowid') or lower.get('z_pk') or ''
            mac_col=lower.get('mac') or lower.get('bssid') or ''
            cell_cols=[lower[name] for name in ['mcc','mnc','lac','ci','channel','score','horizontalaccuracy','altitude','speed','course','confidence'] if name in lower]
            selected=[col for col in [id_col,lat_col,lon_col,time_col,mac_col,*cell_cols] if col]
            selected=list(dict.fromkeys(selected))
            order=time_col or id_col or lat_col
            for rec in conn.execute(f"SELECT {','.join(chr(34)+c+chr(34) for c in selected)} FROM \"{table}\" ORDER BY \"{order}\" LIMIT ?",(max_rows,)):
                item=dict(rec)
                rows.append({'record_type':'ios_location_fix','database':source,'table':table,'row_id':item.get(id_col),'latitude':item.get(lat_col),'longitude':item.get(lon_col),'timestamp_utc':apple_time(item.get(time_col)) if time_col else '','mac_or_bssid':item.get(mac_col) if mac_col else '','horizontal_accuracy':item.get(lower.get('horizontalaccuracy',''),''),'altitude':item.get(lower.get('altitude',''),''),'speed':item.get(lower.get('speed',''),''),'course':item.get(lower.get('course',''),''),'confidence':item.get(lower.get('confidence',''),''),'cell_mcc':item.get(lower.get('mcc',''),''),'cell_mnc':item.get(lower.get('mnc',''),''),'cell_lac':item.get(lower.get('lac',''),''),'cell_ci':item.get(lower.get('ci',''),''),'raw_subset':{key:item.get(key) for key in list(item.keys())[:40]},'manual_next_step':'iOS location-like table row. Latitude/longitude were structurally detected; timestamps are converted as Apple-epoch here but some tables use Unix seconds, so retain raw_subset and validate against table schema/device timeline before attribution.'})
    except Exception:
        return rows
    finally:conn.close()
    return rows
