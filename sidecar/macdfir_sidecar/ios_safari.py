from __future__ import annotations

from pathlib import Path
from typing import Any

from .ios_telephony import apple_time, readonly


def parse_ios_safari_bookmarks(path:Path,source:str,max_rows:int=10000)->list[dict[str,Any]]:
    rows=[]
    try:conn=readonly(path)
    except Exception:return rows
    try:
        tables={str(row[0]).lower():str(row[0]) for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        table=tables.get('bookmarks')
        if not table:return rows
        cols={str(row[1]).lower():str(row[1]) for row in conn.execute(f'PRAGMA table_info("{table}")')}
        wanted=['id','type','parent','pos','position','title','url','date_added','last_modified','num_children','special','deletable','editable']
        selected=[cols[c.lower()] for c in wanted if c.lower() in cols]
        if not selected:return rows
        for rec in conn.execute(f"SELECT {','.join(chr(34)+c+chr(34) for c in selected)} FROM \"{table}\" ORDER BY rowid LIMIT ?",(max_rows,)):
            item=dict(rec)
            def val(*names):
                low={str(k).lower():k for k in item}
                for name in names:
                    key=low.get(name.lower())
                    if key and item.get(key) not in {None,''}:return item.get(key)
                return ''
            rows.append({'record_type':'ios_safari_bookmark','database':source,'bookmark_id':val('id'),'bookmark_type':val('type'),'parent_id':val('parent'),'position':val('pos','position'),'title':val('title'),'url':val('url'),'date_added_utc':apple_time(val('date_added')),'last_modified_utc':apple_time(val('last_modified')),'num_children':val('num_children'),'manual_next_step':'iOS Safari Bookmarks.db row. parent_id/type/position preserve folder hierarchy reconstruction keys; timestamps are Apple/CoreData-style when present and schema versions should be validated.'})
    except Exception:
        return rows
    finally:conn.close()
    return rows
