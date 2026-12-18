from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .ios_telephony import readonly

DIRECTION_RE = re.compile(r"\[(?P<src>\d+)\s*->\s*(?P<dst>\d+)\]")
REQUEST_RE = re.compile(r"\[\s*(?P<src>\d+)\s*->\s*(?P<dst>\d+)\s*\]\s*\[(?P<app>[^\]\r\n]+)\]\s*Count\s*:\s*(?P<count>\d+)\b", re.I)
TOTAL_RE = re.compile(r"\[\s*Total\s*:\s*(?P<total>\d+)\s*\]", re.I)
COUNT_RE = re.compile(r"\]\s*\[\s*(?P<count>\d+)\b", re.S)
PATH_RE = re.compile(r"(?m)(/(?:storage/emulated|data|mnt)/[^\]\[\r\n\t\x00\"']*)")


def parse_samsung_secure_folder_historylog(path: Path, source: str, max_rows: int = 10000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        conn = readonly(path)
    except Exception:
        return rows
    try:
        candidates=[]
        for (table,) in conn.execute("SELECT name FROM sqlite_master WHERE type='table'"):
            cols={str(row[1]).lower():str(row[1]) for row in conn.execute(f'PRAGMA table_info("{table}")')}
            tag=next((cols[name] for name in ["tag","type","event","action"] if name in cols),None)
            message=next((cols[name] for name in ["message","msg","text","body","description","details","log","content"] if name in cols),None)
            timestamp=next((cols[name] for name in ["timestamp","time_stamp","datetime","date_time","created","modified","time","date"] if name in cols),None)
            ident=next((cols[name] for name in ["id","_id","rowid"] if name in cols),None)
            if tag and message:
                count=conn.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0]
                candidates.append((bool(timestamp),count,table,ident,timestamp,tag,message))
        if not candidates:return rows
        candidates.sort(reverse=True)
        _,_,table,ident,timestamp,tag,message=candidates[0]
        selected=[col for col in [ident,timestamp,tag,message] if col]
        records=[]
        for rec in conn.execute("SELECT "+",".join(chr(34)+col+chr(34) for col in selected)+f' FROM "{table}" ORDER BY rowid LIMIT ?',(max_rows,)):
            item=dict(rec);msg=str(item.get(message) or "");tag_value=str(item.get(tag) or "").lower()
            direction=DIRECTION_RE.search(msg);request=REQUEST_RE.search(msg);total=TOTAL_RE.search(msg);count_match=COUNT_RE.search(msg)
            if not direction:continue
            src=int(direction.group("src"));dst=int(direction.group("dst"))
            classification="request" if request or "request" in tag_value else "result" if total or "result" in tag_value else "unknown"
            records.append({"rowid":item.get(ident),"timestamp":item.get(timestamp) or "","classification":classification,"src":src,"dst":dst,"direction":f"{src}->{dst}","app":request.group("app") if request else "","requested_count":int(request.group("count")) if request else None,"result_count":int(count_match.group("count")) if count_match and classification!="request" else None,"total_count":int(total.group("total")) if total else None,"paths":PATH_RE.findall(msg),"raw_message":msg[:2000]})
        used=set();events=[]
        for index,record in enumerate(records):
            if index in used or record["classification"]!="request":continue
            pair_index=None
            for later in range(index+1,min(index+8,len(records))):
                candidate=records[later]
                if later in used or candidate["classification"]!="result":continue
                if candidate["src"]==record["src"] and candidate["dst"]==record["dst"] and (candidate["total_count"] in {record["requested_count"],None} or candidate["result_count"]==record["requested_count"]):
                    pair_index=later;break
            if pair_index is not None:used.add(pair_index)
            used.add(index);events.append((record,records[pair_index] if pair_index is not None else None))
        for index,record in enumerate(records):
            if index not in used and record["classification"]=="result":
                events.append((None,record))
        for event_index,(request_row,result_row) in enumerate(events,1):
            primary=request_row or result_row or {}
            paired=bool(request_row and result_row)
            moved=(result_row or {}).get("total_count")
            requested=(request_row or {}).get("requested_count")
            rows.append({"record_type":"samsung_secure_folder_transfer","database":source,"event_index":event_index,"status":"paired" if paired else "unpaired_"+((request_row or result_row or {}).get("classification","unknown")),"direction":primary.get("direction",""),"source_profile_id":primary.get("src"),"destination_profile_id":primary.get("dst"),"source_app":(request_row or {}).get("app",""),"request_timestamp":(request_row or {}).get("timestamp",""),"result_timestamp":(result_row or {}).get("timestamp",""),"requested_count":requested,"moved_count":moved,"result_count":(result_row or {}).get("result_count"),"partial_transfer":requested is not None and moved is not None and moved<requested,"transferred_paths":(result_row or {}).get("paths",[]),"transferred_path_count":len((result_row or {}).get("paths",[])),"raw_request":(request_row or {}).get("raw_message",""),"raw_result":(result_row or {}).get("raw_message",""),"manual_next_step":"Samsung Secure Folder HistoryLog transfer event reconstructed from request/result rows. The log records folder paths and counts, not individual filenames; validate profile ids 0/150, pairing order and partial-transfer counts against original rows."})
    except Exception:
        return rows
    finally:
        conn.close()
    return rows
