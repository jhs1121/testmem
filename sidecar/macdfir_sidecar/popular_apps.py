"""Popular Chinese Android/iOS application evidence projections.

These parsers intentionally preserve schema uncertainty: rows are projected with
original column names and hashes/previews rather than overstated semantic claims.
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

APP_TOKENS={
    "douyin":("com.ss.android.ugc.aweme","com.zhiliaoapp.musically","aweme","musically"),
    "kuaishou":("com.smile.gifmaker","com.kuaishou.nebula","kwai","kuaishou","gifmaker"),
    "alipay":("com.eg.android.alipaygphone","alipay"),
    "taobao":("com.taobao.taobao","com.taobao.idlefish","taobao","idlefish","tmall"),
    "meituan":("com.sankuai.meituan","com.dianping.v1","meituan","dianping","sankuai"),
    "dingtalk":("com.alibaba.android.rimet","dingtalk","rimet"),
    "wecom":("com.tencent.wework","wework","wecom"),
    "lark":("com.ss.android.lark","lark","feishu"),
}
DB_HINTS=("msg","im","chat","cache","pcache","search","history","order","locate","location","poi","mtop","user","contact","message","photo","follow","bill","card","health")
LOG_TOKENS=("applog","alog","qlog","eventlog","behavior")


def app_for_path(relative:str)->str:
    lowered=relative.lower().replace("\\","/")
    for app,tokens in APP_TOKENS.items():
        if any(token in lowered for token in tokens):return app
    return ""


def json_entity_summary(text:str,depth:int=0)->dict[str,Any]:
    if depth>2 or len(text)>2_000_000 or not text.strip().startswith(("{","[")):return {}
    try:obj=json.loads(text)
    except Exception:return {}
    interesting={}
    keys=("amount","price","order","trade","bill","title","name","phone","mobile","uid","user","seller","buyer","status","time","date")
    def walk(value:Any,path:str=""):
        if isinstance(value,dict):
            for key,child in value.items():
                lowered=str(key).lower()
                if any(token in lowered for token in keys) and isinstance(child,(str,int,float)):
                    interesting.setdefault(str(key),str(child)[:300])
                walk(child,path+"/"+str(key))
        elif isinstance(value,list):
            for index,child in enumerate(value[:20]):walk(child,path+f"/{index}")
    walk(obj)
    return {"json_type":"array" if isinstance(obj,list) else "object","json_entities":dict(list(interesting.items())[:30])}


def scalar(value:Any)->Any:
    if isinstance(value,(bytes,bytearray)):
        raw=bytes(value)
        return {"blob_bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"hex_preview":raw[:160].hex()}
    if isinstance(value,str):
        summary=json_entity_summary(value)
        if summary:
            return {"text_preview":value[:2000],"text_sha256":hashlib.sha256(value.encode()).hexdigest(),**summary}
        return value[:2000]
    return value


def timestamp_guess(value:Any)->str:
    try:number=int(value)
    except Exception:return ""
    if number>10_000_000_000_000:number//=1000000
    elif number>10_000_000_000:number//=1000
    if not 946684800<=number<=4102444800:return ""
    return datetime.fromtimestamp(number,timezone.utc).isoformat()


def parse_popular_app_database(path:Path,relative:str,max_rows_per_table:int=200)->list[dict[str,Any]]:
    app=app_for_path(relative)
    if not app or not any(hint in path.name.lower() for hint in DB_HINTS):return []
    try:
        conn=sqlite3.connect(f"file:{path}?mode=ro",uri=True);conn.row_factory=sqlite3.Row
    except Exception:return []
    rows=[];tables=0
    try:
        table_names=[str(row[0]) for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        interesting=[name for name in table_names if any(hint in name.lower() for hint in DB_HINTS)][:20]
        rows.append({"record_type":f"{app}_database_inventory","source_database":relative,"tables":table_names[:200],"manual_next_step":"Application database inventory. Dedicated projection preserves original column names because vendor schemas vary; inspect table JSONL/SQLite before claiming exact field semantics."})
        for table in interesting:
            try:
                columns=[str(row[1]) for row in conn.execute(f'PRAGMA table_info("{table.replace(chr(34),chr(34)*2)}")')]
                count=0
                for row in conn.execute(f'SELECT * FROM "{table.replace(chr(34),chr(34)*2)}" LIMIT ?',(max_rows_per_table,)):
                    data={key:scalar(row[key]) for key in row.keys()}
                    ts=""
                    for key,value in data.items():
                        if re.search(r"(?i)(time|date|ts|timestamp)",key):
                            ts=timestamp_guess(value)
                            if ts:break
                    rows.append({"record_type":f"{app}_sqlite_row","app":app,"source_database":relative,"source_table":table,"row_index":count,"timestamp_utc_guess":ts,"columns":columns,"values":data,"manual_next_step":"Popular Chinese app row projected with original schema. Blob values are hash/preview only; use the controlled SQLite export and column names for manual semantic validation."})
                    count+=1
                tables+=1
            except Exception:pass
        rows[0]["projected_tables"]=tables
    finally:conn.close()
    return rows


def parse_json_event_lines(path:Path,relative:str,max_rows:int=300)->list[dict[str,Any]]:
    lowered=relative.lower().replace("\\","/")
    app=app_for_path(relative)
    if not app or not any(token in lowered for token in LOG_TOKENS):return []
    if path.suffix.lower() not in {".log",".json",".jsonl",".txt"}:return []
    try:text=path.read_text(encoding="utf-8",errors="replace")[:20*1024*1024]
    except OSError:return []
    rows=[];raw_lines=0
    for line in text.splitlines():
        if len(rows)>=max_rows:break
        line=line.strip()
        if not line or not line.startswith(("{","[")):continue
        raw_lines+=1
        try:event=json.loads(line)
        except Exception:continue
        if isinstance(event,list):event={"events":event}
        if not isinstance(event,dict):continue
        ts=""
        for key in ("timestamp","time","ts","event_time","local_time_ms"):
            ts=timestamp_guess(event.get(key))
            if ts:break
        rows.append({"record_type":f"{app}_behavior_event","app":app,"source_file":relative,"timestamp_utc_guess":ts,"event_name":event.get("event") or event.get("event_v3") or event.get("type") or event.get("name") or "","page":event.get("page") or event.get("page_name") or "","params_sha256":hashlib.sha256(json.dumps(event.get("params") or event.get("param") or {},ensure_ascii=False,sort_keys=True).encode()).hexdigest(),"event_preview":json.dumps(event,ensure_ascii=False)[:2000],"manual_next_step":"Client behavior log JSON projected conservatively. Review full source line for exact aweme/order/location identifiers; event semantics are application-version-specific."})
    if raw_lines:
        rows.insert(0,{"record_type":f"{app}_behavior_log_inventory","source_file":relative,"json_lines_seen":raw_lines,"events_projected":len(rows),"manual_next_step":"Behavior log inventory. JSON lines often contain complete browsing/click/playback traces and are a fallback when encrypted message databases cannot be opened."})
    return rows
