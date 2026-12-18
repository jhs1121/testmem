from __future__ import annotations

import json
import re
import sqlite3
import string
from pathlib import Path
from typing import Any

PRINTABLE = set(bytes(string.printable, "ascii"))


def safe_json_text(value: Any) -> Any:
    if isinstance(value, bytes):
        try:
            text=value.decode("utf-8")
        except UnicodeDecodeError:
            return {"bytes_length":len(value),"hex_preview":value[:80].hex()}
        value=text
    if isinstance(value,str):
        stripped=value.strip()
        if stripped.startswith(("{","[")):
            try:
                return json.loads(stripped)
            except Exception:
                pass
    return value


def open_readonly(path: Path) -> sqlite3.Connection:
    conn=sqlite3.connect(f"file:{path}?mode=ro",uri=True)
    conn.row_factory=sqlite3.Row
    return conn


def interesting_chinese_app_db(relative: str) -> tuple[str,str]:
    lower=relative.lower()
    name=Path(lower).name
    if "alipaygphone" in lower or "alipay" in lower or re.search(r"messagebox|socialchat|contact_account|userconfig|cashier|mywallet|alipayuser|mobilegw",name):
        if re.search(r"messagebox|socialchat|contact_account|userconfig|cashier|mywallet|alipayuser|mobilegw",name):
            return "alipay","financial_messages_contacts_config"
    if "meituan" in lower or "dianping" in lower:
        if any(token in name for token in ("orderlist","localorder","searchhistory","locate","poi","order")):
            return "meituan_dianping","orders_search_location_poi"
    if "ugc.aweme" in lower or "musically" in lower or "douyin" in lower:
        if any(token in name for token in ("pcache","cache","search","history","im.db","aweme")):
            return "douyin_tiktok","behavior_cache_search_im"
    if "gifmaker" in lower or "kuaishou" in lower or "kwai" in lower:
        if any(token in name for token in ("photo","follow","message","im.db","history","kwai")):
            return "kuaishou","behavior_follow_im"
    if "taobao" in lower or "idlefish" in lower or "tmall" in lower:
        if any(token in name for token in ("mtop","openim","im_","main.db","cache")):
            return "taobao_idlefish","api_cache_order_im"
    if "rimet" in lower or "dingtalk" in lower:
        if any(token in name for token in ("msg","im","chat","database","db")):
            return "dingtalk","enterprise_im"
    if "larksuite" in lower or "ss.android.lark" in lower or "lark" in lower:
        if any(token in name for token in ("im","msg","chat","message","db")):
            return "lark_feishu","enterprise_im"
    if "wework" in lower or "wecom" in lower:
        if any(token in name for token in ("msg","im","chat","db")):
            return "wecom","enterprise_im"
    return "",""


def scan_chinese_app_databases(files: list[Path], root_path: Path, max_dbs: int = 30, max_tables_per_db: int = 20, max_rows_per_table: int = 150) -> tuple[list[dict[str,Any]],dict[str,Any]]:
    rows=[];meta={"databases":0,"errors":[]}
    seen=set()
    for path in files:
        if len(seen)>=max_dbs:
            break
        try:
            relative=path.name if root_path.is_file() else path.relative_to(root_path).as_posix()
        except Exception:
            relative=str(path)
        app,domain=interesting_chinese_app_db(relative)
        if not app or path in seen:
            continue
        try:
            if path.stat().st_size<96 or path.stat().st_size>300*1024*1024 or not path.read_bytes()[:16]==b"SQLite format 3\x00":
                continue
        except OSError:
            continue
        seen.add(path);meta["databases"]+=1
        try:
            conn=open_readonly(path)
            try:
                tables=[str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name LIMIT ?",(max_tables_per_db,))]
                rows.append({"record_type":"chinese_app_database_inventory","app":app,"domain":domain,"database":relative,"tables":tables,"table_count":len(tables),"manual_next_step":"Chinese application database inventoried. Row-level extraction is conservative raw JSON plus decoded JSON text; exact schema semantics must be validated against app version before attribution."})
                for table in tables:
                    try:
                        cursor=conn.execute(f'SELECT rowid AS _rowid,* FROM "{table.replace(chr(34),chr(34)*2)}" LIMIT ?',(max_rows_per_table,))
                        for row_index,item in enumerate(cursor,1):
                            raw={key:safe_json_text(item[key]) for key in item.keys() if key!="_rowid"}
                            rows.append({"record_type":"chinese_app_sqlite_row","app":app,"domain":domain,"database":relative,"table":table,"row_index":row_index,"rowid":item["_rowid"],"row":raw,"manual_next_step":"Raw Chinese application SQLite row preserved with database/table/rowid provenance and JSON text decoded where possible. Validate financial amounts, timestamps, IDs and directions against schema/app UI before treating values as facts."})
                    except Exception:
                        continue
            finally:
                conn.close()
        except Exception as exc:
            meta["errors"].append({"database":relative,"error":str(exc)[:300]})
    return rows,meta


def utf8_strings(data:bytes,min_len:int=2,max_items:int=500) -> list[str]:
    out=[]
    pattern=re.compile(rb"(?:[\x20-\x7e]|[\xe4-\xe9][\x80-\xbf][\x80-\xbf]){%d,}"%min_len)
    for match in pattern.finditer(data):
        try:text=match.group().decode("utf-8","ignore")
        except Exception:continue
        if len(out)<max_items:out.append(text)
    return out


def utf16le_strings(data:bytes,min_len:int=2,max_items:int=500) -> list[str]:
    out=[]
    for parity in (0,1):
        current=[]
        for index in range(parity,len(data)-1,2):
            code=data[index]+(data[index+1]<<8)
            if code in (9,10,13) or 32<=code<0xD800:
                current.append(chr(code))
            else:
                if len(current)>=min_len:
                    out.append("".join(current))
                current=[]
                if len(out)>=max_items:return out
        if len(current)>=min_len and len(out)<max_items:
            out.append("".join(current))
        if len(out)>=max_items:break
    return out


def scan_input_method_dictionaries(files:list[Path],root_path:Path,max_files:int=40) -> list[dict[str,Any]]:
    rows=[]
    for path in files:
        if len(rows)>=max_files:break
        try:
            relative=path.name if root_path.is_file() else path.relative_to(root_path).as_posix()
        except Exception:relative=str(path)
        lower=relative.lower()
        if not (("inputmethod" in lower or "input" in lower or "keyboard" in lower) and any(token in lower for token in ("usrdict","userdict","user_dict","dynamic-text","personal","lexicon"))):
            continue
        try:
            if path.stat().st_size>100*1024*1024:continue
            data=path.read_bytes()
        except OSError:continue
        utf8=utf8_strings(data,max_items=500)
        utf16=utf16le_strings(data,max_items=500)
        candidates=[]
        for encoding,values in (("utf-8",utf8),("utf-16le",utf16)):
            for text in values:
                cleaned=text.strip("\x00\r\n\t ")
                if len(cleaned)>=2 and cleaned not in candidates:
                    candidates.append(cleaned)
        if candidates:
            rows.append({"record_type":"input_method_user_dictionary","file":relative,"size_bytes":len(data),"candidate_count":len(candidates),"typed_text_candidates":candidates[:500],"manual_next_step":"Input-method/user-dictionary strings are high-value typed-text evidence but may include system dictionaries and suggestions. Validate frequency/user-specific format manually before treating a term as typed by the subject."})
    return rows


def scan_app_behavior_logs(files:list[Path],root_path:Path,max_files:int=20,max_rows_per_file:int=300) -> list[dict[str,Any]]:
    rows=[]
    for path in files:
        if len(rows)>=max_files*max_rows_per_file:break
        try:
            relative=path.name if root_path.is_file() else path.relative_to(root_path).as_posix()
        except Exception:relative=str(path)
        lower=relative.lower()
        if not (("applog" in lower or "files/log" in lower or "xlog" in lower) and path.stat().st_size<=100*1024*1024):
            continue
        try:text=path.read_text(encoding="utf-8",errors="replace")[:20*1024*1024]
        except OSError:continue
        emitted=0
        for line_number,line in enumerate(text.splitlines(),1):
            if emitted>=max_rows_per_file:break
            stripped=line.strip()
            if not stripped.startswith("{"):continue
            try:event=json.loads(stripped)
            except Exception:continue
            joined=json.dumps(event,ensure_ascii=False).lower()
            if not any(token in joined for token in ("event","page_show","video_play","like","share","comment","search","click","stay")):
                continue
            rows.append({"record_type":"mobile_app_behavior_event","file":relative,"line_number":line_number,"event":event,"event_name":event.get("event") or event.get("event_v3") or event.get("type") or "","timestamp":event.get("time") or event.get("timestamp") or event.get("ts") or "","manual_next_step":"Application behavior-log JSON row preserved exactly. These client telemetry events are powerful timeline evidence but can be cached/offline-replayed; validate timestamps and event semantics against app version before attribution."})
            emitted+=1
    return rows


def scan_chinese_mobile_apps(files:list[Path],root_path:Path) -> tuple[list[dict[str,Any]],dict[str,Any]]:
    rows=[]
    db_rows,db_meta=scan_chinese_app_databases(files,root_path)
    dict_rows=scan_input_method_dictionaries(files,root_path)
    behavior_rows=scan_app_behavior_logs(files,root_path)
    rows.extend(db_rows);rows.extend(dict_rows);rows.extend(behavior_rows)
    return rows,{"databases":db_meta,"input_method_files":len(dict_rows),"behavior_events":len(behavior_rows)}
