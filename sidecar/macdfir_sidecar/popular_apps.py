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


def protobuf_blob_summary(raw:bytes)->dict[str,Any]:
    if len(raw)<4 or len(raw)>2*1024*1024:return {}
    vendor=Path(__file__).resolve().parents[1]/"vendor"/"biome"
    try:
        import sys
        if str(vendor) not in sys.path:sys.path.insert(0,str(vendor))
        from scripts import blackboxprotobuf
        decoded,_=blackboxprotobuf.decode_message(raw)
    except Exception:return {}
    entities={};texts=[]
    interesting=("amount","price","order","trade","bill","title","name","phone","mobile","uid","user","seller","buyer","status","time","date","text","content","msg")
    def walk(value:Any,path:str=""):
        if len(texts)>=30:return
        if isinstance(value,dict):
            for key,child in value.items():
                lowered=str(key).lower()
                if any(token in lowered for token in interesting) and isinstance(child,(str,int,float)):
                    entities.setdefault(str(key),str(child)[:300])
                walk(child,path+"/"+str(key))
        elif isinstance(value,list):
            for child in value[:20]:walk(child,path+"[]")
        elif isinstance(value,(bytes,bytearray)):
            try:value=bytes(value).decode("utf-8")
            except UnicodeDecodeError:return
            if 2<=len(value)<=500:
                printable=sum(char.isprintable() or char in "\r\n\t" for char in value)/len(value)
                if printable>0.9:texts.append(value[:300])
        elif isinstance(value,str) and 2<=len(value)<=500:
            printable=sum(char.isprintable() or char in "\r\n\t" for char in value)/len(value)
            if printable>0.9:texts.append(value[:300])
    walk(decoded)
    if not texts and not entities:return {}
    return {"protobuf_schema_less":True,"protobuf_entities":dict(list(entities.items())[:30]),"protobuf_text_values":texts[:30],"protobuf_decode_confidence":"heuristic-schema-less"}


def scalar(value:Any)->Any:
    if isinstance(value,(bytes,bytearray)):
        raw=bytes(value)
        row={"blob_bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"hex_preview":raw[:160].hex()}
        row.update(protobuf_blob_summary(raw))
        return row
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


def popular_row_semantics(app:str,table:str,data:dict[str,Any],timestamp:str)->dict[str,Any]:
    categories=[];facts={}
    for key,value in data.items():
        lowered=key.lower()
        simple=""
        if isinstance(value,(str,int,float)):simple=str(value)[:500]
        elif isinstance(value,dict):
            if isinstance(value.get("text_preview"),str):simple=value["text_preview"][:500]
            entities=value.get("json_entities") or value.get("protobuf_entities") or {}
            for entity_key,entity_value in list(entities.items())[:8]:
                if isinstance(entity_value,(str,int,float)):facts[f"nested.{entity_key}"]=str(entity_value)[:500]
        if not simple:continue
        if re.search(r"(?i)(search|keyword|query|word)",lowered):
            categories.append("search-or-query");facts[key]=simple
        elif re.search(r"(?i)(title|content|desc|name|text)",lowered):
            categories.append("title-or-content");facts[key]=simple
        elif re.search(r"(?i)(order|trade|bill|amount|price|payment)",lowered):
            categories.append("order-or-payment");facts[key]=simple
        elif re.search(r"(?i)(lat|lng|longitude|latitude|city|address|poi|location)",lowered):
            categories.append("location-or-poi");facts[key]=simple
        elif re.search(r"(?i)(uid|user|account|phone|mobile)",lowered):
            categories.append("identity");facts[key]=simple
    categories=list(dict.fromkeys(categories))
    if not categories:return {}
    return {"record_type":f"{app}_semantic_event","app":app,"semantic_categories":categories[:6],"semantic_confidence":"column-name-heuristic","timestamp_utc_guess":timestamp,"key_facts":dict(list(facts.items())[:20]),"manual_next_step":"Semantic hint generated only from original column names/JSON protobuf entities. Validate vendor schema before treating fields as exact order/search/location facts."}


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
                    semantic=popular_row_semantics(app,table,data,ts)
                    if semantic:
                        semantic.update({"source_database":relative,"source_table":table,"row_index":count})
                        rows.append(semantic)
                    count+=1
                tables+=1
            except Exception:pass
        rows[0]["projected_tables"]=tables
    finally:conn.close()
    return rows


def behavior_key_facts(event:dict[str,Any])->dict[str,str]:
    facts={};interesting=("aweme","video","keyword","search","query","url","title","order","amount","price","user","uid","author","city","lat","lng","longitude","latitude","duration","page","enter")
    def walk(value:Any,path:str=""):
        if len(facts)>=30:return
        if isinstance(value,dict):
            for key,child in value.items():
                label=path+"/"+str(key) if path else str(key)
                if any(token in str(key).lower() for token in interesting) and isinstance(child,(str,int,float)):
                    facts[label]=str(child)[:500]
                walk(child,label)
        elif isinstance(value,list):
            for index,child in enumerate(value[:10]):walk(child,path+f"[{index}]")
    walk(event)
    return facts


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
        rows.append({"record_type":f"{app}_behavior_event","app":app,"source_file":relative,"timestamp_utc_guess":ts,"event_name":event.get("event") or event.get("event_v3") or event.get("type") or event.get("name") or "","page":event.get("page") or event.get("page_name") or "","params_sha256":hashlib.sha256(json.dumps(event.get("params") or event.get("param") or {},ensure_ascii=False,sort_keys=True).encode()).hexdigest(),"key_facts":behavior_key_facts(event),"event_preview":json.dumps(event,ensure_ascii=False)[:2000],"manual_next_step":"Client behavior log JSON projected conservatively. Key facts are flattened path/value hints, not authoritative schema names; review full source line for exact aweme/order/location identifiers because event semantics are application-version-specific."})
    if raw_lines:
        rows.insert(0,{"record_type":f"{app}_behavior_log_inventory","source_file":relative,"json_lines_seen":raw_lines,"events_projected":len(rows),"manual_next_step":"Behavior log inventory. JSON lines often contain complete browsing/click/playback traces and are a fallback when encrypted message databases cannot be opened."})
    return rows

def parse_shared_pref_values(files:list[Path],root_path:Path,app:str,max_files:int=100)->dict[str,list[str]]:
    values:dict[str,list[str]]={"device_id":[],"iid":[],"uid":[],"install_id":[]}
    root_is_file=root_path.is_file();seen_files=0
    for path in files:
        if path.suffix.lower()!=".xml":continue
        try:relative=path.name if root_is_file else path.relative_to(root_path).as_posix()
        except Exception:continue
        if app_for_path(relative)!=app or "shared_prefs" not in relative.lower():continue
        seen_files+=1
        if seen_files>max_files:break
        try:text=path.read_text(encoding="utf-8",errors="ignore")[:2_000_000]
        except OSError:continue
        for match in re.finditer(r'<(?:string|long|int)\b[^>]*name=["\']([^"\']+)["\'][^>]*>([^<>]{1,200})</(?:string|long|int)>',text,re.I):
            name=match.group(1).lower();value=re.sub(r"\s+","",match.group(2)).strip()
            if not value or not re.fullmatch(r"[A-Za-z0-9_-]{4,80}",value):continue
            target=""
            if "device_id" in name or name.endswith("deviceid"):target="device_id"
            elif "install_id" in name or name.endswith("iid"):target="iid"
            elif name in {"uid","user_id","userid"} or name.endswith("_uid"):target="uid"
            if target and value not in values[target]:values[target].append(value)
    return values


def douyin_sqlcipher_key_candidates(values:dict[str,list[str]],max_candidates:int=12)->list[tuple[str,str]]:
    combinations=[]
    for device in values.get("device_id",[])[:2]:
        for iid in (values.get("iid",[])[:2] or [""]):
            for uid in (values.get("uid",[])[:2] or [""]):
                for sep in ("","-",":"):
                    combinations.append((sep.join(part for part in (device,iid,uid) if part),f"md5(device_id+iid+uid)-sep-{sep or 'none'}"))
                if uid:
                    combinations.append((device+uid,"md5(device_id+uid)"))
                if iid:
                    combinations.append((device+iid,"md5(device_id+iid)"))
    candidates=[];seen=set()
    for material,formula in combinations:
        if not material:continue
        digest=hashlib.md5(material.encode()).hexdigest()
        for value,cut in ((digest,"full32"),(digest[:16],"first16"),(digest[:24],"first24")):
            label=f"{formula}-{cut}"
            if value not in seen:
                seen.add(value);candidates.append((value,label))
            if len(candidates)>=max_candidates:return candidates
    return candidates



def app_mmkv_binary_key_candidates(files:list[Path],root_path:Path,app:str,max_entries:int=20)->list[tuple[bytes,str]]:
    from .mmkv_forensics import iter_mmkv_candidates,parse_mmkv_file
    output=[];seen=set();root_is_file=root_path.is_file()
    for path in iter_mmkv_candidates(files,root_path,max_files=100):
        try:relative=path.name if root_is_file else path.relative_to(root_path).as_posix()
        except Exception:continue
        lowered=relative.lower()
        if app_for_path(relative)!=app or not any(token in lowered for token in ("im","message","sqlcipher","sqlite","db")):continue
        rows,_=parse_mmkv_file(path,relative)
        for row in rows:
            if row.get("record_type")!="mmkv_entry":continue
            key=str(row.get("key") or "")
            # Exact bytes are intentionally used only in memory. Hex previews in
            # normal MMKV rows are not enough to reconstruct full binary secrets.
            value=row.get("_value_bytes")
            if value is None:
                # parse_mmkv_file deliberately removes exact bytes before output;
                # re-read just this entry's physical value range from the source.
                try:
                    raw=path.read_bytes();start,end=(row.get("value_range") or [0,0])[:2];value=raw[int(start):int(end)]
                except Exception:value=b""
            if len(value) in {16,24,32,64}:
                digest=hashlib.sha256(value).hexdigest()
                if digest not in seen:
                    seen.add(digest);output.append((bytes(value),f"{app}-mmkv-binary-{len(value)}-{key or 'unnamed'}"))
            if len(output)>=max_entries:return output
    return output


def scan_popular_sqlcipher_recovery(files:list[Path],root_path:Path,output_dir:Path,max_databases:int=3,max_candidates:int=12)->list[dict[str,Any]]:
    """Try bounded public/local key candidates for popular Chinese IM databases.

    This is intentionally narrow and authenticated: no random bytes are accepted as
    keys, no output is treated as plaintext unless the SQLCipher page MAC validates.
    """
    from .sqlcipher import decrypt_sqlcipher_auto,is_probable_sqlcipher
    rows=[];root_is_file=root_path.is_file();prefs=parse_shared_pref_values(files,root_path,"douyin")
    candidates_by_app={
        "douyin":douyin_sqlcipher_key_candidates(prefs,max_candidates)+app_mmkv_binary_key_candidates(files,root_path,"douyin"),
        "kuaishou":app_mmkv_binary_key_candidates(files,root_path,"kuaishou"),
        "taobao":app_mmkv_binary_key_candidates(files,root_path,"taobao"),
    }
    if not any(candidates_by_app.values()):return rows
    tried=0
    allowed={"sqlcipher2-p4096","sqlcipher2-p1024","android-wechat-legacy-no-hmac-p4096","android-wechat-legacy-no-hmac-p1024","sqlcipher3-p4096","sqlcipher3-p1024"}
    raw_allowed={"raw-key-no-kdf-sha1-p4096","raw-key-no-kdf-sha1-p1024"}
    for path in files:
        if tried>=max_databases:break
        if path.suffix.lower() not in {".db",".sqlite",".sqlite3"}:continue
        try:relative=path.name if root_is_file else path.relative_to(root_path).as_posix()
        except Exception:continue
        lowered=relative.lower()
        app=app_for_path(relative)
        candidates=candidates_by_app.get(app) or []
        if app not in candidates_by_app or not candidates or not any(token in lowered for token in ("im.db","aweme_im","/im/","message","messagesdk","openim")):continue
        probable,meta=is_probable_sqlcipher(path)
        if not probable:continue
        tried+=1
        target_dir=output_dir/"popular_sqlcipher_recovery"
        result=None;used_formula="";used_hash=""
        for candidate,formula in candidates:
            attempt=decrypt_sqlcipher_auto(path,target_dir,passphrase=candidate,profile_filter=allowed)
            if isinstance(candidate,bytes) and len(candidate)==32 and attempt.get("status")!="decrypted":
                raw_attempt=decrypt_sqlcipher_auto(path,target_dir,raw_key_hex=candidate.hex(),profile_filter=raw_allowed)
                if raw_attempt.get("status")=="decrypted":
                    attempt=raw_attempt;formula+="-as-raw256-key"
            if attempt.get("status")=="decrypted":
                result=attempt;used_formula=formula;used_hash=hashlib.sha256(candidate if isinstance(candidate,bytes) else candidate.encode()).hexdigest();break
        row={"record_type":f"{app}_sqlcipher_key_recovery","database":relative,"identity_material_present":{key:bool(value) for key,value in prefs.items()},"candidates_tried":len(candidates),"key_formula":used_formula,"derived_key_sha256":used_hash,"manual_next_step":"Popular Chinese-app SQLCipher key recovery is authenticated by database page MAC. The secret itself is redacted; validate the application version before relying on any public key formula or MMKV key interpretation."}
        if result:
            selected=result.get("selected") or {};row.update({"status":"decrypted","profile":selected.get("profile",""),"plaintext_output_path":selected.get("output_path",""),"verified_hmac_pages":selected.get("verified_hmac_pages",0)})
            plaintext_path=Path(str(selected.get("output_path") or ""))
            if plaintext_path.exists():
                try:
                    projected=parse_popular_app_database(plaintext_path,relative)
                    rows.extend(projected)
                    row["projected_rows_after_decrypt"]=len(projected)
                except Exception as exc:
                    row["projection_error_after_decrypt"]=str(exc)[:300]
        else:
            row.update({"status":"not-authenticated","error":"no bounded early-version key candidate authenticated; modern MMKV/Keystore or version-specific key material remains manual"})
        rows.append(row)
    return rows

def scan_douyin_aweme_ids(files:list[Path],root_path:Path,max_rows:int=500)->list[dict[str,Any]]:
    rows=[];root_is_file=root_path.is_file()
    for path in files:
        try:relative=path.name if root_is_file else path.relative_to(root_path).as_posix()
        except Exception:continue
        if app_for_path(relative)!="douyin":continue
        for match in re.finditer(r"(?<!\d)([1-9]\d{14,20})(?!\d)",path.stem):
            try:aweme_id=int(match.group(1))
            except ValueError:continue
            # Public reverse-engineering commonly treats Aweme snowflake IDs as a
            # 41-bit millisecond field shifted by 22. Epoch drift is version/app
            # dependent; expose this as investigative approximation, not fact.
            approx_ms=(aweme_id>>22)+1262304000000
            if 1262304000000<=approx_ms<=4102444800000:
                approx=datetime.fromtimestamp(approx_ms/1000,timezone.utc).isoformat()
            else:approx=""
            rows.append({"record_type":"douyin_aweme_id_evidence","source_file":relative,"aweme_id":str(aweme_id),"approximate_publish_time_utc":approx,"timestamp_method":"(aweme_id >> 22) + 1262304000000 approximation","confidence":"heuristic","manual_next_step":"Aweme ID snowflake projection. Epoch and bit layout vary by client/version; corroborate against cache metadata, behavior logs, URLs or server-side references before relying on the approximate publish time."})
            break
        if len(rows)>=max_rows:break
    return rows[:max_rows]
