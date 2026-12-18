"""iOS .ips crash/exception diagnostic report parser."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime
from pathlib import Path
from typing import Any


def ios_time(value:Any)->str:
    if not isinstance(value,str):return ""
    for fmt in ("%Y-%m-%d %H:%M:%S.%f %z","%Y-%m-%d %H:%M:%S %z"):
        try:return datetime.strptime(value,fmt).isoformat()
        except ValueError:pass
    return ""


def frame_text(frame:dict[str,Any],images:list[dict[str,Any]])->str:
    index=frame.get("imageIndex")
    image=""
    if isinstance(index,int) and 0<=index<len(images):image=str(images[index].get("name") or images[index].get("path") or "")
    symbol=str(frame.get("symbol") or "")
    offset=frame.get("symbolLocation",frame.get("imageOffset",""))
    return " ".join(part for part in (image,symbol,f"+{offset}" if offset!="" else "") if part)


def parse_ios_ips_file(path:Path,source:str,max_frames:int=500)->list[dict[str,Any]]:
    try:text=path.read_text(encoding="utf-8",errors="replace")
    except OSError:return []
    first,sep,rest=text.partition("\n")
    if not sep:return []
    try:
        header=json.loads(first);payload=json.loads(rest)
    except Exception:return []
    if not isinstance(header,dict) or not isinstance(payload,dict) or "threads" not in payload:return []
    sha=hashlib.sha256(text.encode()).hexdigest()
    osver=payload.get("osVersion") or {}
    rows=[{"record_type":"ios_crash_report_summary","source_file":source,"sha256":sha,"app_name":header.get("app_name") or payload.get("procName") or "","bundle_id":header.get("bundleID") or (payload.get("bundleInfo") or {}).get("CFBundleIdentifier",""),"app_version":header.get("app_version",""),"build_version":header.get("build_version",""),"incident_id":header.get("incident_id") or payload.get("incident",""),"bug_type":header.get("bug_type") or payload.get("bug_type",""),"timestamp_utc":ios_time(header.get("timestamp")),"capture_time_utc":ios_time(payload.get("captureTime")),"os_train":osver.get("train") or header.get("os_version",""),"os_build":osver.get("build",""),"model_code":payload.get("modelCode",""),"proc_role":payload.get("procRole",""),"pid":payload.get("pid",""),"parent_proc":payload.get("parentProc",""),"was_unlocked_since_boot":payload.get("wasUnlockedSinceBoot",""),"is_locked":payload.get("isLocked",""),"roots_installed":header.get("roots_installed",payload.get("roots_installed","")),"thread_count":len(payload.get("threads") or []),"used_image_count":len(payload.get("usedImages") or []),"manual_next_step":"Authenticated structured iOS .ips JSON report. Frame symbols, termination namespace/reasons and locked/unlocked state are projections of the report; use original incident ID and raw .ips for legal reproducibility."}]
    exception=payload.get("exception") or {}
    if exception:
        rows.append({"record_type":"ios_crash_exception","source_file":source,"exception_type":exception.get("type",""),"signal":exception.get("signal",""),"codes":exception.get("codes",""),"subtype":exception.get("subtype",""),"message":exception.get("message",""),"manual_next_step":"iOS exception metadata. Raw codes are preserved because exact exception interpretation depends on platform/bug type."})
    termination=payload.get("termination") or {}
    for index,reason in enumerate((termination.get("reasons") or [])[:20]):
        rows.append({"record_type":"ios_crash_termination_reason","source_file":source,"reason_index":index,"namespace":termination.get("namespace",""),"code":termination.get("code",""),"flags":termination.get("flags",""),"reason":str(reason)[:2000],"manual_next_step":"Termination reason text exported verbatim. Watchdog/FRONTBOARD reason can explain hangs but must be corroborated with threads and device logs."})
    images=payload.get("usedImages") or []
    for index,image in enumerate(images[:150]):
        rows.append({"record_type":"ios_crash_binary_image","source_file":source,"image_index":index,"name":image.get("name",""),"path":image.get("path",""),"uuid":image.get("uuid",""),"arch":image.get("arch",""),"base":image.get("base",""),"size":image.get("size",""),"manual_next_step":"Binary image load-map row. UUID/base/size enable offline symbolication and version attribution."})
    frame_count=0;faulting=payload.get("faultingThread")
    for thread_index,thread in enumerate((payload.get("threads") or [])[:100]):
        frames=thread.get("frames") or []
        rows.append({"record_type":"ios_crash_thread","source_file":source,"thread_index":thread_index,"thread_id":thread.get("id",""),"triggered":bool(thread.get("triggered")) or thread_index==faulting,"frame_count":len(frames),"queue":thread.get("queue",""),"name":thread.get("name",""),"manual_next_step":"Thread metadata. Triggered/faulting thread is report-supplied; frames are exported separately with image/symbol mappings."})
        for frame_index,frame in enumerate(frames):
            if frame_count>=max_frames:break
            if isinstance(frame,dict):
                rows.append({"record_type":"ios_crash_frame","source_file":source,"thread_index":thread_index,"frame_index":frame_index,"image_index":frame.get("imageIndex",""),"symbol":frame.get("symbol",""),"symbol_location":frame.get("symbolLocation",""),"image_offset":frame.get("imageOffset",""),"frame_text":frame_text(frame,images),"manual_next_step":"Crash frame projected with original indexes. Correlate imageIndex to ios_crash_binary_image rows before interpreting symbols or offsets."})
                frame_count+=1
        if frame_count>=max_frames:break
    return rows


def scan_ios_diagnostic_files(files:list[Path],root_path:Path,max_files:int=100)->list[dict[str,Any]]:
    rows=[];root_is_file=root_path.is_file();count=0
    for path in files:
        if count>=max_files:break
        if path.suffix.lower()!=".ips":continue
        try:relative=path.name if root_is_file else path.relative_to(root_path).as_posix()
        except Exception:relative=str(path)
        parsed=parse_ios_ips_file(path,relative)
        if parsed:
            count+=1;rows.extend(parsed)
    return rows
