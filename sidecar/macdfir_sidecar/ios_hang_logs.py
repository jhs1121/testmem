"""iOS spindump/HangTracer diagnostic text projection."""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any


def scan_ios_hang_logs(files:list[Path],root_path:Path,output_dir:Path,max_rows:int=1000)->list[dict[str,Any]]:
    rows=[];root_is_file=root_path.is_file();export_root=output_dir/"ios_hang_logs"
    for path in files:
        if path.suffix.lower() not in {".txt",".log"}:continue
        lowered=path.name.lower()
        if not any(token in lowered for token in ("spindump","hangtracer","hang_tracer","hang")):continue
        try:
            relative=path.name if root_is_file else path.relative_to(root_path).as_posix();text=path.read_text(encoding="utf-8",errors="replace")
        except OSError:continue
        if "Hang detected:" not in text and "Process:" not in text[:10000]:continue
        sha=hashlib.sha256(text.encode()).hexdigest();export_root.mkdir(parents=True,exist_ok=True)
        target=export_root/(sha[:16]+"_"+re.sub(r"[^A-Za-z0-9_.-]+","_",relative)[-120:])
        if not target.exists():target.write_text(text,encoding="utf-8")
        if "Hang detected:" in text:
            count=0
            for line in text.splitlines():
                match=re.search(r"^((?:19|20)\d\d-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?)\s+\S+\s+([^\[]+)\[(\d+):([^\]]+)\].*Hang detected:\s*([0-9.]+)s",line)
                if not match:continue
                rows.append({"record_type":"ios_hangtracer_event","source_file":relative,"timestamp_local":match.group(1),"process":match.group(2).strip(),"pid":int(match.group(3)),"thread_hex":match.group(4),"hang_seconds":float(match.group(5)),"raw_line":line[:1500],"controlled_source_export":str(target),"manual_next_step":"HangTracer event exported verbatim. Timestamp is device-local log text; sustained repeated hangs across process IDs should be correlated with spindump/.ips watchdog evidence."})
                count+=1
                if len(rows)>=max_rows:return rows
            if count:
                rows.insert(0,{"record_type":"ios_hangtracer_summary","source_file":relative,"sha256":sha,"hang_event_count":count,"controlled_source_export":str(target),"manual_next_step":"HangTracer summary. Controlled export preserves the complete filtered/original text supplied in evidence; event count reflects lines matching the parser, not necessarily all hangs."})
        if "Process:" in text[:10000]:
            fields={}
            for key in ("Date/Time","End time","OS Version","Duration","Hardware model","Process","Path","Identifier","Version","Parent","Footprint","Time Since Fork","CPU Time","Num threads"):
                match=re.search(r"^"+re.escape(key)+r":\s*([^\n]+)",text,re.M)
                if match:fields[key]=match.group(1).strip()
            rows.append({"record_type":"ios_spindump_summary","source_file":relative,"sha256":sha,"datetime_local":fields.get("Date/Time",""),"os_version":fields.get("OS Version",""),"process":fields.get("Process",""),"identifier":fields.get("Identifier",""),"version":fields.get("Version",""),"path":fields.get("Path",""),"footprint":fields.get("Footprint",""),"cpu_time":fields.get("CPU Time",""),"thread_count":fields.get("Num threads",""),"controlled_source_export":str(target),"manual_next_step":"spindump process summary. Thread stacks are preserved in controlled export; interpret unsymbolicated ??? frames only after matching binary UUIDs/architecture."})
            for match in re.finditer(r"^\s{2}Thread\s+(0x[0-9a-f]+)\s+([^\n]{1,300})$",text,re.M):
                rows.append({"record_type":"ios_spindump_thread","source_file":relative,"thread_hex":match.group(1),"thread_header":match.group(0).strip()[:1000],"controlled_source_export":str(target),"manual_next_step":"spindump thread header. Open controlled export around this thread for the exact sampled stack; sample counts are relative evidence, not wall-clock timestamps."})
                if len(rows)>=max_rows:return rows
    return rows[:max_rows]
