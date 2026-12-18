"""Android bugreport/dumpstate targeted evidence projection."""
from __future__ import annotations

import hashlib
import re
import zipfile
from datetime import datetime,timezone
from pathlib import Path
from typing import Any

SECTION_RE=re.compile(r"^DUMP OF SERVICE ([A-Za-z0-9_.-]+):",re.M)


def epoch_ms_time(value:str)->str:
    try:number=int(value)
    except Exception:return ""
    if 946684800000<=number<=4102444800000:return datetime.fromtimestamp(number/1000,timezone.utc).isoformat()
    return ""


def service_sections(text:str)->dict[str,str]:
    matches=list(SECTION_RE.finditer(text));output={}
    for index,match in enumerate(matches):
        end=matches[index+1].start() if index+1<len(matches) else min(len(text),match.start()+2_000_000)
        output[match.group(1)]=text[match.end():end]
    return output


def parse_android_bugreport(path:Path,source:str,output_dir:Path,max_rows:int=10000)->list[dict[str,Any]]:
    try:
        if path.stat().st_size>200*1024*1024:return []
        text=path.read_text(encoding="utf-8",errors="replace")
    except OSError:return []
    if "DUMP OF SERVICE " not in text and "== dumpstate:" not in text[:5000]:return []
    sha=hashlib.sha256(text.encode()).hexdigest();sections=service_sections(text)
    def prop(name:str)->str:
        match=re.search(r"^\["+re.escape(name)+r"\]:\s*\[([^\]]*)\]",text,re.M)
        return match.group(1) if match else ""
    build=re.search(r"^Build fingerprint:\s*'([^']+)'",text,re.M)
    dumpdate=re.search(r"^== dumpstate:\s*([^\n]+)",text,re.M)
    rows=[{"record_type":"android_bugreport_summary","source_file":source,"sha256":sha,"dumpstate_time":dumpdate.group(1).strip() if dumpdate else "","build_fingerprint":build.group(1) if build else "","android_sdk_version":(re.search(r"^Android SDK version:\s*(\d+)",text,re.M) or [None,""])[1],"device_serial":prop("ro.boot.serialno") or (re.search(r"androidboot\.serialno=([^\s]+)",text).group(1) if re.search(r"androidboot\.serialno=([^\s]+)",text) else ""),"locale":prop("persist.sys.locale"),"timezone":prop("persist.sys.timezone"),"boot_reason":prop("ro.boot.bootreason"),"service_count":len(sections),"service_names":sorted(sections)[:200],"manual_next_step":"Android bugreport/dumpstate summary. Controlled section excerpts preserve exact text; targeted rows are projections requiring validation against the excerpt because dump formats vary by Android version/OEM."}]
    export_root=output_dir/"android_bugreport_sections";exported={}
    interesting={"account","content","backup","user","battery","batterystats","power","deviceidle","procstats","meminfo","package","usagestats","appops","location","media.camera","audio","media_session","sensorservice","accessibility","input_method","display","window","settings"}
    for name,content in sections.items():
        if name not in interesting:continue
        export_root.mkdir(parents=True,exist_ok=True)
        target=export_root/(re.sub(r"[^A-Za-z0-9_.-]+","_",source)[-80:]+"."+name+".txt")
        target.write_text(content[:500_000],encoding="utf-8")
        exported[name]=str(target)
    rows[0]["section_exports"]=exported

    account=sections.get("account","")
    for match in re.finditer(r"Account \{name=([^,]+), type=([^}]+)\}",account):
        rows.append({"record_type":"android_bugreport_account","source_file":source,"account_name":match.group(1),"account_type":match.group(2),"section_export":exported.get("account",""),"manual_next_step":"Account row copied from dumpsys account structure. Correlate user context in nearby section export before attribution."})
    for match in re.finditer(r"^\s*-?\d+,(action_[^,]+),((?:19|20)\d\d-\d\d-\d\d \d\d:\d\d:\d\d),(\d+),([^,\n]+),([^\n]+)$",account,re.M):
        rows.append({"record_type":"android_bugreport_account_history","source_file":source,"action":match.group(1),"timestamp_local":match.group(2),"uid":int(match.group(3)),"table":match.group(4),"history_key":match.group(5),"section_export":exported.get("account",""),"manual_next_step":"Account lifecycle event. Timestamp is device-local bugreport text, not normalized UTC; correlate timezone in summary."})
        if len(rows)>=max_rows:return rows

    usersec=sections.get("user","")
    for match in re.finditer(r"UserInfo\{(\d+):([^:}]+):([^}]+)\}[^\n]*\n((?:\s{4}[^\n]*\n){0,12})",usersec):
        details=match.group(4)
        state=(re.search(r"State:\s*([^\n]+)",details) or [None,""])[1].strip()
        flags=(re.search(r"Flags:\s*([^\n]+)",details) or [None,""])[1].strip()
        rows.append({"record_type":"android_bugreport_user","source_file":source,"user_id":match.group(1),"user_name":match.group(2),"user_flags_hex":match.group(3),"state":state,"flags":flags,"section_export":exported.get("user",""),"manual_next_step":"UserInfo row with nearby state/flags. RUNNING_LOCKED private/work profiles indicate data may exist but remain class-key protected."})

    backup=sections.get("backup","")
    destination=re.search(r"destination:\s*([^\n]+)",backup)
    if destination:rows.append({"record_type":"android_bugreport_backup_transport","source_file":source,"destination":destination.group(1).strip(),"section_export":exported.get("backup",""),"manual_next_step":"Configured backup transport destination; verify account context in account section before treating as cloud account evidence."})
    for match in re.finditer(r"^\s*(\d{12,15})\s*:\s*([^\s]+)\s*$",backup,re.M):
        rows.append({"record_type":"android_bugreport_backup_queue","source_file":source,"package":match.group(2),"scheduled_time_utc":epoch_ms_time(match.group(1)),"epoch_ms":int(match.group(1)),"section_export":exported.get("backup",""),"manual_next_step":"Backup queue package/timestamp projection. Validate epoch meaning in exact section text because Android dump formats differ."})

    battery=sections.get("battery","")
    battery_state={}
    for key in ("status","health","level","scale","voltage","temperature","technology"):
        match=re.search(r"^\s*"+key+r":\s*([^\n]+)",battery,re.M)
        if match:battery_state[key]=match.group(1).strip()
    if battery_state:rows.append({"record_type":"android_bugreport_battery_state","source_file":source,**battery_state,"section_export":exported.get("battery",""),"manual_next_step":"Battery service key/value projection. Temperature is usually tenths of degrees Celsius but OEM-specific formatting must be checked in source excerpt."})

    packagesec=sections.get("package","")
    for match in re.finditer(r"^\s*Package \[([^\]]+)\][^\n]*\n((?:\s{4}[^\n]*\n){0,30})",packagesec,re.M):
        details=match.group(2)
        def detail_time(name:str)->str:
            found=re.search(name+r"=((?:19|20)\d\d-\d\d-\d\d [^\s]+)",details)
            return found.group(1) if found else ""
        version=(re.search(r"versionName=([^\s]+)",details) or [None,""])[1]
        installer=(re.search(r"installerPackageName=([^\s]+)",details) or [None,""])[1]
        rows.append({"record_type":"android_bugreport_installed_package","source_file":source,"package":match.group(1),"version_name":version,"installer":installer,"first_install_local":detail_time("firstInstallTime"),"last_update_local":detail_time("lastUpdateTime"),"section_export":exported.get("package",""),"manual_next_step":"PackageManager package block projection. Install/update values are device-local text from dumpsys package; verify hidden/system flags in the preserved package section before attribution."})
        if len(rows)>=max_rows:return rows

    location=sections.get("location","")
    for match in re.finditer(r"(?:last location=)?Location\[[^\]\n]+\]",location):
        text_value=match.group(0)
        coords=re.search(r"Location\[[^\s]+\s+(-?\d+(?:\.\d+)?),(-?\d+(?:\.\d+)?)",text_value)
        rows.append({"record_type":"android_bugreport_location_state","source_file":source,"location_text":text_value[:1000],"latitude":coords.group(1) if coords else "","longitude":coords.group(2) if coords else "","section_export":exported.get("location",""),"manual_next_step":"Location provider state copied verbatim. Elapsed-time fields are relative timestamps; correlate event log and device boot time before converting to wall time."})
    for match in re.finditer(r"^\s*(\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?):\s*([^\n]*(?:registration|delivered location|provider [^\n]*enabled)[^\n]*)$",location,re.M):
        rows.append({"record_type":"android_bugreport_location_event","source_file":source,"timestamp_local":match.group(1),"event_text":match.group(2).strip()[:1000],"section_export":exported.get("location",""),"manual_next_step":"Location event-log line exported nearly verbatim. Month/day lacks year in many dumps; infer year from dumpstate header only with caution."})
        if len(rows)>=max_rows:return rows

    camera=sections.get("media.camera","")
    for match in re.finditer(r"^\s*(\d\d-\d\d \d\d:\d\d:\d\d)\s*:\s*((?:CONNECT|DISCONNECT|USER_SWITCH|ADD|Device State)[^\n]*)$",camera,re.M):
        package_match=re.search(r"package\s+([^\s]+)",match.group(2))
        rows.append({"record_type":"android_bugreport_camera_event","source_file":source,"timestamp_local":match.group(1),"event_text":match.group(2).strip()[:1000],"package":package_match.group(1) if package_match else "","section_export":exported.get("media.camera",""),"manual_next_step":"Camera service event exported verbatim. CONNECT/DISCONNECT proves camera client activity but not photo content; correlate app/media database timestamps."})
        if len(rows)>=max_rows:return rows

    audio=sections.get("audio","")
    for match in re.finditer(r"^\s*((?:\d\d-\d\d|(?:19|20)\d\d-\d\d-\d\d)\s+\d\d:\d\d:\d\d[:.]\d+)[:,]?\s*([^\n]*(?:requestAudioFocus|abandonAudioFocus|new player|player piid|rec start|adjustSuggestedStreamVolume)[^\n]*)$",audio,re.M):
        rows.append({"record_type":"android_bugreport_audio_event","source_file":source,"timestamp_local":match.group(1).strip(),"event_text":match.group(2).strip()[:1000],"section_export":exported.get("audio",""),"manual_next_step":"Audio focus/playback/recording event exported verbatim. Recording source lines require surrounding uid/package interpretation and do not themselves prove capture content."})
        if len(rows)>=max_rows:return rows

    media_session=sections.get("media_session","")
    player=re.search(r"Example player|active=true",media_session)
    if player:
        package=(re.search(r"package=([^\s]+)",media_session) or [None,""])[1]
        state=(re.search(r"state=PlaybackState \{([^}]+)\}",media_session) or [None,""])[1]
        metadata=(re.search(r"metadata: ([^\n]+)",media_session) or [None,""])[1]
        rows.append({"record_type":"android_bugreport_media_session","source_file":source,"package":package,"playback_state":state,"metadata_text":metadata[:1000],"section_export":exported.get("media_session",""),"manual_next_step":"Media session projection is indicative only; inspect exact section for owner uid/pid, active flag, playback state and metadata before attribution."})

    sensors=sections.get("sensorservice","")
    for match in re.finditer(r"^\s*(\d\d:\d\d:\d\d)\s+([+-])\s+(0x[0-9a-fA-F]+)\s+pid\s*=\s*(\d+)\s+uid\s*=\s*(\d+)[^\n]*(?:package=([^\s]+)|\(([^,)]+)[^)]*,\s*([^)]+)\))",sensors,re.M):
        rows.append({"record_type":"android_bugreport_sensor_registration","source_file":source,"time_local":match.group(1),"operation":"register" if match.group(2)=="+" else "unregister","sensor_handle":match.group(3),"pid":int(match.group(4)),"uid":int(match.group(5)),"package":match.group(6) or match.group(8) or "","sensor":match.group(7) or "","raw_line":match.group(0).strip()[:1000],"section_export":exported.get("sensorservice",""),"manual_next_step":"Sensor registration line. Clock-only values are not full dates; inspect surrounding dump and sensor name/package mapping before inferring usage duration."})
        if len(rows)>=max_rows:return rows

    accessibility=sections.get("accessibility","")
    enabled_match=re.search(r"Enabled services:\{\{([^}]*)\}\}",accessibility)
    installed=re.findall(r"^\s*\d+\s*:\s*([^\s]+)(?:\s+\(([^)]+)\))?",accessibility,re.M)
    if enabled_match or installed:
        rows.append({"record_type":"android_bugreport_accessibility_services","source_file":source,"enabled_services":[item.strip() for item in (enabled_match.group(1).split(",") if enabled_match else []) if item.strip()],"installed_services":[service[0] for service in installed[:50]],"section_export":exported.get("accessibility",""),"manual_next_step":"Accessibility service inventory. Enabled accessibility services can observe UI/content and are high-value anti-fraud/spyware evidence, but presence alone is not malicious proof."})

    input_method=sections.get("input_method","")
    selected=(re.search(r"mSelectedMethodId=([^\s]+)",input_method) or re.search(r"mCurMethodId=([^\s]+)",input_method) or [None,""])[1]
    methods=[]
    for method in re.finditer(r"mId=([^\s]+).*?packageName=([^\s]+)",input_method,re.S):
        methods.append({"id":method.group(1),"package":method.group(2)})
        if len(methods)>=20:break
    if selected or methods:
        rows.append({"record_type":"android_bugreport_input_methods","source_file":source,"selected_method":selected,"installed_methods":methods,"section_export":exported.get("input_method",""),"manual_next_step":"Input method inventory. Custom keyboards can observe typed content; correlate enabled/selected state and package installation evidence before treating one as suspicious."})
    for match in re.finditer(r"time=((?:19|20)\d\d-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?)[^\n]*\n(?:[^\n]*\n){0,3}?\s*targetWin=[^\[]*\[([^\]]+)\]",input_method):
        rows.append({"record_type":"android_bugreport_input_focus_event","source_file":source,"timestamp_local":match.group(1),"target_window":match.group(2),"section_export":exported.get("input_method",""),"manual_next_step":"Input focus event reconstructed from multi-line StartInput block. The target window is a UI-focus hint, not proof of typed content."})
        if len(rows)>=max_rows:return rows

    window=sections.get("window","")
    focus=(re.search(r"mCurrentFocus=Window\{[^}]*\s+u\d+\s+([^}]+)\}",window) or [None,""])[1]
    app=(re.search(r"mFocusedApp=ActivityRecord\{[^}]*\s+u\d+\s+([^\s}]+)",window) or [None,""])[1]
    if focus or app:
        rows.append({"record_type":"android_bugreport_window_focus","source_file":source,"current_focus_window":focus,"focused_app":app,"section_export":exported.get("window",""),"manual_next_step":"Window focus state at bugreport capture time. It is a single-point state, not a historical screen-time record."})
    display=sections.get("display","")
    for match in re.finditer(r"^\s*(\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?)\s+-\s+BrightnessEvent:[^\n]*(displayState=([A-Z]+)[^\n]*)$",display,re.M):
        rows.append({"record_type":"android_bugreport_display_event","source_file":source,"timestamp_local":match.group(1),"display_state":match.group(3),"event_text":match.group(2).strip()[:1000],"section_export":exported.get("display",""),"manual_next_step":"Display brightness/state event exported verbatim. Screen OFF/ON is useful device-use evidence but month/day lacks year in some dumps."})
        if len(rows)>=max_rows:return rows

    batterystats=sections.get("batterystats","")
    dump_year=""
    if dumpdate:
        year_match=re.search(r"\b((?:19|20)\d\d)-",dumpdate.group(1))
        dump_year=year_match.group(1) if year_match else ""
    for match in re.finditer(r"^\s*(\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?)\s+([^\n]{0,500}(?:\+top|-top|\+job|-job|wake_lock|SHUTDOWN|START|RESET:TIME)[^\n]{0,500})$",batterystats,re.M):
        line=match.group(0).strip();local=(dump_year+"-"+match.group(1)).replace(" ","T") if dump_year else match.group(1)
        package_match=re.search(r"[+-](?:top|job)=[^:\s]+:\"([^\"]+)\"",line)
        rows.append({"record_type":"android_bugreport_battery_history_event","source_file":source,"timestamp_local":local,"event_line":line[:1200],"package":package_match.group(1) if package_match else "","section_export":exported.get("batterystats",""),"manual_next_step":"BatteryStats history event exported nearly verbatim. Year is inferred from the dumpstate header and time remains device-local; use nearby RESET/TIME records for clock reconstruction."})
        if len(rows)>=max_rows:return rows
    current_daily=""
    for line in batterystats.splitlines():
        daily_match=re.search(r"Daily from ([^\n]+):",line)
        if daily_match:current_daily=daily_match.group(1).strip()
        package_match=re.search(r"^\s*(Update|Uninstall)\s+([^\s]+)(?:\s+vers=([^\s]+))?",line)
        if package_match:
            rows.append({"record_type":"android_bugreport_package_change","source_file":source,"operation":package_match.group(1),"package":package_match.group(2),"version":package_match.group(3) or "","daily_range":current_daily,"section_export":exported.get("batterystats",""),"manual_next_step":"Package change found in BatteryStats daily stats. The daily range is contextual rather than an exact install/uninstall timestamp; inspect surrounding exported lines."})
    for match in re.finditer(r"^\s*(?:Kernel Wake lock|Wake lock)\s+([^:\n]+):\s*([^\n]+)$",batterystats,re.M):
        rows.append({"record_type":"android_bugreport_wake_lock","source_file":source,"wake_lock":match.group(1).strip(),"usage_text":match.group(2).strip()[:500],"section_export":exported.get("batterystats",""),"manual_next_step":"Aggregated wake-lock usage row. These are power/behavior hints, not exact event times; correlate battery history and per-UID blocks."})
        if len(rows)>=max_rows:return rows

    content=sections.get("content","")
    for match in re.finditer(r"^\s*#\s*\d+\s*:\s*((?:19|20)\d\d-\d\d-\d\d \d\d:\d\d:\d\d)\s+([^\n]{1,500})$",content,re.M):
        rows.append({"record_type":"android_bugreport_sync_history","source_file":source,"timestamp_local":match.group(1),"sync_line":match.group(0).strip()[:1000],"section_export":exported.get("content",""),"manual_next_step":"Sync history line exported nearly verbatim. Device-local time and account/application attribution must be manually interpreted in surrounding section context."})
        if len(rows)>=max_rows:break
    boot_history=re.search(r"^\[persist\.sys\.boot\.reason\.history\]:\s*\[([^\n]*(?:\n(?!\[)[^\n]*){0,20})",text,re.M)
    if boot_history:
        continuation=boot_history.group(1)
        entries=[]
        first=continuation.splitlines()[0].rstrip("]")
        if first.strip():entries.append(first.strip())
        entries.extend(line.strip().rstrip("]") for line in continuation.splitlines()[1:] if line.strip().rstrip("]"))
        for position,entry in enumerate(entries[:100]):
            parts=[part.strip() for part in entry.split(",")]
            epoch=parts[-1] if len(parts)>1 and parts[-1].isdigit() else ""
            words=parts[:-1] if epoch else parts
            timestamp=""
            if epoch:
                try:
                    number=int(epoch)
                    if 946684800<=number<=4102444800:timestamp=datetime.fromtimestamp(number,timezone.utc).isoformat()
                except Exception:pass
            rows.append({"record_type":"android_bugreport_boot_reason","source_file":source,"position":position,"entry":entry[:300],"reason":words[0] if words else "","sub_reason":",".join(words[1:]) if len(words)>1 else "","epoch_seconds":epoch,"timestamp_utc":timestamp,"manual_next_step":"Boot reason history entry. The trailing integer is interpreted as epoch seconds when plausible; platform reason strings are preserved undecoded and do not explain why a reboot occurred."})

    settings=sections.get("settings","")
    settings=sections.get("settings","")
    namespace="";settings_user="";history_key=""
    table_names={"GLOBAL SETTINGS":"global","SECURE SETTINGS":"secure","SYSTEM SETTINGS":"system","CONFIG SETTINGS":"config"}
    for line_number,line in enumerate(settings.splitlines(),1):
        if len(rows)>=max_rows:break
        body=line.strip()
        head,paren,tail=body.partition(" (user ")
        if paren and head in table_names and tail.endswith(")"):
            namespace=table_names[head];settings_user=tail[:-1];history_key="";continue
        if body.startswith("History (") and body.endswith(")"):
            history_key=body[len("History ("):-1];continue
        if not body.startswith("time:") or not history_key or namespace=="config":continue
        marks=[("mode"," mode:"),("old"," oldValue:"),("new"," newValue:"),("package"," package:"),("caller"," caller:")]
        positions=sorted((body.find(token),name,token) for name,token in marks if body.find(token)>=0)
        found={"time":body[len("time:"):positions[0][0]].strip() if positions else body[len("time:"):].strip()}
        for number,(index,name,token) in enumerate(positions):
            stop=positions[number+1][0] if number+1<len(positions) else len(body)
            found[name]=body[index+len(token):stop]
        rows.append({"record_type":"android_bugreport_setting_change","source_file":source,"source_line":line_number,"user":settings_user,"namespace":namespace,"setting_name":history_key,"time_as_printed":found.get("time",""),"mode":found.get("mode",""),"old_value":found.get("old","")[:400],"new_value":found.get("new","")[:400],"package":found.get("package",""),"caller":found.get("caller","")[:200],"section_export":exported.get("settings",""),"manual_next_step":"SettingsProvider change-history row. Month/day often lacks a year and values are provider-retained limited history; validate against the exact section export before inferring user action."})

    # UsageStats "Last 24 hour events" appears both in the usagestats service
    # UsageStats "Last 24 hour events" appears both in the usagestats service
    # dump and in CHECKIN USAGESTATS on some devices. Parse the physical stream
    # rather than only service sections so both variants are preserved.
    usage_user="";in_usage=False;usage_section=""
    for line_number,line in enumerate(text.splitlines(),1):
        if len(rows)>=max_rows:break
        body=line.strip()
        if "DUMP OF SERVICE usagestats:" in line:
            usage_section="DUMP OF SERVICE usagestats";usage_user="";in_usage=False;continue
        if "CHECKIN USAGESTATS" in line:
            usage_section="CHECKIN USAGESTATS";usage_user="";in_usage=False;continue
        if usage_section and line.startswith("------ ") and "CHECKIN USAGESTATS" not in line:
            usage_section="";in_usage=False
        if usage_section=="DUMP OF SERVICE usagestats" and line.startswith("DUMP OF SERVICE ") and "usagestats" not in line:
            usage_section="";in_usage=False
        if not usage_section or not body:continue
        indent=len(line)-len(line.lstrip(" "))
        if indent==0 and body.startswith("user="):
            usage_user=body.split()[0][5:];in_usage=False;continue
        if body.startswith("Last 24 hour events"):
            in_usage=True;continue
        if indent<=2 and in_usage and not body.startswith(("package=","timeRange=","beginTime=","time=")):
            in_usage=False;continue
        if not in_usage or not body.startswith("time="):continue
        values={}
        for kv in re.finditer(r"([A-Za-z0-9_.-]+)=(\"[^\"]*\"|\S+)",body):
            values[kv.group(1)]=kv.group(2).strip('\"')
        time_text=values.get("time","")
        utc=epoch_ms_time(time_text) if time_text.isdigit() else ""
        extras=" ".join(f"{key}={value}" for key,value in values.items() if key not in {"time","type","package","class","flags"})[:400]
        rows.append({"record_type":"android_bugreport_usage_event","source_file":source,"source_section":usage_section,"source_line":line_number,"user":usage_user,"time_as_printed":time_text,"timestamp_utc":utc,"event_type":values.get("type",""),"package":values.get("package",""),"class_name":values.get("class",""),"flags":values.get("flags",""),"extras":extras,"section_export":exported.get("usagestats",""),"manual_next_step":"UsageStats event line. Epoch milliseconds are UTC when printed as epoch; wall-clock variants remain unconverted because device timezone interpretation requires whole-report context. The Last-24-hour list is incomplete device-retained history, not proof of user intent."})

    return rows[:max_rows]


def scan_android_bugreport_zip(path:Path,relative:str,output_dir:Path,max_entries:int=10)->list[dict[str,Any]]:
    rows=[]
    try:
        archive=zipfile.ZipFile(path)
    except Exception:return rows
    extract_root=output_dir/"android_bugreport_zip_entries"/(re.sub(r"[^A-Za-z0-9_.-]+","_",relative)[-100:] or "bugreport")
    parsed_count=0
    with archive:
        for info in archive.infolist():
            if parsed_count>=max_entries:break
            if info.is_dir() or info.file_size>200*1024*1024:continue
            name=Path(info.filename).name
            if not name.lower().endswith((".txt",".log")) or not any(token in info.filename.lower() for token in ("bugreport","dumpstate","dumpsys")):continue
            safe=re.sub(r"[^A-Za-z0-9_.-]+","_",info.filename)[-140:]
            target=extract_root/safe
            target.parent.mkdir(parents=True,exist_ok=True)
            try:target.write_bytes(archive.read(info))
            except Exception:continue
            parsed=parse_android_bugreport(target,relative+"::"+info.filename,output_dir)
            if parsed:
                parsed_count+=1;rows.extend(parsed)
    return rows


def scan_android_bugreports(files:list[Path],root_path:Path,output_dir:Path,max_files:int=20)->list[dict[str,Any]]:
    rows=[];count=0;root_is_file=root_path.is_file()
    for path in files:
        if count>=max_files:break
        try:relative=path.name if root_is_file else path.relative_to(root_path).as_posix()
        except Exception:relative=str(path)
        lowered=(relative+" "+str(path)).lower()
        parsed=[]
        if path.suffix.lower()==".zip" and "bugreport" in lowered:
            parsed=scan_android_bugreport_zip(path,relative,output_dir)
        elif path.suffix.lower() in {".txt",".log",""} and any(token in lowered for token in ("bugreport","dumpstate","dumpsys")):
            parsed=parse_android_bugreport(path,relative,output_dir)
        if parsed:count+=1;rows.extend(parsed)
    return rows
