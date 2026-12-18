from __future__ import annotations

import hashlib
import json
import re
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

VENDOR = Path(__file__).resolve().parents[1] / "vendor" / "biome"
if str(VENDOR) not in sys.path:
    sys.path.insert(0, str(VENDOR))

try:
    from scripts import blackboxprotobuf  # type: ignore
    from scripts.ccl_segb.ccl_segb import read_segb_file  # type: ignore
    from scripts.ccl_segb.ccl_segb_common import EntryState  # type: ignore
except Exception:
    blackboxprotobuf = None
    read_segb_file = None
    EntryState = None

APPLE_EPOCH = 978307200


def iso_time(value: Any) -> str:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.isoformat()
    return ""


def cocoa_iso(value: Any) -> str:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return ""
    try:
        number=float(value)
        # Inferred protobuf fixed64 fields arrive as integers even when the DKEvent
        # schema means double. Reinterpret very large integer bit patterns as doubles.
        if isinstance(value,int) and value>10_000_000_000:
            number=struct.unpack("<d",struct.pack("<Q",value & 0xFFFFFFFFFFFFFFFF))[0]
        if not 0 <= number <= 1_500_000_000:
            return ""
        return datetime.fromtimestamp(APPLE_EPOCH + number, tz=timezone.utc).isoformat()
    except Exception:
        return ""


def scalar(value: Any) -> Any:
    if isinstance(value, bytes):
        try:
            return value.decode("utf-8", "backslashreplace")
        except Exception:
            return {"bytes_length": len(value), "hex_preview": value[:80].hex()}
    if isinstance(value, datetime):
        return iso_time(value)
    return value


def flatten(value: Any, prefix: str = "", output: dict[str, Any] | None = None, max_items: int = 160) -> dict[str, Any]:
    if output is None:
        output = {}
    if len(output) >= max_items:
        return output
    if isinstance(value, dict):
        for key, item in value.items():
            flatten(item, f"{prefix}.{key}" if prefix else str(key), output, max_items)
    elif isinstance(value, list):
        for index, item in enumerate(value[:50]):
            flatten(item, f"{prefix}[{index}]", output, max_items)
    else:
        output[prefix] = scalar(value)
    return output


def recursive_strings(value: Any) -> list[str]:
    found=[]
    if isinstance(value,dict):
        for item in value.values():found.extend(recursive_strings(item))
    elif isinstance(value,list):
        for item in value:found.extend(recursive_strings(item))
    elif isinstance(value,bytes):
        try:found.append(value.decode("utf-8","replace"))
        except Exception:pass
    elif isinstance(value,str):
        found.append(value)
    return found


def stream_name(relative: str) -> str:
    parts=[part for part in relative.replace("\\","/").split("/") if part]
    for marker in ("streams","Biome","biome"):
        if marker in parts:
            index=parts.index(marker)
            if index+2 < len(parts):
                return parts[index+2]
            if index+1 < len(parts):
                return parts[index+1]
    return ""


def export_record_payload(data: bytes, output_dir: Path, source: str, offset: int) -> tuple[str,str]:
    digest=hashlib.sha256(data).hexdigest()
    target_dir=output_dir/"biome_record_payloads"
    target_dir.mkdir(parents=True,exist_ok=True)
    safe=re.sub(r"[^A-Za-z0-9_.-]+","_",source)[-80:]
    target=target_dir/f"{safe}_{offset:x}_{digest[:16]}.protobuf"
    if not target.exists():target.write_bytes(data)
    return str(target),digest


def scan_biome_files(files: list[Path], root_path: Path, output_dir: Path, max_files: int = 80, max_records_per_file: int = 250) -> tuple[list[dict[str,Any]],dict[str,Any]]:
    rows=[];meta={"files":0,"records":0,"errors":[]}
    if read_segb_file is None or blackboxprotobuf is None:
        return rows,{"error":"vendored biome dependencies unavailable"}
    for path in files:
        if meta["files"]>=max_files:break
        try:
            relative=path.name if root_path.is_file() else path.relative_to(root_path).as_posix()
        except Exception:relative=str(path)
        lowered=relative.lower().replace("\\","/")
        if "biome" not in lowered or "tombstone" in lowered or path.name.startswith("."):
            continue
        try:
            if path.stat().st_size>200*1024*1024:continue
            records=list(read_segb_file(path))
        except Exception:
            continue
        meta["files"]+=1
        stream=stream_name(relative)
        written=deleted=0
        for record in records[:max_records_per_file]:
            state=getattr(record,"state",None)
            state_name=getattr(state,"name",str(state)).lower()
            if state_name=="written":written+=1
            elif state_name=="deleted":deleted+=1
            payload=bytes(getattr(record,"data",b"") or b"")
            offset=int(getattr(record,"data_start_offset",0) or 0)
            decoded={};decode_error=""
            if payload and state_name=="written":
                try:
                    decoded,_typedef=blackboxprotobuf.decode_message(payload)
                except Exception as exc:
                    decode_error=str(exc)[:300]
            flat=flatten(decoded) if decoded else {}
            strings=recursive_strings(decoded)
            urls=sorted({text for text in strings if text.startswith(("http://","https://")) and len(text)<1000})[:10]
            bundle_candidates=sorted({text for text in strings if re.fullmatch(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){2,}",text or "")})[:10]
            exported=sha=""
            if payload and len(payload)<=1024*1024:
                exported,sha=export_record_payload(payload,output_dir,relative,offset)
            row={"record_type":"ios_biome_event","file":relative,"stream":stream,"state":state_name,"record_offset":offset,"record_timestamp_utc":iso_time(getattr(record,"timestamp1","")),"payload_size":len(payload),"payload_sha256":sha,"exported_payload":exported,"decoded_fields":flat,"decode_error":decode_error,"urls":urls,"bundle_id_candidates":bundle_candidates,"manual_next_step":"Biome SEGB record container parsed and protobuf payload decoded generically. Field numbers are not app semantics by themselves; use stream name, record timestamp, offset/exported payload and stream-specific research before attributing behavior. Deleted entries are residual metadata, not proof of content."}
            # Conservative field-number projections for CoreDuet DKEvent-shaped records.
            if isinstance(decoded,dict):
                row["start_date_cocoa_utc"]=cocoa_iso(decoded.get("2"))
                row["end_date_cocoa_utc"]=cocoa_iso(decoded.get("3"))
                identifier=decoded.get("5")
                row["identifier"]=scalar(identifier) if isinstance(identifier,(str,bytes)) else ""
            rows.append(row)
            meta["records"]+=1
        rows.append({"record_type":"ios_biome_file_summary","file":relative,"stream":stream,"record_count":len(records),"written_records":written,"deleted_records":deleted,"manual_next_step":"Biome stream file summary. Written records are decoded generically; deleted/tombstone state is not interpreted as user deletion without stream-specific validation."})
    return rows,meta
