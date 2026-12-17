from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .db import connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job

PROPERTY_LINE = re.compile(r"^\[([^\]]+)\]:\s*\[(.*)\]\s*$")
USAGE_EVENT = re.compile(r'time="([^"]+)"\s+type=([^\s]+)\s+package=([^\s]+)\s*(.*)')
KEY_VALUE = re.compile(r"([A-Za-z_][A-Za-z0-9_.-]*)=([^\s]+)")
WIFI_REC = re.compile(r"rec\[(\d+)\]:\s*time=([0-9-]+\s+[0-9:.]+)\s+processed=([^\s]+)\s+org=([^\s]+)\s+dest=([^\s]+)\s+what=([^\s]+)")


def write_rows(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")


def run_android_live_scan(case_path: str, evidence_id: int, max_events: int = 100000, max_files: int = 2000) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    root = Path(str(evidence.get("path") or "")).expanduser().resolve()
    if not root.is_dir():
        raise ValueError("Android Live Data 扫描需要目录证据")
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "builtin:android-live-scan", evidence_id)
    output_dir = Path(case_path).expanduser().resolve() / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=10, message="扫描 Android Live Data")

    candidates = []
    live_root = root / "Live Data"
    if live_root.is_dir():
        candidates.extend(path for path in live_root.rglob("*.txt") if path.is_file())
    for name in ("activity_log.txt", "image_info.txt", "device_datetime_utc.txt"):
        candidate = root / name
        if candidate.is_file():
            candidates.append(candidate)
    candidates = sorted(set(candidates))[:max_files]

    file_rows = []
    property_rows = []
    event_rows = []
    for path in candidates:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = path.relative_to(root).as_posix()
        lines = text.splitlines()
        lower_rel = rel.lower()
        if "dumpsys data" in lower_rel:
            category = "dumpsys"
        elif "usage_stats" in path.name:
            category = "usage_stats"
        elif "wifi" in path.name:
            category = "wifi"
        elif "device_properties" in path.name:
            category = "device_properties"
        else:
            category = "live_data"
        file_rows.append({"path": rel, "category": category, "size_bytes": path.stat().st_size, "line_count": len(lines)})
        for line_number, line in enumerate(lines, 1):
            if len(property_rows) + len(event_rows) >= max_events:
                break
            stripped = line.strip()
            if not stripped:
                continue
            property_match = PROPERTY_LINE.match(stripped)
            if property_match:
                property_rows.append({
                    "source_file": rel,
                    "line_number": line_number,
                    "category": category,
                    "key": property_match.group(1),
                    "value": property_match.group(2),
                })
                continue
            usage_match = USAGE_EVENT.search(stripped)
            if usage_match:
                remainder = usage_match.group(4)
                fields = dict(KEY_VALUE.findall(remainder))
                event_rows.append({
                    "source_file": rel,
                    "line_number": line_number,
                    "category": "usage_event",
                    "timestamp": usage_match.group(1),
                    "event_type": usage_match.group(2),
                    "package": usage_match.group(3),
                    **fields,
                    "raw": stripped[:1000],
                })
                continue
            wifi_match = WIFI_REC.search(stripped)
            if wifi_match:
                event_rows.append({
                    "source_file": rel,
                    "line_number": line_number,
                    "category": "wifi_state",
                    "timestamp": wifi_match.group(2),
                    "event_type": "wifi_state_transition",
                    "record_index": int(wifi_match.group(1)),
                    "processed": wifi_match.group(3),
                    "origin_state": wifi_match.group(4),
                    "destination_state": wifi_match.group(5),
                    "what": wifi_match.group(6),
                    "raw": stripped[:1000],
                })

    files_path = output_dir / "android_live_files.jsonl"
    properties_path = output_dir / "android_live_properties.jsonl"
    events_path = output_dir / "android_live_events.jsonl"
    write_rows(files_path, file_rows)
    write_rows(properties_path, property_rows)
    write_rows(events_path, event_rows)
    artifact_ids = []
    for artifact_type, name, path, rows in [
        ("android_live_files", "Android Live Data Files", files_path, file_rows),
        ("android_live_properties", "Android Device Properties", properties_path, property_rows),
        ("android_live_events", "Android Live Events", events_path, event_rows),
    ]:
        cur = conn.execute(
            """
            INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (case_id, evidence_id, job_id, artifact_type, "builtin", name, len(rows), str(path), utc_now(), json.dumps({"category": artifact_type}, ensure_ascii=False)),
        )
        artifact_ids.append(int(cur.lastrowid))
    conn.commit()
    summary = {"files": len(file_rows), "properties": len(property_rows), "events": len(event_rows)}
    result = {"artifact_ids": artifact_ids, "artifact_count": len(artifact_ids), "total_rows": len(file_rows) + len(property_rows) + len(event_rows), "summary": summary, "output_dir": str(output_dir)}
    update_job(conn, job_id, status="completed", progress=100, message=f"完成，{summary['events']} 条事件/{summary['properties']} 条属性", result=result)
    return {"job_id": job_id, "status": "completed", **result}
