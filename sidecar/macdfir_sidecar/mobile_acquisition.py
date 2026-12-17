from __future__ import annotations

import configparser
import json
import zipfile
from pathlib import Path
from typing import Any
import xml.etree.ElementTree as ET

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")


def parse_ufd_metadata(path: Path) -> list[dict[str, Any]]:
    text = path.read_text(encoding="utf-8-sig", errors="replace")
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    parser.optionxform = str
    parser.read_string(text)
    rows = []
    for section in parser.sections():
        for key, value in parser.items(section):
            rows.append({"section": section, "key": key, "value": value})
    return rows


def parse_ufdr_report(zip_path: Path, max_rows: int = 20000) -> list[dict[str, Any]]:
    rows = []
    with zipfile.ZipFile(zip_path) as archive:
        names = set(archive.namelist())
        report_name = next((name for name in names if name.lower().endswith("report.xml")), "")
        if not report_name:
            return rows
        with archive.open(report_name) as handle:
            context = ET.iterparse(handle, events=("end",))
            for _, elem in context:
                if len(rows) >= max_rows:
                    break
                tag = elem.tag.rsplit("}", 1)[-1]
                if tag.lower() not in {"file", "item", "artifact"}:
                    elem.clear()
                    continue
                row = {"xml_tag": tag}
                for key, value in elem.attrib.items():
                    row[key.rsplit("}", 1)[-1]] = value
                for child in list(elem)[:80]:
                    key = child.tag.rsplit("}", 1)[-1]
                    text = (child.text or "").strip()
                    if text and key not in row:
                        row[key] = text
                if len(row) > 1:
                    rows.append(row)
                elem.clear()
    return rows


def run_mobile_acquisition_metadata(case_path: str, evidence_id: int, timeout: int = 600) -> dict[str, Any]:
    del timeout
    evidence = get_evidence(case_path, evidence_id)
    evidence_path = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "mobile:acquisition_metadata", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=30, message="解析移动取证容器元数据")
    rows = []
    mode = "unknown"
    try:
        if evidence_path.suffix.lower() == ".ufd":
            mode = "cellebrite-ufd-ini"
            rows = parse_ufd_metadata(evidence_path)
        elif evidence_path.suffix.lower() == ".ufdr":
            mode = "cellebrite-ufdr-report-xml"
            rows = parse_ufdr_report(evidence_path)
        else:
            mode = "container-strings-only"
        rows_path = output_dir / "mobile_acquisition_metadata.jsonl"
        write_jsonl(rows_path, rows)
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="移动取证容器元数据解析失败", error=str(exc)[-1500:])
        return {"job_id": job_id, "status": "failed", "error": str(exc)[-1500:]}
    cur = conn.execute(
        """
        INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json)
        VALUES(?,?,?,?,?,?,?,?,?,?)
        """,
        (case_id, evidence_id, job_id, "mobile_acquisition_metadata", "mobile-acquisition", "Mobile Acquisition Metadata", len(rows), str(rows_path), utc_now(), json.dumps({"mode": mode}, ensure_ascii=False)),
    )
    conn.commit()
    result = {"job_id": job_id, "status": "completed", "mode": mode, "artifact_id": int(cur.lastrowid), "row_count": len(rows), "output_dir": str(output_dir)}
    update_job(conn, job_id, status="completed", progress=100, message=f"完成，{len(rows)} 行元数据", result=result)
    audit(conn, "mobile.acquisition_metadata", {"job_id": job_id, "mode": mode, "rows": len(rows)})
    return result
