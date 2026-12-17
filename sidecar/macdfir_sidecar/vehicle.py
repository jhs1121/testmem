from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job

CANDUMP_RE = re.compile(r"^\((\d+(?:\.\d+)?)\)\s+(\S+)\s+([0-9A-Fa-f]{1,8})#([0-9A-Fa-f]*)")
CANDUMP_BRACKET_RE = re.compile(r"^\((\d+(?:\.\d+)?)\)\s+(\S+)\s+([0-9A-Fa-f]{1,8})\s*\[(\d+)\]\s*((?:[0-9A-Fa-f]{2}\s*)+)")
ASC_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s+(\S+)\s+([0-9A-Fa-f]{1,8})[xX]?\s+(?:Rx|Tx)\s+d\s+(\d+)\s+((?:[0-9A-Fa-f]{2}\s*)+)")
UDS_SERVICES = {0x10: "DiagnosticSessionControl", 0x11: "ECUReset", 0x19: "ReadDTCInformation", 0x22: "ReadDataByIdentifier", 0x23: "ReadMemoryByAddress", 0x27: "SecurityAccess", 0x28: "CommunicationControl", 0x2E: "WriteDataByIdentifier", 0x2F: "InputOutputControl", 0x31: "RoutineControl", 0x34: "RequestDownload", 0x35: "RequestUpload", 0x36: "TransferData", 0x37: "RequestTransferExit", 0x3E: "TesterPresent", 0x7F: "NegativeResponse"}


def parse_can_line(line: str) -> dict[str, Any] | None:
    match = CANDUMP_RE.match(line)
    if match:
        return {"timestamp": float(match.group(1)), "interface": match.group(2), "arbitration_id": int(match.group(3), 16), "data": bytes.fromhex(match.group(4) or "")}
    match = CANDUMP_BRACKET_RE.match(line)
    if match:
        return {"timestamp": float(match.group(1)), "interface": match.group(2), "arbitration_id": int(match.group(3), 16), "data": bytes.fromhex(match.group(5) or "")}
    match = ASC_RE.match(line)
    if match:
        return {"timestamp": float(match.group(1)), "interface": match.group(2), "arbitration_id": int(match.group(3), 16), "data": bytes.fromhex(match.group(5) or "")}
    return None


def payload_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    import math
    counts = Counter(data)
    return round(-sum((count / len(data)) * math.log2(count / len(data)) for count in counts.values()), 4)


def is_probable_can_log(path: Path) -> bool:
    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            hits = 0
            for index, line in enumerate(handle):
                if index >= 80:
                    break
                if parse_can_line(line):
                    hits += 1
                    if hits >= 3:
                        return True
    except OSError:
        pass
    return False


def load_can_db(path: Path) -> dict[int, dict[str, Any]]:
    candidates = []
    current = path if path.is_dir() else path.parent
    for _ in range(4):
        candidates.append(current / "can_db.json")
        if current.parent == current:
            break
        current = current.parent
    for candidate in candidates:
        if not candidate.is_file():
            continue
        try:
            payload = json.loads(candidate.read_text(encoding="utf-8"))
        except Exception:
            continue
        result = {}
        for message in payload.get("messages") or []:
            try:
                result[int(message.get("id"))] = message
            except (TypeError, ValueError):
                pass
        return result
    return {}


def decode_db_signals(message: dict[str, Any], data: bytes) -> dict[str, Any]:
    decoded = {}
    for signal in message.get("signals") or []:
        try:
            start = int(signal.get("start_bit") or 0)
            length = int(signal.get("bit_length") or 0)
            if length <= 0 or length > 64:
                continue
            raw_int = int.from_bytes(data, "big" if signal.get("is_big_endian", True) else "little")
            shift = max(0, len(data) * 8 - start - length) if signal.get("is_big_endian", True) else start
            raw = (raw_int >> shift) & ((1 << length) - 1)
            if signal.get("is_signed") and raw & (1 << (length - 1)):
                raw -= 1 << length
            value = raw * float(signal.get("factor") or 1) + float(signal.get("offset") or 0)
            decoded[str(signal.get("name") or f"signal_{start}")] = int(value) if float(value).is_integer() else round(value, 6)
        except Exception:
            continue
    return decoded


def scan_vehicle_log(root_path: Path, output_dir: Path, max_frames: int = 1000000) -> dict[str, Any]:
    files = [root_path] if root_path.is_file() else [path for path in sorted(root_path.rglob("*")) if path.is_file() and is_probable_can_log(path)]
    frames = []
    parse_errors = 0
    for path in files[:30]:
        try:
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                for line_number, line in enumerate(handle, 1):
                    row = parse_can_line(line)
                    if row:
                        row["source_file"] = str(path if root_path.is_file() else path.relative_to(root_path))
                        row["line_number"] = line_number
                        frames.append(row)
                        if len(frames) >= max_frames:
                            break
                    elif line.strip() and line_number < 1000:
                        parse_errors += 1
        except OSError:
            pass
        if len(frames) >= max_frames:
            break
    can_db = load_can_db(root_path if root_path.is_file() else root_path / "can_db.json")
    grouped: dict[tuple[str, int], list[dict[str, Any]]] = defaultdict(list)
    for frame in frames:
        grouped[(frame["interface"], frame["arbitration_id"])].append(frame)
    id_rows = []
    uds_rows = []
    indicator_rows = []
    for (interface, arbitration_id), items in sorted(grouped.items(), key=lambda item: (-len(item[1]), item[0][1])):
        first_ts = min(item["timestamp"] for item in items)
        last_ts = max(item["timestamp"] for item in items)
        duration = max(0.000001, last_ts - first_ts)
        unique_payloads = len({item["data"] for item in items})
        entropy_values = [payload_entropy(item["data"]) for item in items[:5000]]
        message = can_db.get(arbitration_id) or {}
        row = {
            "interface": interface,
            "arbitration_id_hex": f"{arbitration_id:X}",
            "message_name": message.get("name", ""),
            "frame_count": len(items),
            "unique_payloads": unique_payloads,
            "first_timestamp": first_ts,
            "last_timestamp": last_ts,
            "mean_rate_per_second": round(len(items) / duration, 3),
            "mean_payload_entropy": round(sum(entropy_values) / len(entropy_values), 4) if entropy_values else 0,
            "payload_examples": [item["data"].hex() for item in items[:5]],
        }
        if message:
            decoded_examples = []
            for item in items[:5]:
                decoded = decode_db_signals(message, item["data"])
                if decoded:
                    decoded_examples.append({"timestamp": item["timestamp"], "signals": decoded, "payload_hex": item["data"].hex()})
            if decoded_examples:
                row["decoded_examples"] = decoded_examples
        id_rows.append(row)
        if len(items) >= 100 and row["mean_rate_per_second"] > 100:
            indicator_rows.append({"type": "high_rate_can_id", "severity": "medium", "interface": interface, "arbitration_id_hex": row["arbitration_id_hex"], "evidence": f"{len(items)} frames at {row['mean_rate_per_second']}/s"})
        if unique_payloads > max(20, len(items) * 0.8) and len(items) > 50:
            indicator_rows.append({"type": "highly_variable_can_payloads", "severity": "medium", "interface": interface, "arbitration_id_hex": row["arbitration_id_hex"], "evidence": f"{unique_payloads}/{len(items)} unique payloads"})
        for item in items[:10000]:
            data = item["data"]
            if len(data) >= 2 and 0x700 <= arbitration_id <= 0x7FF:
                pci = data[0]
                service = data[1] if pci < 0x10 else (data[1] & 0x0F)
                if service in UDS_SERVICES or pci in range(1, 8):
                    uds_rows.append({
                        "timestamp": item["timestamp"],
                        "interface": interface,
                        "arbitration_id_hex": row["arbitration_id_hex"],
                        "service_hex": f"{service:02X}",
                        "service": UDS_SERVICES.get(service, "ISO-TP fragment/unknown"),
                        "payload_hex": data.hex(),
                        "source_file": item.get("source_file", ""),
                        "line_number": item.get("line_number", 0),
                    })
    services = Counter(row.get("service") for row in uds_rows)
    if len({row["arbitration_id_hex"] for row in uds_rows if row.get("service") != "NegativeResponse"}) >= 8:
        indicator_rows.append({"type": "uds_diagnostic_scan_suspected", "severity": "high", "evidence": f"diagnostic traffic across {len({row['arbitration_id_hex'] for row in uds_rows})} CAN IDs"})
    if services.get("SecurityAccess") or services.get("WriteDataByIdentifier") or services.get("RoutineControl"):
        indicator_rows.append({"type": "uds_security_or_write_activity", "severity": "high", "evidence": json.dumps(dict(services), ensure_ascii=False)})
    summary = {
        "files": len(files),
        "frames": len(frames),
        "interfaces": sorted({frame["interface"] for frame in frames}),
        "arbitration_ids": len(grouped),
        "uds_frames": len(uds_rows),
        "uds_service_counts": dict(services),
        "parse_errors": parse_errors,
        "duration_seconds": round(max((frame["timestamp"] for frame in frames), default=0) - min((frame["timestamp"] for frame in frames), default=0), 6) if frames else 0,
    }
    return {"id_rows": id_rows, "uds_rows": uds_rows, "indicator_rows": indicator_rows, "summary": summary}


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")


def run_vehicle_scan(case_path: str, evidence_id: int, max_frames: int = 1000000) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    root_path = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "vehicle:scan", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=20, message="解析车辆 CAN/UDS 日志")
    result = scan_vehicle_log(root_path, output_dir, max_frames)
    outputs = [
        ("vehicle_can_ids.jsonl", result["id_rows"], "vehicle_can_ids", "Vehicle CAN IDs"),
        ("vehicle_uds.jsonl", result["uds_rows"], "vehicle_uds", "Vehicle UDS Diagnostic Frames"),
        ("vehicle_indicators.jsonl", result["indicator_rows"], "vehicle_indicators", "Vehicle Security Indicators"),
    ]
    artifacts = []
    total_rows = 0
    for filename, rows, artifact_type, name in outputs:
        path = output_dir / filename
        write_jsonl(path, rows)
        cur = conn.execute(
            """
            INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (case_id, evidence_id, job_id, artifact_type, "vehicle-can", name, len(rows), str(path), utc_now(), json.dumps(result["summary"], ensure_ascii=False)),
        )
        artifacts.append({"artifact_id": int(cur.lastrowid), "name": name, "row_count": len(rows)})
        total_rows += len(rows)
    conn.commit()
    final = {"output_dir": str(output_dir), "artifacts": artifacts, "total_rows": total_rows, **result["summary"]}
    status = "completed" if result["summary"]["frames"] else "failed"
    update_job(conn, job_id, status=status, progress=100, message=f"完成，{result['summary']['frames']} 帧，{len(result['uds_rows'])} 条 UDS", result=final, error="未发现可解析 CAN 帧" if status == "failed" else None)
    audit(conn, "vehicle.scan", {"job_id": job_id, "frames": result["summary"]["frames"], "uds": len(result["uds_rows"])})
    return {"job_id": job_id, "status": status, **final}
