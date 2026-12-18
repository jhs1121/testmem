from __future__ import annotations

import json
import re
import struct
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job

COORD_RE = re.compile(r"(?:lat(?:itude)?[\"'=:\s]+)(-?\d{1,2}\.\d{4,})[^\n]{0,80}?(?:lon|lng|longitude)[\"'=:\s]+(-?\d{1,3}\.\d{4,})", re.I)


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")


def is_probable_dataflash_log(path: Path) -> bool:
    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            sample = "".join(line for _, line in zip(range(40), handle))
    except OSError:
        return False
    return "FMT," in sample and any(name in sample for name in ("GPS", "ATT", "MODE", "POS", "AHR2"))


def is_probable_dataflash_binary(path: Path) -> bool:
    try:
        data = path.read_bytes()[:512]
    except OSError:
        return False
    return data.startswith((b"\xa3\x95", b"\xa3\x96")) and b"FMT" in data[:64]


def parse_dataflash_text(path: Path, max_rows: int = 300000) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    formats: dict[str, list[str]] = {}
    telemetry: list[dict[str, Any]] = []
    mode_rows: list[dict[str, Any]] = []
    message_counts: Counter[str] = Counter()
    interesting = {"GPS", "GPS2", "POS", "AHR2", "XKF1", "ATT", "MODE", "BAT", "BAT2", "BARO", "MSG", "ERR", "EV"}
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line_number, line in enumerate(handle, 1):
            if len(telemetry) >= max_rows:
                break
            parts = [part.strip() for part in line.strip().split(",")]
            if len(parts) < 2:
                continue
            if parts[0] == "FMT" and len(parts) >= 6:
                name = parts[3]
                columns = [column.strip() or f"col_{index}" for index, column in enumerate(parts[5:])]
                formats[name] = columns
                continue
            name = parts[0]
            if name not in interesting:
                continue
            values = parts[1:]
            columns = formats.get(name) or []
            row: dict[str, Any] = {"source_file": str(path), "line_number": line_number, "message": name}
            for index, value in enumerate(values):
                key = columns[index] if index < len(columns) else f"col_{index}"
                row[key] = value
            def number(*names: str) -> float | None:
                for candidate in names:
                    value = row.get(candidate)
                    try:
                        return float(str(value))
                    except (TypeError, ValueError):
                        continue
                return None
            lat = number("Lat", "lat", "LAT")
            lon = number("Lng", "Lon", "lon", "LNG", "LON")
            alt = number("Alt", "alt", "ALT", "RelHomeAlt", "RelOriginAlt")
            timestamp = number("TimeUS", "TimeMS", "TimeS", "T", "time")
            if timestamp is not None:
                row["timestamp_raw"] = timestamp
                row["timestamp_unit"] = "us" if row.get("TimeUS") is not None else ("ms" if row.get("TimeMS") is not None else "relative")
            if lat is not None and abs(lat) > 90:
                lat = lat / 1e7
            if lon is not None and abs(lon) > 180:
                lon = lon / 1e7
            if lat is not None and lon is not None and abs(lat) <= 90 and abs(lon) <= 180:
                row["latitude"] = lat
                row["longitude"] = lon
                if alt is not None:
                    row["altitude"] = alt
            if name in {"MSG", "ERR", "EV", "MODE"}:
                mode_rows.append(row)
            message_counts[name] += 1
            telemetry.append(row)
    return telemetry, {"format": "ardupilot_dataflash_text", "message_counts": dict(message_counts), "mode_event_rows": len(mode_rows)}


def mavlink_frames(data: bytes, max_frames: int = 200000) -> list[tuple[int, int, int, bytes]]:
    output = []
    position = 0
    while position + 8 < len(data) and len(output) < max_frames:
        marker = data[position]
        if marker not in {0xFE, 0xFD}:
            position += 1
            continue
        length = data[position + 1]
        if marker == 0xFE:
            header = 6
            message_id = data[position + 5]
            system_id = data[position + 3]
            component_id = data[position + 4]
        else:
            header = 10
            message_id = int.from_bytes(data[position + 7:position + 10], "little")
            system_id = data[position + 5]
            component_id = data[position + 6]
        end = position + header + length + 2 + (13 if marker == 0xFD and data[position + 2] & 0x80 else 0)
        if length > 255 or end > len(data):
            position += 1
            continue
        payload = data[position + header:position + header + length]
        output.append((message_id, system_id, component_id, payload))
        position = end
    return output


def parse_mavlink_tlog(path: Path, max_rows: int = 200000) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    counts: Counter[int] = Counter()
    for index, (message_id, system_id, component_id, payload) in enumerate(mavlink_frames(path.read_bytes(), max_rows)):
        counts[message_id] += 1
        row: dict[str, Any] = {"source_file": str(path), "frame_index": index, "message_id": message_id, "system_id": system_id, "component_id": component_id}
        try:
            if message_id == 24 and len(payload) >= 30:  # GPS_RAW_INT
                time_usec = struct.unpack_from("<Q", payload, 0)[0]
                lat, lon, alt = struct.unpack_from("<iii", payload, 8)
                row.update({"message": "GPS_RAW_INT", "timestamp_usec": time_usec, "latitude": lat / 1e7, "longitude": lon / 1e7, "altitude_mm": alt, "fix_type": payload[28], "satellites": payload[29] if len(payload) > 29 else ""})
            elif message_id == 33 and len(payload) >= 28:  # GLOBAL_POSITION_INT
                time_ms, lat, lon, alt, rel_alt = struct.unpack_from("<Iiiii", payload, 0)
                vx, vy, vz, hdg = struct.unpack_from("<hhhH", payload, 20)
                row.update({"message": "GLOBAL_POSITION_INT", "timestamp_ms": time_ms, "latitude": lat / 1e7, "longitude": lon / 1e7, "altitude_mm": alt, "relative_altitude_mm": rel_alt, "vx": vx, "vy": vy, "vz": vz, "heading_cdeg": hdg})
            elif message_id == 30 and len(payload) >= 28:  # ATTITUDE
                time_ms = struct.unpack_from("<I", payload, 0)[0]
                roll, pitch, yaw, rollspeed, pitchspeed, yawspeed = struct.unpack_from("<ffffff", payload, 4)
                row.update({"message": "ATTITUDE", "timestamp_ms": time_ms, "roll": round(roll, 6), "pitch": round(pitch, 6), "yaw": round(yaw, 6), "rollspeed": round(rollspeed, 6), "pitchspeed": round(pitchspeed, 6), "yawspeed": round(yawspeed, 6)})
            elif message_id == 1 and len(payload) >= 31:  # SYS_STATUS
                voltage = struct.unpack_from("<H", payload, 14)[0]
                current = struct.unpack_from("<h", payload, 16)[0]
                remaining = struct.unpack_from("<b", payload, 31 - 1)[0] if len(payload) >= 31 else ""
                row.update({"message": "SYS_STATUS", "battery_voltage_mv": voltage, "battery_current_ca": current, "battery_remaining_pct": remaining})
            elif message_id == 253 and len(payload) >= 3:  # STATUSTEXT
                severity = payload[0]
                text = payload[1:].split(b"\x00", 1)[0].decode("utf-8", "replace")
                row.update({"message": "STATUSTEXT", "severity": severity, "text": text})
            else:
                continue
        except (struct.error, IndexError):
            continue
        rows.append(row)
    return rows, {"format": "mavlink_tlog", "message_counts": {str(key): value for key, value in counts.most_common(40)}}


def parse_coordinate_text(path: Path, max_rows: int = 10000) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    try:
        text = path.read_bytes()[:20 * 1024 * 1024].decode("utf-8", "replace")
    except OSError:
        return [], {"format": "coordinate_text", "error": "read failed"}
    rows = []
    for index, match in enumerate(COORD_RE.finditer(text)):
        if index >= max_rows:
            break
        rows.append({"source_file": str(path), "match_index": index, "latitude": float(match.group(1)), "longitude": float(match.group(2)), "context": text[max(0, match.start() - 80):match.end() + 80][:300]})
    return rows, {"format": "coordinate_text", "encrypted_dji_hint": "DJIFlightRecord" in text[:4096] or len(rows) == 0 and "FlightRecord" in path.name}


def drone_worker_python() -> Path | None:
    candidates = [
        Path.home() / ".macdfir" / "toolchain" / "venvs" / "drone-tools" / "bin" / "python",
        Path("/opt/macdfir/toolchain/venvs/drone-tools/bin/python"),
    ]
    return next((path for path in candidates if path.exists()), None)


def run_worker_parse(path: Path, output_dir: Path | None, max_rows: int) -> tuple[list[dict[str, Any]], dict[str, Any]] | None:
    python = drone_worker_python()
    if python is None:
        return None
    worker = Path(__file__).with_name("drone_worker.py")
    target_dir = output_dir or path.parent / (path.stem + "_drone_worker")
    target_dir.mkdir(parents=True, exist_ok=True)
    try:
        proc = subprocess.run([str(python), str(worker), str(path), str(target_dir), str(max_rows)], capture_output=True, text=True, timeout=min(900, max(60, max_rows // 300)), cwd=str(worker.parent))
        if proc.returncode != 0:
            return [], {"format": "worker_error", "error": (proc.stderr or proc.stdout)[-500:]}
        summary = json.loads((proc.stdout or "").strip().splitlines()[-1])
    except Exception as exc:
        return [], {"format": "worker_error", "error": str(exc)[:300]}
    rows: list[dict[str, Any]] = []
    for name in ("worker_ulog_telemetry.jsonl", "worker_mavlink_telemetry.jsonl", "worker_dji_telemetry.jsonl"):
        row_path = target_dir / name
        if row_path.exists():
            try:
                rows.extend(json.loads(line) for line in row_path.read_text(encoding="utf-8").splitlines() if line.strip())
            except (OSError, json.JSONDecodeError):
                pass
    return rows[:max_rows], {**summary, "worker": "pyulog/pymavlink"}


def scan_drone_evidence(root_path: Path, max_rows: int = 300000, worker_output_dir: Path | None = None) -> dict[str, Any]:
    files = [root_path] if root_path.is_file() else [path for path in sorted(root_path.rglob("*")) if path.is_file() and path.suffix.lower() in {".log", ".tlog", ".ulg", ".bin", ".txt", ".json", ".csv"}][:80]
    telemetry: list[dict[str, Any]] = []
    metadata_rows: list[dict[str, Any]] = []
    summaries = []
    for path in files:
        rows: list[dict[str, Any]] = []
        summary: dict[str, Any] = {}
        try:
            if path.suffix.lower() in {".tlog", ".ulg"} or (path.suffix.lower() == ".bin" and is_probable_dataflash_binary(path)) or ("flightrecord" in path.name.lower() and path.suffix.lower() == ".txt"):
                worker_result = run_worker_parse(path, worker_output_dir, max_rows)
                if worker_result is not None and worker_result[1].get("format") != "worker_error" and (path.suffix.lower() in {".ulg", ".bin"} or worker_result[0]):
                    rows, summary = worker_result
                elif path.suffix.lower() == ".tlog":
                    rows, summary = parse_mavlink_tlog(path, max_rows)
                    if worker_result is not None:
                        summary["worker_error"] = worker_result[1].get("error", "")
                else:
                    data = path.read_bytes()[:2 * 1024 * 1024]
                    strings = re.findall(rb"[ -~]{5,200}", data)
                    rows = [{"source_file": str(path), "string_index": index, "text": value.decode("utf-8", "replace")} for index, value in enumerate(strings[:2000])]
                    summary = {"format": "px4_ulog", "ulog_magic": data.startswith(b"ULog"), "note": "ULog metadata/string surface fallback; pyulog worker unavailable or failed"}
                    if worker_result is not None:
                        summary["worker_error"] = worker_result[1].get("error", "")
            elif path.suffix.lower() == ".log" and is_probable_dataflash_log(path):
                rows, summary = parse_dataflash_text(path, max_rows)
            elif path.suffix.lower() in {".txt", ".json", ".csv", ".log"}:
                rows, summary = parse_coordinate_text(path)
        except Exception as exc:
            summary = {"format": "error", "error": str(exc)[:300]}
        if rows:
            telemetry.extend(rows[:max_rows])
        summary.update({"source_file": str(path), "rows": len(rows)})
        summaries.append(summary)
        metadata_rows.append(summary)
        if len(telemetry) >= max_rows:
            break
    positions = [row for row in telemetry if isinstance(row.get("latitude"), (int, float)) and isinstance(row.get("longitude"), (int, float))]
    summary = {
        "files": len(files),
        "rows": len(telemetry),
        "position_rows": len(positions),
        "formats": dict(Counter(str(item.get("format")) for item in summaries)),
    }
    if positions:
        summary.update({
            "min_latitude": min(row["latitude"] for row in positions),
            "max_latitude": max(row["latitude"] for row in positions),
            "min_longitude": min(row["longitude"] for row in positions),
            "max_longitude": max(row["longitude"] for row in positions),
            "first_position": {"latitude": positions[0]["latitude"], "longitude": positions[0]["longitude"]},
            "last_position": {"latitude": positions[-1]["latitude"], "longitude": positions[-1]["longitude"]},
        })
    return {"telemetry_rows": telemetry, "metadata_rows": metadata_rows, "summary": summary}


def run_drone_scan(case_path: str, evidence_id: int, max_rows: int = 300000) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    root_path = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "drone:scan", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=20, message="解析无人机遥测/飞行日志")
    result = scan_drone_evidence(root_path, max_rows, output_dir)
    outputs = [
        ("drone_telemetry.jsonl", result["telemetry_rows"], "drone_telemetry", "Drone Telemetry"),
        ("drone_files.jsonl", result["metadata_rows"], "drone_files", "Drone File Formats"),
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
            (case_id, evidence_id, job_id, artifact_type, "drone-telemetry", name, len(rows), str(path), utc_now(), json.dumps(result["summary"], ensure_ascii=False)),
        )
        artifacts.append({"artifact_id": int(cur.lastrowid), "name": name, "row_count": len(rows)})
        total_rows += len(rows)
    conn.commit()
    final = {"output_dir": str(output_dir), "artifacts": artifacts, "total_rows": total_rows, **result["summary"]}
    status = "completed"
    update_job(conn, job_id, status=status, progress=100, message=f"完成，{result['summary']['rows']} 行遥测，{result['summary']['position_rows']} 个位置点", result=final, error=None)
    audit(conn, "drone.scan", {"job_id": job_id, "rows": result["summary"]["rows"], "positions": result["summary"]["position_rows"]})
    return {"job_id": job_id, "status": status, **final}
