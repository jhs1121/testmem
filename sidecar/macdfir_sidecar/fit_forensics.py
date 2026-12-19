"""Garmin/FIT activity-file forensic extraction."""
from __future__ import annotations

import hashlib
import json
import math
import struct
from pathlib import Path
from typing import Any

from .db import connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job

FIT_EPOCH_OFFSET = 631065600  # 1989-12-31T00:00:00Z to Unix epoch
BASE_TYPES = {
    0: ("enum", 1, "B"), 1: ("sint8", 1, "b"), 2: ("uint8", 1, "B"), 3: ("sint16", 2, "h"), 4: ("uint16", 2, "H"),
    5: ("sint32", 4, "i"), 6: ("uint32", 4, "I"), 7: ("string", 1, None), 8: ("float32", 4, "f"), 9: ("float64", 8, "d"),
    10: ("uint8z", 1, "B"), 11: ("uint16z", 2, "H"), 12: ("uint32z", 4, "I"), 13: ("byte", 1, None), 14: ("sint64", 8, "q"),
    15: ("uint64", 8, "Q"), 16: ("uint64z", 8, "Q"),
}
GLOBAL_NAMES = {0: "file_id", 3: "user_profile", 12: "sport", 18: "session", 19: "lap", 20: "record", 21: "event", 23: "device_info", 34: "activity", 49: "file_creator", 78: "hrv", 101: "length", 206: "device_settings"}
COMMON_FIELD_NAMES = {
    0: {0: "type", 1: "manufacturer", 2: "product", 3: "serial_number", 4: "time_created", 5: "number"},
    18: {253: "timestamp", 2: "start_time", 7: "total_elapsed_time", 8: "total_timer_time", 9: "total_distance", 11: "total_calories", 13: "avg_speed", 14: "max_speed", 15: "total_ascent", 16: "total_descent", 18: "avg_heart_rate", 19: "max_heart_rate", 124: "enhanced_avg_speed", 125: "enhanced_max_speed"},
    19: {253: "timestamp", 2: "start_time", 7: "total_elapsed_time", 8: "total_timer_time", 9: "total_distance", 11: "total_calories", 13: "avg_speed", 14: "max_speed", 15: "avg_heart_rate", 16: "max_heart_rate", 110: "enhanced_avg_speed", 111: "enhanced_max_speed"},
    20: {253: "timestamp", 0: "position_lat", 1: "position_long", 2: "altitude", 3: "heart_rate", 4: "cadence", 5: "distance", 6: "speed", 7: "power", 13: "temperature", 73: "enhanced_speed", 78: "enhanced_altitude"},
    21: {253: "timestamp", 0: "event", 1: "event_type", 2: "data16", 3: "data", 4: "event_group"},
    23: {253: "timestamp", 0: "device_index", 1: "device_type", 2: "manufacturer", 3: "serial_number", 4: "product", 5: "software_version", 6: "hardware_version", 7: "battery_voltage"},
    34: {253: "timestamp", 0: "total_timer_time", 1: "num_sessions", 2: "type", 3: "event", 4: "event_type", 5: "local_timestamp"},
}
TIME_FIELDS = {"timestamp", "start_time", "time_created", "local_timestamp"}


def semicircle(value: Any) -> float | str:
    try:
        return round(int(value) * 180.0 / (2 ** 31), 7)
    except Exception:
        return ""


def decode_fit_value(raw: bytes, base_type: int, endian: str) -> Any:
    base = base_type & 0x1F
    name, unit_size, fmt = BASE_TYPES.get(base, ("unknown", 1, None))
    if not raw:
        return None
    if name in {"string", "byte"}:
        if name == "string":
            return raw.split(b"\x00")[0].decode("utf-8", "replace")
        return raw.hex() if len(raw) > 1 else raw[0]
    if fmt is None:
        return raw.hex()
    count = len(raw) // unit_size
    values = []
    for index in range(count):
        try:
            values.append(struct.unpack_from(endian + fmt, raw, index * unit_size)[0])
        except struct.error:
            break
    if len(values) == 1:
        return values[0]
    return values


def parse_fit_file(path: Path) -> dict[str, Any]:
    data = path.read_bytes()
    if len(data) < 14:
        raise ValueError("file too small for FIT header")
    header_size = data[0]
    if header_size not in {12, 14} or len(data) < header_size + 2:
        raise ValueError("unsupported FIT header size")
    protocol = data[1]
    profile = struct.unpack_from("<H", data, 2)[0]
    data_size = struct.unpack_from("<I", data, 4)[0]
    if data[8:12] != b".FIT":
        raise ValueError("missing .FIT signature")
    end = min(len(data), header_size + data_size + 2)
    pos = header_size
    definitions: dict[int, dict[str, Any]] = {}
    rows: list[dict[str, Any]] = []
    malformed = 0
    compressed_timestamp_headers = 0
    last_fit_timestamp = None
    while pos < end - 2 and len(rows) < 500000:
        header = data[pos]
        pos += 1
        compressed_time_offset = None
        if header & 0x80:
            compressed_timestamp_headers += 1
            local_type = (header >> 5) & 0x03
            compressed_time_offset = header & 0x1F
        else:
            local_type = header & 0x0F
        if header & 0x40:
            if pos + 5 > end:
                malformed += 1
                break
            endian = ">" if data[pos + 1] else "<"
            global_number = struct.unpack_from(endian + "H", data, pos + 2)[0]
            field_count = data[pos + 4]
            pos += 5
            fields = []
            for _index in range(field_count):
                if pos + 3 > end:
                    malformed += 1
                    break
                fields.append({"number": data[pos], "size": data[pos + 1], "base_type": data[pos + 2]})
                pos += 3
            developer_count = data[pos] if header & 0x20 and pos < end else 0
            if header & 0x20:
                pos += 1
            developer_fields = []
            for _index in range(developer_count):
                if pos + 3 > end:
                    malformed += 1
                    break
                developer_fields.append({"number": data[pos], "size": data[pos + 1], "developer_data_index": data[pos + 2]})
                pos += 3
            definitions[local_type] = {"global_number": global_number, "endian": endian, "fields": fields, "developer_fields": developer_fields}
            continue
        definition = definitions.get(local_type)
        if not definition:
            malformed += 1
            break
        values: dict[str, Any] = {}
        raw_values: dict[str, str] = {}
        for field in definition["fields"]:
            raw = data[pos:pos + field["size"]]
            if len(raw) < field["size"]:
                malformed += 1
                pos = end
                break
            pos += field["size"]
            global_number = int(definition["global_number"])
            field_name = COMMON_FIELD_NAMES.get(global_number, {}).get(int(field["number"]), f"field_{field['number']}")
            value = decode_fit_value(raw, int(field["base_type"]), definition["endian"])
            raw_values[field_name] = raw.hex()
            values[field_name] = value
        for field in definition.get("developer_fields", []):
            raw = data[pos:pos + field["size"]]
            pos += min(field["size"], len(raw))
            if raw:
                values[f"developer_{field['developer_data_index']}_{field['number']}"] = raw.hex()
        global_number = int(definition["global_number"])
        message_name = GLOBAL_NAMES.get(global_number, f"global_{global_number}")
        row: dict[str, Any] = {"kind": "fit_message", "message_type": message_name, "global_message_number": global_number, "fields": values, "raw_field_hex": raw_values, "offset": pos}
        timestamp = values.get("timestamp") or values.get("start_time") or values.get("time_created")
        if isinstance(timestamp, (int, float)) and timestamp:
            last_fit_timestamp = int(timestamp)
        elif compressed_time_offset is not None and last_fit_timestamp is not None:
            base = int(last_fit_timestamp) & ~0x1F
            timestamp = base + int(compressed_time_offset)
            if timestamp < last_fit_timestamp:
                timestamp += 32
            last_fit_timestamp = int(timestamp)
            row["compressed_timestamp"] = True
            row["compressed_time_offset"] = compressed_time_offset
        if isinstance(timestamp, (int, float)) and timestamp:
            row["fit_timestamp"] = int(timestamp)
            row["unix_timestamp"] = int(timestamp) + FIT_EPOCH_OFFSET
            row["timestamp_iso"] = utc_iso_timestamp(row["unix_timestamp"])
        if message_name == "record":
            lat = values.get("position_lat")
            lon = values.get("position_long")
            if isinstance(lat, (int, float)) and isinstance(lon, (int, float)) and lat and lon:
                row["latitude"] = semicircle(lat)
                row["longitude"] = semicircle(lon)
            altitude_value = values.get("enhanced_altitude", values.get("altitude"))
            if isinstance(altitude_value, (int, float)):
                row["altitude_m"] = round(float(altitude_value) / 5.0 - 500.0, 3)
            speed_value = values.get("enhanced_speed", values.get("speed"))
            if isinstance(speed_value, (int, float)):
                row["speed_mps"] = round(float(speed_value) / 1000.0, 4)
            distance_value = values.get("distance")
            if isinstance(distance_value, (int, float)):
                row["distance_m"] = round(float(distance_value) / 100.0, 3)
            row["kind"] = "fit_record"
        rows.append(row)
    return {"header": {"protocol_version": protocol, "profile_version": profile, "data_size": data_size, "header_size": header_size}, "rows": rows, "malformed_records": malformed, "compressed_timestamp_headers": compressed_timestamp_headers, "sha256": hashlib.sha256(data).hexdigest(), "size_bytes": len(data)}


def utc_iso_timestamp(epoch: int) -> str:
    from datetime import datetime, timezone
    return datetime.fromtimestamp(int(epoch), tz=timezone.utc).isoformat().replace("+00:00", "Z")


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")


def export_fit_products(result: dict[str, Any], output_dir: Path, source: Path) -> dict[str, str]:
    rows = result["rows"]
    records = [row for row in rows if row.get("kind") == "fit_record" and isinstance(row.get("latitude"), float)]
    products: dict[str, str] = {}
    if records:
        csv_path = output_dir / f"{source.stem}_fit_records.csv"
        with csv_path.open("w", encoding="utf-8") as handle:
            handle.write("timestamp_iso,latitude,longitude,altitude,heart_rate,cadence,distance,speed,temperature,power\n")
            for row in records:
                fields = row.get("fields", {})
                handle.write(",".join(str(value) for value in [row.get("timestamp_iso", ""), row.get("latitude", ""), row.get("longitude", ""), row.get("altitude_m", ""), fields.get("heart_rate", ""), fields.get("cadence", ""), row.get("distance_m", ""), row.get("speed_mps", ""), fields.get("temperature", ""), fields.get("power", "")]) + "\n")
        products["csv"] = str(csv_path)
        lats = [float(row["latitude"]) for row in records]
        lons = [float(row["longitude"]) for row in records]
        min_lon, max_lon = min(lons), max(lons)
        min_lat, max_lat = min(lats), max(lats)
        width = max(max_lon - min_lon, 0.000001)
        height = max(max_lat - min_lat, 0.000001)
        scale = 560 / max(width, height)
        points = []
        for row in records:
            x = 20 + (float(row["longitude"]) - min_lon) * scale
            y = 20 + (max_lat - float(row["latitude"])) * scale
            points.append(f"{x:.2f},{y:.2f}")
        canvas_w = 40 + width * scale
        canvas_h = 40 + height * scale
        svg = f'<svg xmlns="http://www.w3.org/2000/svg" width="{canvas_w:.1f}" height="{canvas_h:.1f}" viewBox="0 0 {canvas_w:.1f} {canvas_h:.1f}"><rect width="100%" height="100%" fill="#101820"/><polyline points="{" ".join(points)}" fill="none" stroke="#35d6ff" stroke-width="1.8"/></svg>\n'
        svg_path = output_dir / f"{source.stem}_fit_track.svg"
        svg_path.write_text(svg, encoding="utf-8")
        products["svg"] = str(svg_path)
    summary = {
        "message_rows": len(rows), "record_points": len(records), "malformed_records": result.get("malformed_records", 0),
        "compressed_timestamp_headers": result.get("compressed_timestamp_headers", 0), "sha256": result.get("sha256"),
        "message_types": sorted({str(row.get("message_type")) for row in rows}),
    }
    summary_path = output_dir / f"{source.stem}_fit_summary.json"
    summary_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    products["summary"] = str(summary_path)
    return products


def scan_fit_file(path: Path, output_dir: Path) -> list[dict[str, Any]]:
    result = parse_fit_file(path)
    output_dir.mkdir(parents=True, exist_ok=True)
    products = export_fit_products(result, output_dir, path)
    rows = result["rows"]
    summary = {
        "kind": "fit_file_summary", "file": str(path), "size_bytes": result["size_bytes"], "sha256": result["sha256"],
        "message_rows": len(rows), "record_points": sum(1 for row in rows if row.get("kind") == "fit_record"),
        "message_types": sorted({str(row.get("message_type")) for row in rows}), "products": products,
        "malformed_records": result["malformed_records"], "compressed_timestamp_headers": result["compressed_timestamp_headers"],
        "manual_next_step": "FIT definitions were decoded dynamically from the file, including endianness, field widths and developer-field sizes. Open the CSV/SVG track for manual geolocation review. Unknown field numbers remain raw; validate scale/offset semantics against the exact FIT profile SDK before interpreting uncommon fields.",
    }
    return [summary] + rows


def run_fit_scan(case_path: str, evidence_id: int) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    target = Path(evidence["path"]).expanduser().resolve()
    files = [target] if target.is_file() else sorted(path for path in target.rglob("*") if path.suffix.lower() == ".fit")[:300]
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "fit:scan", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=30, message="解析 FIT/运动手表轨迹")
    try:
        rows = []
        errors = []
        for file_path in files:
            try:
                rows.extend(scan_fit_file(file_path, output_dir / file_path.stem))
            except Exception as exc:
                errors.append({"kind": "fit_error", "file": str(file_path), "error": str(exc)[:400]})
        rows.extend(errors)
        rows_path = output_dir / "fit_rows.jsonl"
        write_jsonl(rows_path, rows)
        summary = {"files": len(files), "rows": len(rows), "errors": len(errors), "record_points": sum(int(row.get("record_points") or 0) for row in rows if row.get("kind") == "fit_file_summary")}
        cur = conn.execute(
            """INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (case_id, evidence_id, job_id, "fit_forensics", "fit-forensics", "FIT Fitness Activity Forensics", len(rows), str(rows_path), utc_now(), json.dumps(summary, ensure_ascii=False)),
        )
        conn.commit()
        final = {"artifact_id": int(cur.lastrowid), "row_count": len(rows), "output_dir": str(output_dir), **summary}
        update_job(conn, job_id, status="completed", progress=100, message=f"完成，{len(files)} 个 FIT", result=final)
        return {"job_id": job_id, "status": "completed", **final}
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="FIT 分析失败", error=str(exc)[-4000:])
        return {"job_id": job_id, "status": "failed", "error": str(exc)[-4000:]}
