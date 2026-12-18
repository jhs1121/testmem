from __future__ import annotations

import dataclasses
import json
import os
import sys
from pathlib import Path
from typing import Any

KEY_TOPICS = {
    "vehicle_gps_position": "GPS Position",
    "sensor_gps": "Sensor GPS",
    "vehicle_global_position": "Global Position",
    "vehicle_local_position": "Local Position",
    "vehicle_attitude": "Attitude",
    "vehicle_status": "Vehicle Status",
    "battery_status": "Battery Status",
    "vehicle_command": "Vehicle Command",
    "mission_result": "Mission Result",
    "estimator_status": "Estimator Status",
}


def scalar(value: Any) -> Any:
    try:
        import numpy as np
        if isinstance(value, np.generic):
            return value.item()
    except Exception:
        pass
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return value


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=scalar) + "\n")


def parse_ulog(path: Path, output_dir: Path, max_rows: int) -> dict[str, Any]:
    from pyulog import ULog

    ulog = ULog(str(path))
    output_dir.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, Any]] = []
    dataset_summaries = []
    for dataset in ulog.data_list:
        if dataset.name not in KEY_TOPICS:
            continue
        data = dataset.data
        count = len(next(iter(data.values()))) if data else 0
        emitted = 0
        for index in range(min(count, max_rows)):
            row: dict[str, Any] = {"source_file": str(path), "topic": dataset.name, "message": KEY_TOPICS[dataset.name], "row_index": index}
            for key, values in data.items():
                if key.endswith("_sample") or key.startswith("padding"):
                    continue
                try:
                    value = scalar(values[index])
                except Exception:
                    continue
                if isinstance(value, float) and value != value:
                    continue
                row[key] = value
            lat = row.get("latitude_deg", row.get("lat"))
            lon = row.get("longitude_deg", row.get("lon"))
            alt = row.get("altitude_msl_m", row.get("alt", row.get("z")))
            try:
                if lat is not None and abs(float(lat)) > 90:
                    lat = float(lat) / 1e7
                if lon is not None and abs(float(lon)) > 180:
                    lon = float(lon) / 1e7
                if lat is not None and abs(float(lat)) <= 90 and lon is not None and abs(float(lon)) <= 180:
                    row["latitude"] = float(lat)
                    row["longitude"] = float(lon)
                    if alt is not None:
                        row["altitude"] = float(alt)
            except (TypeError, ValueError):
                pass
            rows.append(row)
            emitted += 1
        dataset_summaries.append({"topic": dataset.name, "rows": count, "emitted_rows": emitted, "fields": list(data.keys())[:80]})
        if len(rows) >= max_rows:
            break
    write_jsonl(output_dir / "worker_ulog_telemetry.jsonl", rows)
    metadata = {"format": "px4_ulog", "datasets": len(ulog.data_list), "key_datasets": dataset_summaries, "info": {key: scalar(value) for key, value in ulog.msg_info_dict.items()}}
    write_jsonl(output_dir / "worker_ulog_metadata.jsonl", [metadata])
    return {"format": "px4_ulog", "rows": len(rows), "position_rows": sum(1 for row in rows if "latitude" in row), "datasets": len(ulog.data_list), "info": metadata["info"], "output_dir": str(output_dir)}


def parse_tlog(path: Path, output_dir: Path, max_rows: int) -> dict[str, Any]:
    from pymavlink import mavutil

    output_dir.mkdir(parents=True, exist_ok=True)
    connection = mavutil.mavlink_connection(str(path), dialect="ardupilotmega")
    rows: list[dict[str, Any]] = []
    message_counts: dict[str, int] = {}
    interesting = {"GPS_RAW_INT", "GLOBAL_POSITION_INT", "ATTITUDE", "SYS_STATUS", "STATUSTEXT", "MISSION_CURRENT", "VFR_HUD", "HEARTBEAT", "GPS", "GPS2", "GPA", "AHR2", "POS", "BAT", "BAT2", "ATT", "MODE", "MSG", "ERR", "EV", "PARM", "BARO"}
    while len(rows) < max_rows:
        message = connection.recv_match(blocking=False)
        if message is None:
            break
        name = str(message.get_type())
        message_counts[name] = message_counts.get(name, 0) + 1
        if name not in interesting:
            continue
        row = {"source_file": str(path), "message": name, "frame_index": len(rows)}
        for key, value in message.to_dict().items():
            if key.startswith("mavlink"):
                continue
            row[key] = scalar(value)
        if name == "GPS_RAW_INT":
            row.update({"latitude": row.get("lat", 0) / 1e7, "longitude": row.get("lon", 0) / 1e7, "altitude": row.get("alt", 0) / 1000})
        elif name == "GLOBAL_POSITION_INT":
            row.update({"latitude": row.get("lat", 0) / 1e7, "longitude": row.get("lon", 0) / 1e7, "altitude": row.get("alt", 0) / 1000, "relative_altitude": row.get("relative_alt", 0) / 1000})
        else:
            lat = row.get("Lat", row.get("lat"))
            lon = row.get("Lng", row.get("Lon", row.get("lon")))
            alt = row.get("Alt", row.get("alt"))
            try:
                if lat is not None and abs(float(lat)) > 90:
                    lat = float(lat) / 1e7
                if lon is not None and abs(float(lon)) > 180:
                    lon = float(lon) / 1e7
                if lat is not None and lon is not None and abs(float(lat)) <= 90 and abs(float(lon)) <= 180:
                    row["latitude"] = float(lat)
                    row["longitude"] = float(lon)
                    if alt is not None:
                        row["altitude"] = float(alt)
            except (TypeError, ValueError):
                pass
        rows.append(row)
    write_jsonl(output_dir / "worker_mavlink_telemetry.jsonl", rows)
    metadata = {"format": "mavlink_tlog", "message_counts": dict(sorted(message_counts.items(), key=lambda item: item[1], reverse=True)[:80])}
    write_jsonl(output_dir / "worker_mavlink_metadata.jsonl", [metadata])
    return {"format": "mavlink_tlog", "rows": len(rows), "position_rows": sum(1 for row in rows if "latitude" in row), "message_counts": metadata["message_counts"], "output_dir": str(output_dir)}


def json_safe(value: Any, depth: int = 0) -> Any:
    if depth > 6:
        return str(type(value).__name__)
    if dataclasses.is_dataclass(value):
        return {field.name: json_safe(getattr(value, field.name, None), depth + 1) for field in dataclasses.fields(value)}
    if isinstance(value, dict):
        return {str(key): json_safe(val, depth + 1) for key, val in list(value.items())[:200]}
    if isinstance(value, (list, tuple)):
        return [json_safe(item, depth + 1) for item in value[:500]]
    if hasattr(value, "name") and hasattr(value, "value"):
        return str(value.name)
    if isinstance(value, (str, int, float, bool)) or value is None:
        return scalar(value)
    return scalar(value) if isinstance(value, bytes) else str(value)[:500]


def flatten_mapping(value: Any, prefix: str = "") -> dict[str, Any]:
    safe = json_safe(value)
    if not isinstance(safe, dict):
        return {}
    output: dict[str, Any] = {}
    for key, item in safe.items():
        name = f"{prefix}{key}"
        if isinstance(item, dict):
            output.update(flatten_mapping(item, name + "_"))
        elif isinstance(item, (str, int, float, bool)) or item is None:
            output[name] = item
    return output


def parse_dji_records_legacy(log: Any, keychains: Any = None, max_records: int = 1000000) -> tuple[list[Any], dict[str, Any]]:
    """Compatibility parser for DJI v7/v8 one-byte record lengths.

    pydjirecord's generic record loop currently assumes a two-byte little-endian
    length. Public v7/v8 DJIFlightRecord samples use magic:u8 + length:u8 +
    payload + 0xff, so parse that framing and reuse the library's decoders.
    """
    from pydjirecord.decoder import record_decode
    from pydjirecord.keychain import Keychain
    from pydjirecord.record import parse_record

    data = log.inner
    start = log.prefix.records_offset()
    end = log.prefix.records_end_offset(len(data))
    pos = start
    records: list[Any] = []
    errors: list[dict[str, Any]] = []
    keychain = Keychain.empty()
    while pos + 2 < end and len(records) < max_records:
        magic = data[pos]
        length = data[pos + 1]
        payload_start = pos + 2
        terminator = payload_start + length
        if terminator >= len(data) or data[terminator] != 0xFF:
            errors.append({"offset": pos, "magic": magic, "length": length, "error": "bad-terminator"})
            break
        try:
            decoded = record_decode(data[payload_start:terminator], magic, log.version, keychain)
            records.append(parse_record(magic, decoded, log.version, product_type=log.details.product_type))
        except Exception as exc:
            errors.append({"offset": pos, "magic": magic, "length": length, "error": str(exc)[:300]})
        pos = terminator + 1
    return records, {"framing": "legacy-one-byte-length", "record_count": len(records), "parse_errors": errors[:20], "end_offset": pos, "records_end_offset": end}


def parse_dji_flightrecord(path: Path, output_dir: Path, max_rows: int) -> dict[str, Any]:
    from pydjirecord import DJILog

    output_dir.mkdir(parents=True, exist_ok=True)
    data = path.read_bytes()
    log = DJILog.from_bytes(data)
    details = json_safe(log.details)
    metadata: dict[str, Any] = {
        "format": "dji_flightrecord",
        "version": log.version,
        "details": details,
        "product_type": details.get("product_type"),
        "aircraft_name": details.get("aircraft_name"),
        "aircraft_sn": details.get("aircraft_sn"),
        "start_time": details.get("start_time"),
        "detail_latitude": details.get("latitude"),
        "detail_longitude": details.get("longitude"),
        "total_distance": details.get("total_distance"),
        "total_time": details.get("total_time"),
    }
    rows: list[dict[str, Any]] = []
    keychain_error = ""
    keychains = None
    if log.version >= 13:
        api_key = os.environ.get("DJI_API_KEY", "")
        if api_key:
            try:
                keychains = log.fetch_keychains(api_key)
                metadata["keychain_fetch"] = "fetched"
            except Exception as exc:
                keychain_error = str(exc)[:500]
                metadata["keychain_fetch"] = "failed"
                metadata["keychain_error"] = keychain_error
        else:
            metadata["keychain_fetch"] = "requires_dji_api_key"
            metadata["manual_next_step"] = "DJI FlightRecord v13+ encrypts frame data. Header/details were parsed offline; provide DJI_API_KEY in the controlled analysis environment to fetch keychains, or use the exported file with pydjirecord manually."
    compatibility: dict[str, Any] = {}
    try:
        frames = log.frames(keychains)
    except Exception as exc:
        frames = []
        keychain_error = keychain_error or str(exc)[:500]
        metadata["frame_error"] = keychain_error
    if not frames and log.version < 10:
        try:
            from pydjirecord.frame.builder import records_to_frames
            records, compatibility = parse_dji_records_legacy(log, keychains, max_records=max(1000, max_rows * 8))
            frames = records_to_frames(records, log.details)
            metadata.update(compatibility)
        except Exception as exc:
            compatibility["compatibility_error"] = str(exc)[:500]
            metadata["compatibility_error"] = compatibility["compatibility_error"]
    for index, frame in enumerate(frames[:max_rows]):
        row: dict[str, Any] = {"source_file": str(path), "frame_index": index, "format": "dji_flightrecord"}
        for section_name in ["osd", "gimbal", "camera", "rc", "battery", "home", "app"]:
            section = getattr(frame, section_name, None)
            if section is not None:
                row.update(flatten_mapping(section, section_name + "_"))
        lat = row.get("osd_latitude")
        lon = row.get("osd_longitude")
        if isinstance(lat, (int, float)) and isinstance(lon, (int, float)) and abs(lat) <= 90 and abs(lon) <= 180 and (lat or lon):
            row["latitude"] = float(lat)
            row["longitude"] = float(lon)
            for key in ["osd_altitude", "osd_height", "osd_vps_height"]:
                if isinstance(row.get(key), (int, float)):
                    row["altitude"] = float(row[key])
                    break
        rows.append(row)
    telemetry_name = "worker_dji_telemetry.jsonl"
    write_jsonl(output_dir / telemetry_name, rows)
    metadata.update({"rows": len(rows), "position_rows": sum(1 for row in rows if "latitude" in row), "frame_count": len(frames), "output_dir": str(output_dir)})
    write_jsonl(output_dir / "worker_dji_metadata.jsonl", [metadata])
    return metadata


def main() -> int:
    path = Path(sys.argv[1])
    output_dir = Path(sys.argv[2])
    max_rows = int(sys.argv[3]) if len(sys.argv) > 3 else 300000
    if path.suffix.lower() == ".ulg":
        result = parse_ulog(path, output_dir, max_rows)
    elif path.suffix.lower() == ".txt" or "flightrecord" in path.name.lower():
        result = parse_dji_flightrecord(path, output_dir, max_rows)
    else:
        result = parse_tlog(path, output_dir, max_rows)
    print(json.dumps(result, ensure_ascii=False, default=scalar))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
