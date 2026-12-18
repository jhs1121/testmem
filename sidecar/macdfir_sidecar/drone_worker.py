from __future__ import annotations

import json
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


def main() -> int:
    path = Path(sys.argv[1])
    output_dir = Path(sys.argv[2])
    max_rows = int(sys.argv[3]) if len(sys.argv) > 3 else 300000
    result = parse_ulog(path, output_dir, max_rows) if path.suffix.lower() == ".ulg" else parse_tlog(path, output_dir, max_rows)
    print(json.dumps(result, ensure_ascii=False, default=scalar))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
