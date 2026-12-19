"""G-code/manufacturing instruction forensic projection."""
from __future__ import annotations

import hashlib
import json
import math
import re
from pathlib import Path
from typing import Any

COMMAND_RE = re.compile(r"^\s*([GMT]\d+)(.*)", re.I)
PARAM_RE = re.compile(r"([A-Z])([-+]?\d+(?:\.\d+)?)", re.I)
KNOWN_COMMENT_PREFIXES = ("generated", "slicer", "prusaslicer", "cura", "orcaslicer", "time", "filament", "layer", "bed", "nozzle", "printer", "object", "thumbnail", "config")


def numeric_params(text: str) -> dict[str, float]:
    return {letter.upper(): float(value) for letter, value in PARAM_RE.findall(text)}


def fmt(value: float) -> str:
    return f"{value:.3f}".rstrip("0").rstrip(".") or "0"


def analyze_gcode(path: Path, output_dir: Path) -> list[dict[str, Any]]:
    try:
        data = path.read_bytes()
    except OSError:
        return []
    if len(data) > 64 * 1024 * 1024 or b"\x00" in data[:4096]:
        return []
    text = data.decode("utf-8", "replace")
    commands = []
    comments = []
    for line_number, raw in enumerate(text.splitlines(), 1):
        code, separator, comment = raw.partition(";")
        if separator and comment.strip():
            stripped = comment.strip()
            if not stripped.lower().startswith(KNOWN_COMMENT_PREFIXES):
                comments.append({"line": line_number, "text": stripped})
        match = COMMAND_RE.match(code.strip())
        if match:
            commands.append({"line": line_number, "command": match.group(1).upper(), "args": numeric_params(match.group(2)), "raw": code.strip()[:240]})
    if len(commands) < 3:
        return []

    uses_extrusion = any(event["command"] in {"G0", "G1", "G2", "G3"} and "E" in event["args"] for event in commands)
    x = y = z = e = 0.0
    absolute_xyz = True
    absolute_e = True
    unit_scale = 1.0
    extrusion_moves = []
    travel_moves = []
    arcs = []
    dwells = []
    temperatures = []
    fan_events = []
    object_names = []
    max_layer_z = 0.0
    filament_used = 0.0
    coordinates = []
    for event in commands:
        command = event["command"]
        args = event["args"]
        if command == "G90":
            absolute_xyz = True
            absolute_e = True
        elif command == "G91":
            absolute_xyz = False
            absolute_e = False
        elif command == "M82":
            absolute_e = True
        elif command == "M83":
            absolute_e = False
        elif command == "G20":
            unit_scale = 25.4
        elif command == "G21":
            unit_scale = 1.0
        elif command == "G92":
            x = args.get("X", x)
            y = args.get("Y", y)
            z = args.get("Z", z)
            e = args.get("E", e)
        elif command in {"G0", "G1", "G2", "G3"}:
            old = (x, y, z, e)
            nx = args.get("X", x if absolute_xyz else 0.0) if absolute_xyz else x + args.get("X", 0.0)
            ny = args.get("Y", y if absolute_xyz else 0.0) if absolute_xyz else y + args.get("Y", 0.0)
            nz = args.get("Z", z if absolute_xyz else 0.0) if absolute_xyz else z + args.get("Z", 0.0)
            ne = args.get("E", e if absolute_e else 0.0) if absolute_e else e + args.get("E", 0.0)
            delta_e = ne - e
            move = {"line": event["line"], "x0": x * unit_scale, "y0": y * unit_scale, "x1": nx * unit_scale, "y1": ny * unit_scale, "z": nz * unit_scale, "delta_e": delta_e, "feed": args.get("F", 0.0)}
            distance = math.hypot(move["x1"] - move["x0"], move["y1"] - move["y0"])
            if distance > 0.0001 or abs(delta_e) > 0.0001:
                active_move = delta_e > 0 if uses_extrusion else command in {"G1", "G2", "G3"}
                if active_move:
                    extrusion_moves.append(move)
                    filament_used += max(0.0, delta_e)
                else:
                    travel_moves.append(move)
                coordinates.append((move["x1"], move["y1"]))
            if command in {"G2", "G3"}:
                arcs.append({**move, "direction": "clockwise" if command == "G2" else "counterclockwise", "i": args.get("I", 0.0) * unit_scale, "j": args.get("J", 0.0) * unit_scale, "r": args.get("R", 0.0) * unit_scale})
            x, y, z, e = nx, ny, nz, ne
            max_layer_z = max(max_layer_z, z * unit_scale)
        elif command == "G4":
            milliseconds = args.get("P", args.get("S", 0.0) * 1000.0)
            if milliseconds:
                dwells.append({"line": event["line"], "milliseconds": milliseconds, "x": x * unit_scale, "y": y * unit_scale})
        elif command in {"M104", "M109", "M140", "M190"}:
            temperatures.append({"line": event["line"], "command": command, "target": args.get("S", args.get("R", 0.0)), "raw": event["raw"]})
        elif command in {"M106", "M107"}:
            fan_events.append({"line": event["line"], "command": command, "speed": args.get("S", 0.0 if command == "M107" else 255.0)})
        elif command in {"M486"}:
            object_names.append({"line": event["line"], "raw": event["raw"]})

    output_dir.mkdir(parents=True, exist_ok=True)
    all_points = [(move["x1"], move["y1"]) for move in extrusion_moves + travel_moves]
    if not all_points:
        return []
    min_x = min(point[0] for point in all_points)
    max_x = max(point[0] for point in all_points)
    min_y = min(point[1] for point in all_points)
    max_y = max(point[1] for point in all_points)
    width = max(max_x - min_x, 0.001)
    height = max(max_y - min_y, 0.001)
    scale = 560.0 / max(width, height)
    margin = 20.0

    def project(point):
        px = margin + (point[0] - min_x) * scale
        py = margin + (max_y - point[1]) * scale
        return px, py

    def path_data(moves, limit=20000):
        parts = []
        for move in moves[:limit]:
            x0, y0 = project((move["x0"], move["y0"]))
            x1, y1 = project((move["x1"], move["y1"]))
            parts.append(f"M{fmt(x0)},{fmt(y0)}L{fmt(x1)},{fmt(y1)}")
        return " ".join(parts)

    canvas_w = margin * 2 + width * scale
    canvas_h = margin * 2 + height * scale
    svg = f'''<svg xmlns="http://www.w3.org/2000/svg" width="{fmt(canvas_w)}" height="{fmt(canvas_h)}" viewBox="0 0 {fmt(canvas_w)} {fmt(canvas_h)}">
<rect width="100%" height="100%" fill="#111"/>
<path d="{path_data(travel_moves)}" fill="none" stroke="#666" stroke-width="0.35" opacity="0.45"/>
<path d="{path_data(extrusion_moves)}" fill="none" stroke="#39d353" stroke-width="0.9"/>
</svg>\n'''
    svg_path = output_dir / f"gcode_toolpath_{hashlib.sha256(data).hexdigest()[:12]}.svg"
    svg_path.write_text(svg, encoding="utf-8")
    csv_path = svg_path.with_suffix(".moves.csv")
    with csv_path.open("w", encoding="utf-8") as handle:
        handle.write("line,type,x0,y0,x1,y1,z,delta_e,feed\n")
        for move_type, moves in (("extrusion", extrusion_moves), ("travel", travel_moves)):
            for move in moves:
                handle.write(f"{move['line']},{move_type},{move['x0']},{move['y0']},{move['x1']},{move['y1']},{move['z']},{move['delta_e']},{move['feed']}\n")

    text_candidates = []
    integer_stream = bytes(int(round(point[0])) for point in coordinates if 32 <= round(point[0]) <= 126)
    if len(integer_stream) >= 8:
        text_candidates.append({"encoding": "integer-x-coordinates", "preview": integer_stream[:300].decode("ascii", "replace")})
    comment_joined = "\n".join(item["text"] for item in comments)
    flags = re.findall(r"[A-Za-z0-9_]{2,32}\{[^\r\n}]{3,160}\}", comment_joined + "\n" + "\n".join(item["preview"] for item in text_candidates))
    summary = {
        "commands": len(commands), "extrusion_moves": len(extrusion_moves), "travel_moves": len(travel_moves), "arc_moves": len(arcs),
        "dwell_count": len(dwells), "temperature_events": len(temperatures), "fan_events": len(fan_events), "max_z_mm": round(max_layer_z, 4),
        "estimated_filament_mm": round(filament_used, 4), "bounds_mm": {"x": [round(min_x, 4), round(max_x, 4)], "y": [round(min_y, 4), round(max_y, 4)]},
        "comments": comments[:80], "text_candidates": text_candidates, "flag_candidates": flags,
    }
    json_path = svg_path.with_suffix(".summary.json")
    json_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    return [{
        "kind": "gcode_manufacturing_projection",
        "file": str(path),
        "transform": "gcode-toolpath-projection",
        "source_offset": 0,
        "decoded_text": comment_joined[:1500],
        "decoded_sha256": hashlib.sha256(data).hexdigest(),
        "decoded_size": len(data),
        "exported_path": str(svg_path),
        "csv_exported_path": str(csv_path),
        "summary_exported_path": str(json_path),
        "urls": re.findall(r"https?://[^\s\"'<>]+", comment_joined),
        "flag_candidates": flags,
        "answer_candidate": flags[0] if flags else "",
        "gcode_summary": summary,
        "manual_next_step": "Open the SVG projection and move CSV manually. Hidden writing in manufacturing challenges is often visible only in travel versus extrusion/cutting paths, dwell placement, arc endpoints or decimal coordinate patterns. The projection reconstructs G90/G91, G20/G21 and G92 state, but it is a visualization hypothesis, not a printer simulation; verify arcs, relative extrusion and slicer-specific dialects before attribution.",
    }]
