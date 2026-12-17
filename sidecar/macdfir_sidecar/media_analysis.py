from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from .db import connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job
from .toolchain import tool_python

RUNNER_TEMPLATE = r'''
import json
import os
import string
import traceback

target_path = __TARGET_PATH__
rows_output = __ROWS_OUTPUT__
output_dir = __OUTPUT_DIR__
mode = __MODE__
max_files = int(__MAX_FILES__)

result = {"ok": False, "error": "", "files": 0, "rows": 0}
try:
    from PIL import Image
    rows = []
    seen = 0
    printable = set(bytes(string.printable, "ascii"))

    def image_paths():
        if os.path.isfile(target_path):
            yield target_path
            return
        for root, _, files in os.walk(target_path):
            for name in files:
                if name.lower().endswith((".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tif", ".tiff", ".webp")):
                    yield os.path.join(root, name)

    def add_exif(path, image):
        exif = image.getexif()
        row = {"file": path, "format": image.format, "width": image.width, "height": image.height, "mode": image.mode}
        for tag_id, value in exif.items():
            try:
                row[f"exif_{tag_id}"] = value if isinstance(value, (str, int, float)) else repr(value)
            except Exception:
                pass
        gps = exif.get_ifd(0x8825) if hasattr(exif, "get_ifd") else {}
        if gps:
            row["gps_raw"] = {str(k): repr(v) for k, v in gps.items()}
        rows.append(row)

    def analyze_lsb(path, image):
        rgb = image.convert("RGB")
        pixels = list(rgb.getdata())
        channels = list(zip(*pixels))
        row = {"file": path, "format": image.format, "width": image.width, "height": image.height, "pixel_count": len(pixels)}
        bits = []
        for channel_name, values in zip(["red", "green", "blue"], channels):
            lsb = [value & 1 for value in values]
            ones = sum(lsb)
            total = len(lsb)
            transitions = sum(1 for index in range(1, total) if lsb[index] != lsb[index - 1])
            row[f"{channel_name}_lsb_one_ratio"] = round(ones / total, 6) if total else 0
            row[f"{channel_name}_lsb_transition_ratio"] = round(transitions / max(1, total - 1), 6)
            if channel_name == "red":
                bits = lsb[:min(len(lsb), 32768)]
                plane = bytes(255 if bit else 0 for bit in lsb)
                plane_path = os.path.join(output_dir, f"bitplane_red_{os.path.basename(path)}.png".replace("/", "_"))
                plane_image = Image.frombytes("L", rgb.size, plane)
                plane_image.save(plane_path)
                row["red_lsb_bitplane"] = plane_path
        extracted = bytearray()
        for index in range(0, len(bits) - 7, 8):
            byte = 0
            for bit in bits[index:index + 8]:
                byte = (byte << 1) | bit
            extracted.append(byte)
        printable_count = sum(1 for byte in extracted if byte in printable)
        row["red_lsb_extracted_preview"] = bytes(extracted[:160]).decode("utf-8", "replace")
        row["red_lsb_printable_ratio"] = round(printable_count / len(extracted), 6) if extracted else 0
        rows.append(row)

    for path in image_paths():
        if seen >= max_files:
            break
        try:
            with Image.open(path) as image:
                if mode == "exif":
                    add_exif(path, image)
                else:
                    analyze_lsb(path, image)
                seen += 1
        except Exception as exc:
            rows.append({"file": path, "error": str(exc)})
    with open(rows_output, "w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    result["files"] = seen
    result["rows"] = len(rows)
    result["ok"] = True
except Exception as exc:
    result["error"] = str(exc)
    result["traceback"] = traceback.format_exc()
print(json.dumps(result, ensure_ascii=False))
'''


def run_media_analysis(case_path: str, evidence_id: int, mode: str = "exif", timeout: int = 1200, max_files: int = 1000) -> dict[str, Any]:
    if mode not in {"exif", "steg"}:
        raise ValueError("mode 必须是 exif 或 steg")
    evidence = get_evidence(case_path, evidence_id)
    target = Path(evidence["path"]).expanduser().resolve()
    python = tool_python("media-tools")
    if not python:
        raise RuntimeError("Media Analysis Tools 未安装，请先在环境中心安装")
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, f"media:{mode}", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    rows_path = output_dir / "rows.jsonl"
    update_job(conn, job_id, status="running", progress=10, message=f"执行媒体 {mode} 分析")
    runner = output_dir / "media_runner.py"
    source = (
        RUNNER_TEMPLATE
        .replace("__TARGET_PATH__", repr(str(target)))
        .replace("__ROWS_OUTPUT__", repr(str(rows_path)))
        .replace("__OUTPUT_DIR__", repr(str(output_dir)))
        .replace("__MODE__", repr(mode))
        .replace("__MAX_FILES__", repr(int(max_files)))
    )
    runner.write_text(source, encoding="utf-8")
    command = [str(python), str(runner)]
    (output_dir / "command.json").write_text(json.dumps(command, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        completed = subprocess.run(command, text=True, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        update_job(conn, job_id, status="failed", progress=100, message="执行超时", error=f"超过 {timeout} 秒")
        return {"job_id": job_id, "status": "failed", "error": f"超过 {timeout} 秒"}
    (output_dir / "stdout.txt").write_text(completed.stdout, encoding="utf-8", errors="replace")
    (output_dir / "stderr.txt").write_text(completed.stderr, encoding="utf-8", errors="replace")
    try:
        runner_result = json.loads(completed.stdout.strip().splitlines()[-1]) if completed.stdout.strip() else {}
    except json.JSONDecodeError:
        runner_result = {}
    if completed.returncode != 0 or not runner_result.get("ok"):
        error = runner_result.get("error") or completed.stderr.strip() or completed.stdout.strip() or f"退出码 {completed.returncode}"
        update_job(conn, job_id, status="failed", progress=100, message="媒体分析失败", error=error[-4000:])
        return {"job_id": job_id, "status": "failed", "error": error[-4000:]}
    row_count = int(runner_result.get("rows", 0))
    cur = conn.execute(
        """
        INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
        VALUES(?,?,?,?,?,?,?,?,?,?)
        """,
        (
            case_id,
            evidence_id,
            job_id,
            "media_analysis",
            "media-tools",
            "EXIF" if mode == "exif" else "LSB Steganography",
            row_count,
            str(rows_path),
            utc_now(),
            json.dumps({"mode": mode, "files": runner_result.get("files", 0)}, ensure_ascii=False),
        ),
    )
    conn.commit()
    result = {"artifact_id": int(cur.lastrowid), "row_count": row_count, "files": runner_result.get("files", 0)}
    update_job(conn, job_id, status="completed", progress=100, message=f"完成，{row_count} 行媒体分析结果", result=result)
    return {"job_id": job_id, "status": "completed", **result}
