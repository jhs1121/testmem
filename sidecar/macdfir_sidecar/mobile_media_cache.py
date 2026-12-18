from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

VENDOR_DIR = Path(__file__).resolve().parents[1] / "vendor" / "mobile_media_cache"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def media_file_row(path: Path, root: Path, kind: str, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    try:
        stat = path.stat()
        size = stat.st_size
        digest = sha256_file(path) if size <= 512 * 1024 * 1024 else ""
    except OSError:
        size = 0
        digest = ""
    return {
        "record_type": kind,
        "recovered_file": str(path),
        "file_name": path.name,
        "size_bytes": size,
        "sha256": digest,
        "manual_next_step": "Recovered fragmented mobile/browser cached media is exported as a playable file with hash/size provenance. Review the recovered media directly and use the parser provenance/report JSON to map it back to original cache fragments, byte ranges, URLs and source files before drawing conclusions.",
        **(extra or {}),
    }


def run_mobile_media_cache_recovery(root_path: Path, output_dir: Path, files: list[Path], timeout: int = 180) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    meta: dict[str, Any] = {"chromium_cache": {}, "exoplayer_cache": {}}
    lowered_paths = []
    for path in files[:200000]:
        try:
            lowered_paths.append(str(path.relative_to(root_path)).lower()) if path != root_path else None
        except Exception:
            lowered_paths.append(str(path).lower())
    has_chromium_cache = any("cache_data" in value or "/cache/cache" in value or "chrom" in value and "/cache/" in value for value in lowered_paths)
    has_exo_cache = any(value.endswith(".exo") or "exoplayer" in value or "/exo" in value for value in lowered_paths)
    recovery_root = output_dir / "mobile_media_cache"
    recovery_root.mkdir(parents=True, exist_ok=True)

    chrome_script = VENDOR_DIR / "chromiumcacheprobe.py"
    if has_chromium_cache and chrome_script.exists():
        chrome_out = recovery_root / "chromium"
        try:
            completed = subprocess.run([sys.executable, str(chrome_script), "recover", "-o", str(chrome_out), str(root_path)], capture_output=True, text=True, timeout=timeout)
            (recovery_root / "chromiumcacheprobe.stdout.txt").write_text(completed.stdout or "", encoding="utf-8", errors="replace")
            (recovery_root / "chromiumcacheprobe.stderr.txt").write_text(completed.stderr or "", encoding="utf-8", errors="replace")
            stdout_json = json.loads(completed.stdout) if completed.stdout.strip().startswith("{") else {}
            meta["chromium_cache"] = {"returncode": completed.returncode, "statistics": stdout_json.get("statistics") or {}, "status": stdout_json.get("status") or ""}
            for provenance in chrome_out.rglob("provenance.json"):
                try:
                    provenance_data = json.loads(provenance.read_text(encoding="utf-8", errors="replace"))
                except Exception:
                    provenance_data = {}
                for clip in provenance_data.get("clips") or []:
                    clip_path = provenance.parent / str(clip.get("file") or "")
                    if clip_path.exists():
                        rows.append(media_file_row(clip_path, root_path, "mobile_chromium_cached_video", {"resource_group": clip.get("resource_group", ""), "fragment_count": len(clip.get("sources") or clip.get("fragments") or []), "provenance_json": str(provenance), "cache_statistics": stdout_json.get("statistics") or {}}))
                rows.append({"record_type": "mobile_chromium_cache_provenance", "provenance_json": str(provenance), "source_count": len(provenance_data.get("sources") or {}), "clip_count": len(provenance_data.get("clips") or []), "manual_next_step": "provenance.json maps every rebuilt video to original Chromium Simple Cache fragments, URLs, byte ranges and SHA256 values. Use it before interpreting partial/incomplete cached video."})
        except Exception as exc:
            meta["chromium_cache"] = {"error": str(exc)[:500]}

    exo_script = VENDOR_DIR / "exoprobe.py"
    if has_exo_cache and exo_script.exists():
        exo_out = recovery_root / "exoplayer"
        try:
            completed = subprocess.run([sys.executable, str(exo_script), "rejoin", "-o", str(exo_out), str(root_path)], capture_output=True, text=True, timeout=timeout)
            (recovery_root / "exoprobe.stdout.txt").write_text(completed.stdout or "", encoding="utf-8", errors="replace")
            (recovery_root / "exoprobe.stderr.txt").write_text(completed.stderr or "", encoding="utf-8", errors="replace")
            report_path = exo_out / "report.json"
            report_rows = json.loads(report_path.read_text(encoding="utf-8", errors="replace")) if report_path.exists() else []
            meta["exoplayer_cache"] = {"returncode": completed.returncode, "report_rows": len(report_rows), "written": sum(1 for row in report_rows if row.get("status") == "written")}
            for report in report_rows:
                if report.get("status") != "written" or not report.get("file"):
                    continue
                candidate = exo_out / str(report.get("folder") or "") / str(report.get("file"))
                if candidate.exists():
                    rows.append(media_file_row(candidate, root_path, "mobile_exoplayer_cached_media", {"cache_key": str(report.get("key") or report.get("item") or ""), "cache_folder": str(report.get("folder") or ""), "report_json": str(report_path), "cache_bytes": report.get("bytes", ""), "kind": report.get("kind", "")}))
            if report_path.exists():
                rows.append({"record_type": "mobile_exoplayer_cache_provenance", "report_json": str(report_path), "report_rows": len(report_rows), "manual_next_step": "exoprobe report.json maps rejoined DASH/HLS/ExoPlayer media back to cache keys, pieces and missing-start states. Incomplete cache records are not presented as complete playback evidence."})
        except Exception as exc:
            meta["exoplayer_cache"] = {"error": str(exc)[:500]}
    return rows, meta
