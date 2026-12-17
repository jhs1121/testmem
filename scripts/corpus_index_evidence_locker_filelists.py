#!/usr/bin/env python3
from __future__ import annotations

import argparse
import concurrent.futures
import json
import re
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path

import pyarrow.parquet as pq

BASE = "https://theevidencelocker.github.io/file_listing/"
ROOT = Path("/tmp/public-forensic-corpus/evidence-locker-filelists")
OUT = Path(__file__).resolve().parents[1] / "corpus" / "evidence_locker_filelist_index.json"
HIGH_VALUE = re.compile(
    r"sms\.db|callhistory|addressbook|whatsapp|signal|telegram|wechat|chrome|safari|firefox|history|browser|locationd|cache_encrypted|knowledgec|"
    r"keychain|ntuser\.dat|sam$|system$|security$|software$|\.evtx|prefetch|usrclass\.dat|mft|usn|bitlocker|"
    r"passwd$|shadow$|auth\.log|syslog|bash_history|zsh_history|mysql|binlog|docker|kube|"
    r"\.pcap|\.pcapng|\.eml|\.pst|\.ost|\.sqlite|\.db$|\.plist|photos\.sqlite|notes\.sqlite|healthdb",
    re.I,
)
MEDIA_EXTENSIONS = {".jpg", ".jpeg", ".png", ".heic", ".mp4", ".mov", ".wav", ".mp3", ".webp", ".gif"}


def download(item: dict) -> tuple[str, Path, str]:
    name = item["file"]
    target = ROOT / name
    if target.exists() and target.stat().st_size > 1024:
        return name, target, "cached"
    url = BASE + urllib.parse.quote(name)
    tmp = target.with_suffix(target.suffix + ".part")
    request = urllib.request.Request(url, headers={"User-Agent": "MacDFIR-corpus/1.0"})
    with urllib.request.urlopen(request, timeout=120) as response, tmp.open("wb") as output:
        while chunk := response.read(1024 * 1024):
            output.write(chunk)
    tmp.replace(target)
    return name, target, "downloaded"


def summarize(path: Path) -> dict:
    parquet = pq.ParquetFile(path)
    rows_total = int(parquet.metadata.num_rows or 0)
    extensions = Counter()
    categories = Counter()
    total_file_bytes = 0
    file_count = 0
    directory_count = 0
    notable = []
    largest = []
    min_time = ""
    max_time = ""
    source = ""
    for row_group in range(parquet.num_row_groups):
        table = parquet.read_row_group(row_group)
        for row in table.to_pylist():
            source = source or str(row.get("Evidence Source") or "")
            is_file = int(row.get("Is File") or 0)
            entry = str(row.get("Entry Path") or "")
            size = int(row.get("File Size") or 0)
            ext = str(row.get("File Extension") or "").lower()
            if is_file:
                file_count += 1
                total_file_bytes += size
                extensions[ext or "no_extension"] += 1
                if ext in MEDIA_EXTENSIONS:
                    categories["media"] += 1
                if HIGH_VALUE.search(entry):
                    categories["high_value"] += 1
                    if len(notable) < 300:
                        notable.append({"path": entry, "size_bytes": size})
                if len(largest) < 30:
                    largest.append({"path": entry, "size_bytes": size})
                    largest.sort(key=lambda item: item["size_bytes"], reverse=True)
                elif size > largest[-1]["size_bytes"]:
                    largest[-1] = {"path": entry, "size_bytes": size}
                    largest.sort(key=lambda item: item["size_bytes"], reverse=True)
            else:
                directory_count += 1
            modified = str(row.get("Modified") or "")
            if modified:
                min_time = modified if not min_time or modified < min_time else min_time
                max_time = modified if not max_time or modified > max_time else max_time
    return {
        "filelist": path.name,
        "evidence_source": source,
        "rows_total": rows_total,
        "file_count": file_count,
        "directory_count": directory_count,
        "file_bytes_total": total_file_bytes,
        "extension_counts": dict(extensions.most_common(40)),
        "category_counts": dict(categories.most_common()),
        "modified_time_range": [min_time, max_time],
        "notable_paths": notable,
        "largest_files": largest[:30],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--parse-only", action="store_true")
    args = parser.parse_args()
    root_manifest = json.loads(urllib.request.urlopen("https://theevidencelocker.github.io/file_listing/file_list.json", timeout=30).read().decode("utf-8"))
    ROOT.mkdir(parents=True, exist_ok=True)
    downloaded = []
    if args.parse_only:
        downloaded = [(item["file"], ROOT / item["file"], "cached") for item in root_manifest]
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
            futures = [pool.submit(download, item) for item in root_manifest]
            for future in concurrent.futures.as_completed(futures):
                try:
                    result = future.result()
                    downloaded.append(result)
                    print(json.dumps({"file": result[0], "status": result[2]}), flush=True)
                except Exception as exc:
                    print(json.dumps({"error": str(exc)[:500]}), flush=True)
    summaries = []
    errors = []
    for name, path, _status in sorted(downloaded):
        try:
            summary = summarize(path)
            summaries.append(summary)
            print(json.dumps({"file": name, "rows": summary["rows_total"], "files": summary["file_count"]}), flush=True)
        except Exception as exc:
            errors.append({"file": name, "error": str(exc)[:1000]})
    output = {
        "source": "the-evidence-locker-file-listings",
        "filelist_count": len(summaries),
        "total_inventory_rows": sum(row["rows_total"] for row in summaries),
        "total_files": sum(row["file_count"] for row in summaries),
        "total_file_bytes": sum(row["file_bytes_total"] for row in summaries),
        "errors": errors,
        "filelists": summaries,
    }
    OUT.write_text(json.dumps(output, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({key: output[key] for key in ["filelist_count", "total_inventory_rows", "total_files", "total_file_bytes"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
