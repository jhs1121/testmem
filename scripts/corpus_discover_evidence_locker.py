#!/usr/bin/env python3
from __future__ import annotations

import json
import re
import urllib.request
from collections import Counter
from pathlib import Path

BASE = "https://theevidencelocker.github.io/"
OUT = Path(__file__).resolve().parents[1] / "corpus" / "evidence_locker_index.json"


def parse_size(value: str) -> int:
    match = re.match(r"\s*([0-9.]+)\s*([KMGT]?i?B)\s*$", value or "", re.I)
    if not match:
        return 0
    number = float(match.group(1))
    unit = match.group(2).upper().replace("IB", "B")
    scale = {"B": 1, "KB": 1000, "MB": 1000**2, "GB": 1000**3, "TB": 1000**4}.get(unit, 1)
    return int(number * scale)


def modality(row: dict) -> list[str]:
    text = " ".join(str(row.get(key) or "") for key in ["os", "category", "evidenceName", "event", "author"]).lower()
    found = []
    rules = [
        ("mobile", ["android", "ios", "iphone", "mobile", "cellebrite", "ufdr", "adb"]),
        ("memory", ["memory", "ram", ".dmp", ".raw", ".vmem", "memdump"]),
        ("network", ["pcap", "network", "packet"]),
        ("windows", ["windows", "e01", "evtx", "registry"]),
        ("macos_host", ["macos", "mac os", "sequoia", "apfs", "macbook"]),
        ("server_linux", ["linux", "ubuntu", "debian", "server", "hdfs"]),
        ("email", ["email", "pst", "ost", "mbox"]),
        ("disk", ["disk", "image", "e01", "dd", "usb"]),
        ("cloud", ["cloud", "google takeout", "aws", "azure", "o365"]),
    ]
    for name, tokens in rules:
        if any(token in text for token in tokens):
            found.append(name)
    return found or ["other"]


def main() -> int:
    data = json.loads(urllib.request.urlopen(BASE + "data.json", timeout=30).read().decode("utf-8"))
    listing_manifest = json.loads(urllib.request.urlopen(BASE + "file_listing/file_list.json", timeout=30).read().decode("utf-8"))
    rows = []
    counts = Counter()
    categories = Counter()
    total_bytes = 0
    for row in data:
        item = {
            "source": "the-evidence-locker",
            "year": row.get("year"),
            "author": row.get("author", ""),
            "os": row.get("os", ""),
            "category": row.get("category", ""),
            "evidence_name": row.get("evidenceName", ""),
            "evidence_url": row.get("evidenceUrl", ""),
            "file_size_text": row.get("filesize", ""),
            "size_bytes_estimate": parse_size(str(row.get("filesize", ""))),
            "password": row.get("password", ""),
            "hash": row.get("hash", ""),
            "event": row.get("event", ""),
            "info_url": row.get("infoUrl", ""),
        }
        item["modalities"] = modality(item)
        for name in item["modalities"]:
            counts[name] += 1
        categories[item["category"] or "unknown"] += 1
        total_bytes += item["size_bytes_estimate"]
        rows.append(item)
    output = {
        "source": "the-evidence-locker",
        "url": BASE,
        "dataset_count": len(rows),
        "size_bytes_estimate_total": total_bytes,
        "modality_counts": dict(counts.most_common()),
        "category_counts": dict(categories.most_common()),
        "file_listing_manifest_count": len(listing_manifest),
        "file_listing_manifest": listing_manifest,
        "datasets": rows,
    }
    OUT.write_text(json.dumps(output, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({key: output[key] for key in ["dataset_count", "size_bytes_estimate_total", "modality_counts", "file_listing_manifest_count"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
