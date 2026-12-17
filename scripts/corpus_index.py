#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlparse

MODALITY_RULES = [
    ("memory", {"raw", "mem", "dmp", "vmem", "lime", "avml", "aff4", "vmss"}, ["memory", "ram", "volatility", "dump"]),
    ("network", {"pcap", "pcapng", "cap"}, ["pcap", "wireshark", "packet", "traffic", "dns", "http", "ftp", "network"]),
    ("mobile", {"ab", "apk", "dex", "odex"}, ["android", "iphone", "ios", "mobile", "backup", "sms", "contacts", "manifest.db"]),
    ("disk", {"img", "dd", "e01", "ex01", "vmdk", "vhd", "vhdx", "qcow2", "001", "ext4", "ntfs", "vfat"}, ["disk", "partition", "filesystem", "deleted", "usb", "ntfs", "ext4", "fat32", "image"]),
    ("windows", {"evtx", "dat", "lnk", "pf", "pfm", "hve"}, ["registry", "evtx", "windows", "ntuser", "prefetch", "event log"]),
    ("server_linux", {"log", "conf", "sql", "sqlite"}, ["server", "linux", "nginx", "apache", "mysql", "ssh", "auth.log", "syslog", "docker", "kubernetes"]),
    ("program_reverse", {"exe", "dll", "elf", "so", "jar", "class", "pyc"}, ["reverse", "malware", "binary", "decompile", "launcher.exe"]),
    ("stego_media", {"png", "jpg", "jpeg", "gif", "bmp", "wav", "mp3", "mp4", "avi", "mov", "pdf", "docx"}, ["stego", "hidden", "image", "audio", "video", "exif", "picture"]),
    ("database", {"sqlite", "db", "sql"}, ["database", "sqlite", "mysql", "sql"]),
    ("encrypted_archive", {"zip", "rar", "7z", "gz", "xz", "tar"}, ["password", "encrypted", "veracrypt", "bitlocker", "luks", "archive"]),
]

TEXT_EXTENSIONS = {".txt", ".md", ".json", ".xml", ".csv", ".log", ""}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def extension_of(path: Path) -> str:
    suffix = path.suffix.lower().lstrip(".")
    if suffix in {"gz", "xz"} and len(path.suffixes) > 1:
        return path.suffixes[-2].lower().lstrip(".") + "." + suffix
    return suffix


def classify(text: str, extensions: Counter[str]) -> list[str]:
    lowered = text.lower()
    found = []
    for modality, exts, keywords in MODALITY_RULES:
        if extensions.keys() & exts or any(keyword in lowered for keyword in keywords):
            found.append(modality)
    return found or ["other"]


def external_links(text: str) -> list[str]:
    links = re.findall(r"https?://[^\s)\]>\"']+", text)
    cleaned = []
    for link in links:
        host = urlparse(link).netloc.lower()
        if host and "github.com" not in host:
            cleaned.append(link.rstrip(".,;"))
    return cleaned


def clean_readme(text: str, limit: int = 1200) -> str:
    text = re.sub(r"\r\n?", "\n", text)
    text = re.sub(r"[ \t]+", " ", text)
    return text.strip()[:limit]


def scan_ctf_archives(root: Path, hash_small_files: bool = False) -> tuple[list[dict], Counter, Counter]:
    ctfs = root / "ctfs"
    readmes = sorted(ctfs.glob("*/*/*/*/README.md")) if ctfs.exists() else []
    entries = []
    modality_counts = Counter()
    extension_counts = Counter()
    for readme in readmes:
        challenge_dir = readme.parent
        rel = challenge_dir.relative_to(ctfs)
        parts = rel.parts
        if len(parts) != 4:
            continue
        event, year, category, challenge = parts
        try:
            question = clean_readme(readme.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            question = ""
        files = []
        exts = Counter()
        total_size = 0
        for file_path in challenge_dir.rglob("*"):
            if not file_path.is_file() or file_path.name == "README.md":
                continue
            try:
                size = file_path.stat().st_size
            except OSError:
                continue
            ext = extension_of(file_path)
            exts[ext or "no_extension"] += 1
            extension_counts[ext or "no_extension"] += 1
            total_size += size
            item = {
                "path": file_path.relative_to(challenge_dir).as_posix(),
                "size_bytes": size,
                "extension": ext,
            }
            if hash_small_files and size <= 20 * 1024 * 1024:
                try:
                    item["sha256"] = sha256_file(file_path)
                except OSError:
                    pass
            files.append(item)
        combined_text = question + " " + " ".join(item["path"] for item in files)
        modalities = classify(combined_text, exts)
        for modality in modalities:
            modality_counts[modality] += 1
        entries.append(
            {
                "source": "ctf-archives",
                "event": event,
                "year": year,
                "category": category,
                "challenge": challenge,
                "relative_path": rel.as_posix(),
                "modalities": modalities,
                "question_excerpt": question,
                "attachment_count": len(files),
                "attachment_size_bytes": total_size,
                "extensions": dict(exts.most_common()),
                "external_links": external_links(question),
                "files": files,
            }
        )
    return entries, modality_counts, extension_counts


def write_summary(entries: list[dict], modality_counts: Counter, extension_counts: Counter, output: Path) -> None:
    events = Counter(entry["event"] for entry in entries)
    years = Counter(entry["year"] for entry in entries)
    total_size = sum(entry["attachment_size_bytes"] for entry in entries)
    external_only = sum(1 for entry in entries if entry["external_links"] and not entry["attachment_count"])
    lines = [
        "# 公开取证题库索引摘要",
        "",
        f"- 挑战数：{len(entries)}",
        f"- 比赛/组织数：{len(events)}",
        f"- 附件文件数：{sum(entry['attachment_count'] for entry in entries)}",
        f"- 附件体量：{total_size / (1024**3):.2f} GiB",
        f"- 仅外链附件的挑战：{external_only}",
        "",
        "## 题型覆盖",
        "",
        "| 题型 | 挑战数 |",
        "|---|---:|",
    ]
    for name, count in modality_counts.most_common():
        lines.append(f"| {name} | {count} |")
    lines.extend(["", "## 年份分布", "", "| 年份 | 挑战数 |", "|---|---:|"])
    for year, count in sorted(years.items(), reverse=True):
        lines.append(f"| {year} | {count} |")
    lines.extend(["", "## 主要附件格式", "", "| 格式 | 文件数 |", "|---|---:|"])
    for ext, count in extension_counts.most_common(30):
        lines.append(f"| {ext} | {count} |")
    lines.extend(["", "## 挑战数最多的来源", "", "| 比赛/组织 | 挑战数 |", "|---|---:|"])
    for event, count in events.most_common(30):
        lines.append(f"| {event} | {count} |")
    lines.append("")
    output.write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("root", help="corpus data root containing ctfs or a ctf-archives checkout")
    parser.add_argument("--output-dir", default="corpus/index")
    parser.add_argument("--hash-small-files", action="store_true")
    args = parser.parse_args()
    root = Path(args.root).expanduser().resolve()
    output_dir = Path(args.output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    entries, modality_counts, extension_counts = scan_ctf_archives(root, args.hash_small_files)
    jsonl_path = output_dir / "ctf_archive_challenges.jsonl"
    with jsonl_path.open("w", encoding="utf-8") as handle:
        for entry in entries:
            handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
    write_summary(entries, modality_counts, extension_counts, output_dir / "summary.md")
    print(json.dumps({"challenges": len(entries), "modalities": dict(modality_counts), "output_dir": str(output_dir)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
