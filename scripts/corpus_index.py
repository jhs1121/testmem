#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import gzip
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlparse

MODALITY_RULES = [
    ("memory", {"raw", "mem", "dmp", "vmem", "lime", "avml", "aff4", "vmss"}, ["memory", "ram", "volatility", "dump", "内存"]),
    ("network", {"pcap", "pcapng", "cap"}, ["pcap", "wireshark", "packet", "traffic", "dns", "http", "ftp", "network", "流量", "抓包", "数据包"]),
    ("email", {"eml", "mbox", "pst", "ost", "msg"}, ["email", "e-mail", "邮件", "outlook", "pst", "ost", "inbox", "mailbox"]),
    ("ics_ot", set(), ["modbus", "iec104", "iec-104", "iec 104", "opc ua", "opcua", "mqtt", "scada", "ics", "industrial control", "goose", "bacnet", "profinet", "s7comm", "dnp3", "ethernet/ip", "工控", "工业控制", "plc", "泵站", "水厂", "寄存器"]),
    ("mobile", {"ab", "apk", "dex", "odex"}, ["android", "iphone", "ios", "mobile", "backup", "sms", "contacts", "manifest.db", "手机", "移动端", "安卓", "华为", "苹果", "微信"]),
    ("disk", {"img", "dd", "e01", "ex01", "vmdk", "vhd", "vhdx", "qcow2", "001", "ext4", "ntfs", "vfat"}, ["disk", "partition", "filesystem", "deleted", "usb", "ntfs", "ext4", "fat32", "image", "磁盘", "硬盘", "u盘", "分区", "镜像", "删除文件"]),
    ("macos_host", {"plist", "tracev3"}, ["macos", "mac os", "apfs", "unified log", "spotlight", "tcc", "launchagent", "苹果电脑", "苹果主机"]),
    ("windows", {"evtx", "dat", "lnk", "pf", "pfm", "hve"}, ["registry", "evtx", "windows", "ntuser", "prefetch", "event log", "注册表", "事件日志"]),
    ("vehicle", {"asc", "blf", "trc"}, ["vehicle", "can bus", "canbus", "candump", "ecu", "automotive", "汽车", "车联网", "can 总线", "uds"]),
    ("drone", {"srt", "dat"}, ["dji", "drone", "uav", "flightrecord", "flight record", "无人机", "飞控", "飞行记录"]),
    ("iot", set(), ["iot", "internet of things", "botnet", "smart home", "raspberry pi", "firmware", "router", "sensor", "物联网", "固件"]),
    ("cloud", set(), ["cloudtrail", "aws", "azure", "gcp", "cloud forensic", "cloud log", "kubernetes", "container escape", "云计算", "云取证"]),
    ("server_linux", {"log", "conf", "sql", "sqlite"}, ["server", "linux", "nginx", "apache", "mysql", "ssh", "auth.log", "syslog", "docker", "kubernetes", "服务器", "运维", "应急响应", "网站"]),
    ("program_reverse", {"exe", "dll", "elf", "so", "jar", "class", "pyc"}, ["reverse", "malware", "binary", "decompile", "launcher.exe", "逆向", "恶意程序", "病毒", "木马", "勒索"]),
    ("stego_media", {"png", "jpg", "jpeg", "gif", "bmp", "wav", "mp3", "mp4", "avi", "mov", "pdf", "docx"}, ["stego", "hidden", "image", "audio", "video", "exif", "picture", "隐写", "图片", "音频", "视频", "深伪"]),
    ("database", {"sqlite", "db", "sql"}, ["database", "sqlite", "mysql", "sql", "数据库", "数据安全"]),
    ("encrypted_archive", {"zip", "rar", "7z", "gz", "xz", "tar"}, ["password", "encrypted", "veracrypt", "bitlocker", "luks", "archive", "压缩", "加密", "口令", "密码"]),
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
        try:
            host = urlparse(link).netloc.lower()
        except ValueError:
            continue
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


def inventory_files(challenge_dir: Path, hash_small_files: bool = False, max_files: int = 1000) -> tuple[list[dict], Counter, int]:
    files = []
    exts = Counter()
    total_size = 0
    candidates = [challenge_dir] if challenge_dir.is_file() else challenge_dir.rglob("*")
    for file_path in candidates:
        if len(files) >= max_files:
            break
        if not file_path.is_file() or ".git" in file_path.parts or file_path.name == "README.md":
            continue
        try:
            size = file_path.stat().st_size
        except OSError:
            continue
        ext = extension_of(file_path)
        exts[ext or "no_extension"] += 1
        total_size += size
        item = {"path": file_path.relative_to(challenge_dir).as_posix(), "size_bytes": size, "extension": ext}
        if hash_small_files and size <= 20 * 1024 * 1024:
            try:
                item["sha256"] = sha256_file(file_path)
            except OSError:
                pass
        files.append(item)
    return files, exts, total_size


def read_question(challenge_dir: Path) -> str:
    for name in ["README.md", "readme.md", "README.txt", "challenge.md", "description.txt"]:
        path = challenge_dir / name
        if path.exists() and path.is_file():
            try:
                return clean_readme(path.read_text(encoding="utf-8", errors="replace"))
            except OSError:
                return ""
    return ""


def generic_challenge_dirs(repo: Path) -> list[tuple[str, str, str, Path]]:
    name = repo.name
    rows = []
    def add(event: str, year: str, category: str, path: Path) -> None:
        if path.is_dir() and any(child.is_file() for child in path.rglob("*") if ".git" not in child.parts):
            rows.append((event, year, category, path))
    if name == "cyber-open-2022":
        for path in sorted((repo / "forensics").glob("*")):
            add("US Cyber Open", "2022", "forensics", path)
    elif name == "bloodcode-ctf":
        for category in ["Digital_Forensics", "Steganography", "Reverse_Engineering", "Networking"]:
            for path in sorted((repo / category).glob("*")):
                add("BloodCodeCTF", "", category, path)
    elif name.startswith("ctf-archives-cn-"):
        slug = name.removeprefix("ctf-archives-cn-").strip("-")
        year = slug[:4] if slug[:4].isdigit() else ""
        title = f"CTF-Archives China {slug.upper()}"
        evidence_exts = {".zip", ".rar", ".7z", ".pcap", ".pcapng", ".cap", ".apk", ".bin", ".img", ".dd", ".e01", ".raw", ".mem", ".dmp", ".exe", ".elf", ".png", ".jpg", ".jpeg", ".wav", ".mp4", ".xlsx", ".docx", ".pdf", ".eml", ".pst", ".ost", ".db", ".sqlite", ".log", ".evtx"}
        attachment_dirs = [child for child in sorted(repo.iterdir()) if child.is_dir() and child.name.lower().startswith("attachments")]
        if attachment_dirs:
            for child in attachment_dirs:
                for file_path in sorted(child.rglob("*")):
                    if file_path.is_file() and ".git" not in file_path.parts:
                        rows.append((title, year, "domestic-ctf", file_path))
        else:
            skip_names = {".git", ".github", "img", "images", "assets", "asset"}
            for child in sorted(repo.iterdir()):
                if child.name in skip_names or child.name.startswith("."):
                    continue
                if child.is_file():
                    if child.suffix.lower() in evidence_exts:
                        rows.append((title, year, "domestic-ctf", child))
                    continue
                grandchildren = [item for item in sorted(child.iterdir()) if not item.name.startswith(".") and item.name not in skip_names]
                if not grandchildren:
                    rows.append((title, year, "domestic-ctf", child))
                    continue
                for item in grandchildren:
                    if item.is_dir():
                        rows.append((title, year, "domestic-ctf", item))
                    elif item.suffix.lower() in evidence_exts:
                        rows.append((title, year, "domestic-ctf", item))
    elif name == "ctf-dfir-steganography":
        for path in sorted(repo.glob("*.zip")):
            rows.append(("DFIR Steganography CTF", "", "stego_media", path))
    elif name == "hi-cyber-con-2026":
        for category_dir in sorted(child for child in repo.iterdir() if child.is_dir() and child.name not in {".git", "assets"}):
            for path in sorted(category_dir.iterdir()):
                if path.is_dir():
                    add("HI Cyber Con CTF", "2026", category_dir.name.lower(), path)
    elif name == "pascalctf-2026":
        for path in sorted(repo.iterdir()):
            if path.is_dir() and re.match(r"^(ai|crypto|misc|pwn|quiz|rev|web)\d+", path.name):
                category = re.match(r"^[a-z]+", path.name).group(0)
                add("PascalCTF", "2026", category, path)
    elif name == "dcsg-2026-dfir":
        rows.append(("DEF CON SG DFIR Challenge", "2026", "dfir-ransomware", repo / "chall-files"))
        rows.append(("DEF CON SG DFIR Challenge Solution", "2026", "writeup", repo / "solution"))
    elif name == "questcon-2025-forensics":
        for path in sorted(repo.glob("Challenge*")):
            add("QuestCON Forensics", "2025", "forensics", path)
    elif name == "dirty-ledger-case":
        rows.append(("Dirty Ledger Digital Forensics Case", "2025", "financial-dfir", repo / "evidence"))
    elif name == "cyber-apocalypse-2026-writeups":
        for path in sorted(repo.iterdir()):
            if path.is_dir() and re.match(r"^\d+", path.name):
                add("HackTheBox Cyber Apocalypse Writeups", "2026", "ctf-writeup", path)
    elif name == "nullorigin-2026-writeups":
        for category_dir in sorted(child for child in repo.iterdir() if child.is_dir() and child.name != ".git"):
            for path in sorted(category_dir.iterdir()):
                if path.is_dir() or path.suffix.lower() == ".md":
                    add("NullOrigin CTF Writeups", "2026", category_dir.name.lower(), path)
    elif name == "nciipc-pentathon-1":
        for category in ["Forensics", "Reversing", "OT", "Mobile"]:
            base = repo / category
            if base.exists():
                for path in sorted(base.iterdir()):
                    if path.is_dir() or path.suffix.lower() in {".md", ".zip", ".pcap"}:
                        add("NCIIPC Pentathon", "2025", category.lower(), path)
    elif name == "el-caballo-network-forensics":
        for path in sorted(repo.glob("*.pcap")):
            rows.append(("UAX Network Forensics Practice", "2026", "network", path))
    elif name == "awesome-aigc-image-detection":
        rows.append(("AI-Generated Image Detection Resources", "", "ai_image_detection", repo / "README.md"))
    elif name == "cifake-alok":
        rows.append(("CIFAKE AI Image Detector", "", "ai_image_detection", repo))
    elif name == "br-gen":
        rows.append(("BR-Gen Localized AI Generation Dataset Code", "2026", "ai_image_detection", repo))
    elif name == "dji-flightrecord-parsinglib":
        rows.append(("DJI FlightRecord Parsing Library", "", "drone_tooling", repo))
    elif name == "dji-data-parser":
        rows.append(("DJI Drone Data Parser", "", "drone_tooling", repo))
    elif name == "dji-mavic-forensics-case":
        rows.append(("DJI Mavic Air Flight Forensics Case Study", "", "drone_forensics", repo))
    elif name == "carhackingvillagectf":
        rows.append(("Car Hacking Village CTF", "", "vehicle_can", repo / "notebooks" / "recorded.log"))
        rows.append(("Car Hacking Village CTF", "", "vehicle_can", repo / "3PO"))
    elif name == "chv-ctf-2022-writeup":
        for path in sorted(repo.glob("*.md")):
            rows.append(("Car Hacking Village DEF CON 30", "2022", "vehicle-hardware-writeup", path))
        for path in sorted((repo / "assets").glob("*")):
            rows.append(("Car Hacking Village DEF CON 30", "2022", "vehicle-hardware-evidence", path))
    elif name == "audio-codecs-samples":
        for path in sorted((repo / "PCAPs").glob("*.pcap")):
            rows.append(("Audio Codec RTP Forensics", "", "network-media", path))
    elif name == "defcon2019-dfir-ctf":
        for path in sorted(repo.glob("*")):
            if path.is_dir() and path.name not in {".git", ".github"}:
                add("DEF CON 2019 DFIR CTF", "2019", "dfir", path)
    elif name == "exif-sample-meta-data":
        for path in sorted(repo.glob("*.jpg")):
            rows.append(("EXIF Metadata Samples", "", "stego_media", path))
        for child in sorted(repo.glob("*")):
            if child.is_dir() and child.name not in {".git", ".github"}:
                add("EXIF Metadata Samples", "", "stego_media", child)
    elif name == "linux-dfir-ctf-challenge":
        for path in sorted(repo.glob("Challenge-*")):
            add("Linux DFIR CTF Challenges", "", "server_linux", path)
    elif name == "dual-baseline-memory-corpus":
        rows.append(("Dual-Baseline Memory Forensics Corpus", "2027", "memory", repo / "corpus"))
    elif name == "dfir-ctfs-and-challenges":
        rows.append(("DFIR CTF Master Links", "", "index", repo / "README.md"))
    elif name == "wannacry-memory-sample":
        rows.append(("WannaCry Memory Sample Tooling", "", "memory", repo))
    elif name == "linux-altview-samples":
        for path in sorted(repo.glob("vm-*/dumps/*.elf")):
            rows.append(("Linux AltView Memory Samples", "2026", "memory", path))
    elif name == "dfir-labs":
        for path in sorted(repo.glob("*")):
            if path.is_dir() and path.name not in {".git", ".github"}:
                add("Azr43lKn1ght DFIR Labs", "", "dfir", path)
    elif name == "noisefest-ctf-2023":
        for path in sorted((repo / "PCAP").glob("*.pcap")):
            rows.append(("GreyNoise NoiseFest CTF", "2023", "network-forensics", path))
    elif name == "malware-traffic-analysis-net":
        for path in sorted(repo.glob("*.pcap")):
            rows.append(("Malware Traffic Analysis PCAP Archive", "", "network", path))
    elif name == "malware-traffic-analysis-pcaps":
        for path in sorted(repo.rglob("*.pcap")):
            if ".git" not in path.parts:
                rows.append(("Malware Traffic Analysis PCAPs", "", "network", path))
    elif name == "emreekin-ics-pcaps":
        for path in sorted(repo.rglob("*.pcap")):
            if ".git" not in path.parts:
                rows.append(("ICS/OT Public PCAP Repository", "", "ics_ot", path))
    elif name == "networkforensics-book":
        for path in sorted(repo.rglob("*.pcap")):
            if ".git" not in path.parts:
                rows.append(("Hands-On Network Forensics Book", "", "network", path))
    elif name in {"athackctf-2025-challenges", "athackctf-2026-challenges"}:
        for category_dir in sorted(child for child in repo.iterdir() if child.is_dir() and child.name not in {".git", ".github"}):
            for path in sorted(category_dir.iterdir()):
                add("atHACK CTF", "2025" if "2025" in name else "2026", category_dir.name, path)
    elif name == "cybertalents-digital-forensics-ctfs":
        for category_dir in sorted(child for child in repo.iterdir() if child.is_dir() and child.name in {"Basic", "Easy", "Medium", "Hard"}):
            for path in sorted(category_dir.iterdir()):
                if path.is_dir() or path.suffix.lower() in {".md", ".txt"}:
                    add("CyberTalents Digital Forensics", "", category_dir.name, path)
    elif name == "ics-datasets-downloaded":
        for path in sorted(repo.glob("*")):
            if path.is_dir():
                add("ICS/OT Public PCAP Datasets", "", "ics-ot-network", path)
    elif name == "frankwxu-digital-forensics-lab":
        for path in sorted(repo.glob("*")):
            if path.is_dir() and path.name not in {".git", ".github"}:
                add("Frank Xu Digital Forensics Labs", "", "digital-forensics", path)
    elif name == "vonderchild-digital-forensics-lab":
        for path in sorted(repo.glob("Lab *")):
            add("FAST NUCES DF Lab", "2023", "digital-forensics", path)
    elif name == "watchlist-ctf":
        for path in sorted((repo / "2026").glob("*/*")):
            add("Watchlist CTF", "2026", path.parent.name, path)
    elif name == "joshbrunty-ctf-training":
        for category in ["06-Forensics", "05-Networking-and-Packet-Analysis", "07-Reverse-Engineering"]:
            base = repo / category
            if base.exists():
                add("CTF Training", "", category, base)
    elif name == "maloy-pcap-ctf":
        for path in sorted(repo.glob("*/*.pcap")):
            rows.append(("MALOY PCAP CTF", "", path.parent.name, path))
    elif name == "isaac-ctf-writeups":
        writeups = repo / "writeups"
        for path in sorted(writeups.rglob("*.md")):
            rel = path.relative_to(writeups)
            platform = rel.parts[0] if len(rel.parts) > 1 else "writeups"
            category = rel.parts[1] if len(rel.parts) > 2 else "dfir"
            rows.append((f"{platform.title()} Public Writeups", "", category, path))
    elif name == "htb-sherlocks-writeups":
        for path in sorted(repo.glob("*")):
            if path.is_dir() and path.name not in {".git", "assets"}:
                add("HackTheBox Sherlocks Public Writeups", "", "dfir", path)
    elif name == "htb-writeups":
        sherlocks = repo / "sherlocks"
        if sherlocks.exists():
            rows.append(("HackTheBox Sherlocks Index", "", "index", sherlocks / "README.md"))
    elif name == "tim-barc-ctf-writeups":
        writeups = repo / "writeups"
        if writeups.exists():
            for path in sorted(writeups.glob("*.pdf")):
                rows.append(("CyberDefenders Writeups", "", "writeup", path))
    elif name == "redhat-df-ctf-lab":
        for path in sorted(repo.glob("*")):
            if path.name != ".git":
                add("RedHat DF CTF Lab", "", "forensics", path)
    elif name == "abiral-digital-forensics-labs":
        for path in sorted(repo.glob("Lab *")):
            add("Abiral DF Labs", "", "digital-forensics", path)
    elif name == "jond4242-digital-forensics-lab":
        evidence = repo / "evidence"
        if evidence.exists():
            for path in sorted(evidence.glob("*")):
                add("JonD4242 DF Lab", "", "digital-forensics", path)
    elif name == "duke-df-lab-writeups":
        for path in sorted(repo.glob("Lab-*")):
            add("Duke DF Labs", "", "writeup", path)
    elif name == "df-lab-manual":
        for path in sorted(repo.glob("[0-9][0-9]_*")):
            add("DF Lab Manual", "", "training", path)
    elif name.startswith("dfrws") and name.endswith("-challenge"):
        year = name[5:9]
        title = f"DFRWS {year} Challenge"
        materials = repo / "materials"
        if materials.is_dir():
            rows.append((title, year, "mixed", materials))
        else:
            evidence_exts = {".raw", ".dd", ".img", ".e01", ".pcap", ".pcapng", ".zip", ".7z", ".rar", ".bz2", ".gz", ".xry", ".tar"}
            for file_path in sorted(repo.iterdir()):
                if file_path.is_file() and (file_path.suffix.lower() in evidence_exts or file_path.name.lower().endswith((".tar.gz", ".zip"))):
                    rows.append((title, year, "mixed", file_path))
        if not any(row[0] == title for row in rows):
            rows.append((title, year, "writeup", repo))
    elif name == "honeynet-forensic-challenges":
        for path in sorted((repo / "zip_files" / "challenges").glob("*.zip")):
            rows.append(("Honeynet Forensic Challenge", "", "mixed", path))
    elif name == "evtx-attack-samples":
        for path in sorted(repo.glob("*")):
            if path.is_dir() and path.name not in {".git", ".github"}:
                add("EVTX Attack Samples", "", "windows", path)
    elif name == "linuxforensics-ashemery":
        workshops = repo / "Workshops"
        for path in sorted(workshops.glob("*")):
            if path.is_dir():
                add("Linux Forensics Workshops", "", "server_linux", path)
    elif name == "security-datasets":
        compound = repo / "datasets" / "compound"
        for path in sorted(compound.glob("*")):
            if path.is_dir() and not path.name.startswith("_"):
                add("OTRF Security Datasets Compound", "", "attack_scenario", path)
        atomic = repo / "datasets" / "atomic"
        for platform in sorted(atomic.glob("*")):
            if not platform.is_dir() or platform.name.startswith("_"):
                continue
            for tactic in sorted(platform.glob("*")):
                if tactic.is_dir():
                    add("OTRF Security Datasets Atomic", "", f"{platform.name}-{tactic.name}", tactic)
    elif name == "digitalcorpora-drives":
        rows.append(("NPS HFS Journal Test", "2009", "disk", repo / "hfs"))
        tsk_root = repo / "tsk2024" / "extracted"
        for fs_name in ("apfs", "exfat", "btrfs", "ext4", "fat32", "hfs", "ntfs", "ufs", "xfs"):
            fs_path = tsk_root / fs_name
            if fs_path.exists():
                rows.append(("Digital Corpora TSK filesystem test", "2024", "disk", fs_path))
    elif name == "digitalcorpora-filetypes":
        for path in sorted(repo.glob("*.zip")):
            rows.append(("Digital Corpora File Types", "2014", path.stem.lower(), path))
    elif name == "digitalcorpora-sqlite":
        for path in sorted(repo.glob("*.zip")):
            rows.append(("Digital Corpora SQLite Forensic Corpus", "2018", "database", path))
    elif name == "cfreds-extra":
        for path in sorted(repo.glob("*.zip")):
            rows.append(("NIST CFReDS Federated String Search", "2019", "disk", path))
    elif name == "digitalcorpora-mobile":
        rows.extend([
            ("Digital Corpora Mobile", "", "mobile", repo / "legacy"),
            ("Digital Corpora Android Nexus", "2011", "mobile", repo / "nexus"),
            ("Digital Corpora Android 6 physical images", "2022", "mobile", repo / "large"),
            ("Digital Corpora Mobile Documentation", "", "writeup", repo / "docs"),
        ])
    elif name == "cfreds-archive":
        rows.extend([
            ("NIST CFReDS", "", "memory", repo / "mem" / "memory-images.rar"),
            ("DFRWS", "2005", "disk", repo / "dfrws" / "DFRWS2005-RODEO.zip"),
            ("NIST CFReDS Data Leakage", "2015", "disk", repo / "data_leakage" / "rm1" / "cfreds_2015_data_leakage_rm1.E01"),
            ("NIST CFReDS Data Leakage", "2015", "disk", repo / "data_leakage" / "rm2" / "cfreds_2015_data_leakage_rm2.7z"),
            ("NIST CFTT Mobile", "", "mobile", repo / "mobile" / "nokia6101"),
        ])
    elif name == "htb-sherlocks-writeups-roglicm":
        for track_name in ("DFIR", "SOC"):
            track = repo / track_name
            for path in sorted(track.glob("*")):
                if path.is_dir():
                    add("HackTheBox Sherlocks Community Writeups", "", track_name.lower(), path)
    elif name == "memory-forensics-writeups":
        for category_dir in sorted(repo.glob("*")):
            if not category_dir.is_dir() or category_dir.name.startswith("."):
                continue
            children = [child for child in sorted(category_dir.glob("*")) if child.is_dir()]
            if children:
                for path in children:
                    add("Memory Forensics Public Writeups", "", f"memory-{category_dir.name.lower().replace(' ', '_')}", path)
            elif any(category_dir.iterdir()):
                add("Memory Forensics Public Writeups", "", "memory", category_dir)
    elif name == "forensics-ctf-writeups-n3ddih":
        for category_dir in sorted(repo.glob("*")):
            if not category_dir.is_dir() or category_dir.name.startswith("."):
                continue
            for path in sorted(category_dir.glob("*")):
                if path.is_dir():
                    add("Public Forensics CTF Technique Writeups", "", category_dir.name.lower(), path)
    elif name == "forensics-ctf-writeups-cn":
        pdf = repo / "Forensics CTF Writeup - StillConsider.pdf"
        if pdf.exists():
            rows.append(("Chinese Forensics CTF Writeups", "", "mixed", pdf))
    elif name == "shuzheng-cup-writeups":
        evidence = repo / "检材" / "人工智能检材.zip"
        if evidence.exists():
            rows.append(("数证杯 2026 初赛 AI 鉴伪", "2026", "ai_forgeries", evidence))
        writeup = repo / "WP_2026数证杯初赛AI鉴伪.md"
        if writeup.exists():
            rows.append(("数证杯 2026 初赛 AI 鉴伪", "2026", "writeup", writeup))
    elif name == "2025-longjiancup-finals":
        for path in sorted((repo / "attachments").glob("*")):
            if path.is_file():
                rows.append(("陇剑杯 2025 决赛", "2025", "domestic-ctf", path))
    elif name == "where-is-evidence":
        for path in sorted(repo.glob("*.md")) + sorted(repo.glob("*.xlsx")) + sorted(repo.glob("*.pdf")):
            rows.append(("长安杯公开题解与取证资料", "", "domestic-writeup", path))
    elif name == "autoforensicai_data":
        for path in sorted((repo / "cases").glob("*")):
            if path.is_dir():
                add("AutoForensicAI 国内电子取证案例", "", "domestic-forensics", path)
    elif name == "ctfwriteup":
        forensic = repo / "forensic"
        if forensic.exists():
            rows.append(("国内 CTF 取证刷题笔记", "", "forensics", forensic))
        for category in ("buuctf", "ctfhub", "nssctf", "xctf", "2024春秋杯冬季赛", "2024西湖论剑"):
            base = repo / category
            if not base.exists():
                continue
            for path in sorted(base.glob("*/*")):
                if path.is_dir() and any(token in path.name.lower() for token in ("forensic", "misc", "取证")):
                    add("国内 CTF 真题刷题笔记", "", category.lower(), path)
    elif name in {"digital-forensics-writeups", "dfir-writeups"}:
        for path in sorted(repo.glob("*")):
            if path.is_dir() and not path.name.startswith("."):
                add("Public Digital Forensics Writeups", "", "dfir", path)
    elif name == "htb-dfir-ctf-writeups":
        for path in sorted((repo / "Sherlocks").glob("*")):
            if path.is_dir():
                add("HackTheBox DFIR Sherlock Writeups", "", "dfir", path)
    elif name in {"computerforensics-ctfs", "justuswhyte-digital-forensics", "imperial-memory-forensics", "volatility3-memory-lab", "incident-responder-letsdefend"}:
        add(name, "", "training", repo)
    else:
        # Generic community writeup repositories often keep each challenge as a
        # standalone Markdown file rather than a directory. Index those files so
        # newly cloned public writeup collections contribute immediately instead
        # of requiring a repo-specific rule.
        readme_dirs = []
        for path in sorted(repo.rglob("README.md")) + sorted(repo.rglob("readme.md")):
            if ".git" in path.parts or len(path.relative_to(repo).parts) > 5 or path.parent == repo:
                continue
            if any(part.lower() in {"node_modules", "vendor", "assets", "images", "img"} for part in path.parent.parts):
                continue
            readme_dirs.append(path.parent)
            if len(readme_dirs) >= 500:
                break
        if len(readme_dirs) >= 2:
            for path in readme_dirs:
                category = path.parent.name.lower() if path.parent != repo else "challenge"
                rows.append((name, "", category, path))
        else:
            markdown_files = []
            for path in sorted(repo.rglob("*.md")):
                if ".git" in path.parts or len(path.relative_to(repo).parts) > 5:
                    continue
                if path.name.lower() in {"readme.md", "license.md", "licence.md", "contributing.md", "code_of_conduct.md"}:
                    continue
                markdown_files.append(path)
                if len(markdown_files) >= 400:
                    break
            for path in markdown_files:
                rows.append((name, "", "public-writeup", path))
        if not rows:
            for path in sorted(repo.glob("*/*")):
                if path.is_dir() and path.name.lower() in {"forensics", "forensic", "dfir"}:
                    for child in sorted(path.glob("*")):
                        add(name, "", path.name, child)
    return rows


def scan_generic_repos(root: Path, hash_small_files: bool = False) -> tuple[list[dict], Counter, Counter]:
    git_root = root / "git"
    entries = []
    modality_counts = Counter()
    extension_counts = Counter()
    if not git_root.exists():
        return entries, modality_counts, extension_counts
    for repo in sorted(path for path in git_root.iterdir() if path.is_dir()):
        if repo.name == "ashemery-dfir" and (repo / "index.json").exists():
            try:
                datasets = json.loads((repo / "index.json").read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                datasets = []
            for item in datasets:
                metadata = item.get("metadata") or {}
                title = str(metadata.get("title") or item.get("id") or "untitled")
                subject = metadata.get("subject") or []
                subject_text = " ".join(subject) if isinstance(subject, list) else str(subject)
                files = item.get("files") or []
                pseudo_exts = Counter()
                for file_item in files:
                    ext = Path(str(file_item.get("name") or "")).suffix.lower().lstrip(".")
                    if ext:
                        pseudo_exts[ext] += 1
                modalities = classify(" ".join([title, subject_text, str(metadata.get("description") or "")]), pseudo_exts)
                for modality in modalities:
                    modality_counts[modality] += 1
                entries.append({
                    "source": "ashemery-dfir",
                    "event": "Ashemery DFIR Challenges",
                    "year": str(metadata.get("publicdate") or "")[:4],
                    "category": subject_text or "dfir",
                    "challenge": title,
                    "relative_path": "git/ashemery-dfir/index.json",
                    "modalities": modalities,
                    "question_excerpt": clean_readme(str(metadata.get("description") or "")),
                    "attachment_count": 0,
                    "attachment_size_bytes": 0,
                    "extensions": dict(pseudo_exts.most_common()),
                    "external_links": [str(item.get("url") or "")],
                    "files": [],
                    "remote_files": files,
                })
            continue
        if repo.name == "ics-pcap-challenges" and (repo / "catalog" / "challenges.json").exists():
            try:
                datasets = json.loads((repo / "catalog" / "challenges.json").read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                datasets = []
            for item in datasets:
                title = str(item.get("title") or item.get("id") or "untitled")
                tags = item.get("tags") or []
                question = clean_readme(" ".join([str(item.get("scenario") or ""), " ".join(item.get("objectives") or [])]))
                pseudo_exts = Counter({"pcap": 1})
                modalities = classify(" ".join([title, str(item.get("category") or ""), " ".join(tags), question]), pseudo_exts)
                for modality in modalities:
                    modality_counts[modality] += 1
                entries.append({
                    "source": "ics-pcap-challenges",
                    "event": "ICS/OT PCAP Challenges",
                    "year": "",
                    "category": str(item.get("category") or "network-forensics"),
                    "challenge": title,
                    "relative_path": "git/ics-pcap-challenges/catalog/challenges.json",
                    "modalities": modalities,
                    "question_excerpt": question,
                    "question_count": len(item.get("objectives") or []) or 1,
                    "attachment_count": 0,
                    "attachment_size_bytes": 0,
                    "extensions": dict(pseudo_exts.most_common()),
                    "external_links": [],
                    "files": [],
                    "difficulty": item.get("difficulty") or "",
                    "dataset_path": str(item.get("path") or ""),
                    "tags": tags,
                })
            continue
        if repo.name == "linux-altview-samples" and (repo / "images.tsv").exists():
            release = "https://github.com/danitzhaki/linux-altview-samples/releases/download/v1.0/"
            try:
                lines = (repo / "images.tsv").read_text(encoding="utf-8").splitlines()
            except OSError:
                lines = []
            for line in lines:
                if line.startswith("#") or not line.strip():
                    continue
                parts = line.split("\t")
                if len(parts) < 5:
                    continue
                asset, image_path, xz_sha, xz_size, elf_sha = parts[:5]
                title = Path(image_path).name
                remote_file = {"name": asset, "url": release + asset, "size": int(xz_size or 0), "sha256": xz_sha, "decompressed_sha256": elf_sha, "decompressed_path": image_path}
                entries.append({
                    "source": "linux-altview-samples",
                    "event": "Linux Alternate-View Memory Corpus",
                    "year": "2026",
                    "category": "memory",
                    "challenge": title,
                    "relative_path": "git/linux-altview-samples/images.tsv",
                    "modalities": ["memory"],
                    "question_excerpt": "Linux memory image with ISF symbols and ground-truth manifests",
                    "question_count": 1,
                    "attachment_count": 0,
                    "attachment_size_bytes": 0,
                    "extensions": {"elf.xz": 1},
                    "external_links": [release + asset],
                    "files": [],
                    "remote_files": [remote_file],
                })
                modality_counts["memory"] += 1
            continue
        if repo.name == "archive-expanded" and (repo / "index.json").exists():
            try:
                datasets = json.loads((repo / "index.json").read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                datasets = []
            for item in datasets:
                metadata = item.get("metadata") or {}
                title = str(metadata.get("title") or item.get("id") or "untitled")
                subject = metadata.get("subject") or []
                subject_text = " ".join(subject) if isinstance(subject, list) else str(subject)
                files = item.get("files") or []
                pseudo_exts = Counter()
                for file_item in files:
                    ext = Path(str(file_item.get("name") or "")).suffix.lower().lstrip(".")
                    if ext:
                        pseudo_exts[ext] += 1
                modalities = classify(" ".join([title, subject_text, str(metadata.get("description") or "")]), pseudo_exts)
                for modality in modalities:
                    modality_counts[modality] += 1
                entries.append({
                    "source": "archive-expanded",
                    "event": "Internet Archive DFIR Datasets",
                    "year": str(metadata.get("publicdate") or "")[:4],
                    "category": subject_text or "dfir",
                    "challenge": title,
                    "relative_path": "git/archive-expanded/index.json",
                    "modalities": modalities,
                    "question_excerpt": clean_readme(str(metadata.get("description") or "")),
                    "attachment_count": 0,
                    "attachment_size_bytes": 0,
                    "extensions": dict(pseudo_exts.most_common()),
                    "external_links": [str(item.get("url") or "")],
                    "files": [],
                    "remote_files": files,
                })
            continue
        if repo.name == "domestic-writeups" and (repo / "index.json").exists():
            try:
                datasets = json.loads((repo / "index.json").read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                datasets = []
            for item in datasets:
                title = str(item.get("challenge") or item.get("event") or "untitled").removesuffix("¶").strip()
                modalities = item.get("modalities") or ["other"]
                for modality in modalities:
                    modality_counts[modality] += 1
                evidence_names = item.get("evidence_names") or []
                pseudo_exts = Counter()
                for name in evidence_names:
                    ext = Path(str(name)).suffix.lower().lstrip(".")
                    if ext:
                        pseudo_exts[ext] += 1
                entries.append({
                    "source": "xd-forensics-wiki",
                    "event": title,
                    "year": str(item.get("year") or ""),
                    "category": "国内公开赛事题解",
                    "challenge": title,
                    "relative_path": "git/domestic-writeups/index.json",
                    "modalities": modalities,
                    "question_excerpt": " | ".join(item.get("question_examples") or []),
                    "question_count": int(item.get("question_count") or 1),
                    "attachment_count": 0,
                    "attachment_size_bytes": 0,
                    "extensions": dict(pseudo_exts.most_common()),
                    "external_links": item.get("external_links") or [str(item.get("url") or "")],
                    "files": [],
                    "remote_files": [{"name": name} for name in evidence_names],
                })
            continue
        if repo.name == "cyberdefenders" and (repo / "index.json").exists():
            try:
                datasets = json.loads((repo / "index.json").read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                datasets = []
            for item in datasets:
                title = str(item.get("challenge") or "untitled")
                modalities = item.get("modalities") or ["other"]
                for modality in modalities:
                    modality_counts[modality] += 1
                entries.append({
                    "source": "cyberdefenders",
                    "event": "CyberDefenders BlueYard Labs",
                    "year": "",
                    "category": str(item.get("category") or "lab"),
                    "challenge": title,
                    "relative_path": "git/cyberdefenders/index.json",
                    "modalities": modalities,
                    "question_excerpt": clean_readme(str(item.get("description") or "")),
                    "attachment_count": 0,
                    "attachment_size_bytes": 0,
                    "extensions": {},
                    "external_links": [str(item.get("url") or "")],
                    "files": [],
                    "difficulty": item.get("difficulty") or "",
                    "premium": bool(item.get("premium")),
                })
            continue
        if repo.name == "ctf-archives-cn-ctf-archive-cn":
            manifest_path = Path(__file__).resolve().parents[1] / "corpus" / "manifests" / "ctf_archive_cn_assets.json"
            try:
                assets = json.loads(manifest_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                assets = []
            def norm(text: str) -> str:
                return "".join(ch for ch in str(text).lower() if ch.isalnum() or "\u4e00" <= ch <= "\u9fff")
            manual_tags = {"2022 bluehat final": "2022-bluehatjs", "2022 wdbqlz": "2022-wdbs1qlz"}
            for event_dir in sorted(child for child in repo.iterdir() if child.is_dir()):
                tag = manual_tags.get(event_dir.name.lower(), "")
                if not tag:
                    event_norm = norm(event_dir.name)
                    tag = next((item["release_tag"] for item in assets if norm(item["release_tag"]) == event_norm), "")
                release_assets = [item for item in assets if item.get("release_tag") == tag]
                for json_path in sorted(event_dir.glob("*list*.json")):
                    try:
                        payload = json.loads(json_path.read_text(encoding="utf-8"))
                    except (OSError, json.JSONDecodeError):
                        continue
                    data = payload.get("data") if isinstance(payload, dict) else None
                    rows = data.get("lists") if isinstance(data, dict) else data
                    if not isinstance(rows, list):
                        continue
                    for item in rows:
                        if not isinstance(item, dict):
                            continue
                        title = str(item.get("title") or "untitled")
                        category = str(item.get("category") or "")
                        question = clean_readme(str(item.get("content") or ""))
                        title_norm = norm(title)
                        matched = []
                        for asset in release_assets:
                            stem = norm(Path(str(asset.get("name") or "")).stem)
                            if title_norm and (title_norm in stem or stem in title_norm):
                                matched.append(asset)
                            elif category and stem.startswith(norm(category)) and title_norm and title_norm in stem:
                                matched.append(asset)
                        if not matched and title_norm:
                            matched = [asset for asset in release_assets if title_norm in norm(asset.get("name") or "")]
                        matched = list({str(a.get("url")): a for a in matched}.values())
                        remote_files = [{"name": a.get("name"), "size": a.get("size"), "url": a.get("url")} for a in matched]
                        pseudo_exts = Counter()
                        for file_item in remote_files:
                            ext = Path(str(file_item.get("name") or "")).suffix.lower().lstrip(".")
                            if ext:
                                pseudo_exts[ext] += 1
                        modalities = classify(" ".join([title, category, question, event_dir.name]), pseudo_exts)
                        for modality in modalities:
                            modality_counts[modality] += 1
                        entries.append({
                            "source": "ctf-archive-cn",
                            "event": event_dir.name,
                            "year": event_dir.name[:4] if event_dir.name[:4].isdigit() else "",
                            "category": category,
                            "challenge": title,
                            "relative_path": str(json_path.relative_to(root)),
                            "modalities": modalities,
                            "question_excerpt": question,
                            "question_count": 1,
                            "attachment_count": 0,
                            "attachment_size_bytes": 0,
                            "extensions": dict(pseudo_exts.most_common()),
                            "external_links": [str(a.get("url") or "") for a in matched],
                            "files": [],
                            "remote_files": remote_files,
                        })
            continue
        if repo.name == "cfreds-api" and (repo / "datasets.json").exists():
            try:
                datasets = json.loads((repo / "datasets.json").read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                datasets = []
            for item in datasets:
                title = str(item.get("title") or "untitled")
                year = str(item.get("created") or "")
                tags = str(item.get("tags") or "")
                location = str(item.get("location") or "")
                links = external_links(location)
                pseudo_exts = Counter()
                for link in links:
                    ext = Path(urlparse(link).path).suffix.lower().lstrip(".")
                    if ext:
                        pseudo_exts[ext] += 1
                modalities = classify(" ".join([title, tags, location]), pseudo_exts)
                for modality in modalities:
                    modality_counts[modality] += 1
                entries.append({
                    "source": "cfreds-api",
                    "event": "NIST CFReDS Portal",
                    "year": year,
                    "category": tags.strip("[]'") or "dataset",
                    "challenge": title,
                    "relative_path": "git/cfreds-api/datasets.json",
                    "modalities": modalities,
                    "question_excerpt": clean_readme(str(item.get("shortDescription") or "")),
                    "attachment_count": 0,
                    "attachment_size_bytes": 0,
                    "extensions": dict(pseudo_exts.most_common()),
                    "external_links": links,
                    "files": [],
                })
            continue
        for event, year, category, challenge_dir in generic_challenge_dirs(repo):
            if challenge_dir.is_file():
                ext = extension_of(challenge_dir)
                try:
                    total_size = challenge_dir.stat().st_size
                except OSError:
                    total_size = 0
                item = {"path": challenge_dir.name, "size_bytes": total_size, "extension": ext}
                if hash_small_files and total_size <= 20 * 1024 * 1024:
                    try:
                        item["sha256"] = sha256_file(challenge_dir)
                    except OSError:
                        pass
                files = [item]
                exts = Counter()
                # Standalone writeup Markdown files normally live beside the
                # challenge handout/artifacts. Inventory those siblings so the
                # generic fallback still exposes downloadable evidence instead of
                # only the writeup text.
                if challenge_dir.suffix.lower() in TEXT_EXTENSIONS:
                    sibling_count = 0
                    for sibling in sorted(challenge_dir.parent.iterdir()):
                        if sibling == challenge_dir or not sibling.is_file() or sibling.name.startswith(".") or sibling_count >= 40:
                            continue
                        try:
                            sibling_size = sibling.stat().st_size
                        except OSError:
                            continue
                        sibling_ext = extension_of(sibling)
                        files.append({"path": sibling.name, "size_bytes": sibling_size, "extension": sibling_ext})
                        exts[sibling_ext or "no_extension"] += 1
                        total_size += sibling_size
                        sibling_count += 1
                for item in files:
                    exts[str(item.get("extension") or "no_extension")] += 1
                challenge_name = challenge_dir.stem
                challenge_root = challenge_dir.parent
            else:
                files, exts, total_size = inventory_files(challenge_dir, hash_small_files)
                challenge_name = challenge_dir.name
                challenge_root = challenge_dir
            question = read_question(challenge_root) if challenge_root.is_dir() else ""
            if challenge_dir.is_file() and challenge_dir.suffix.lower() in TEXT_EXTENSIONS:
                try:
                    question = clean_readme(challenge_dir.read_text(encoding="utf-8", errors="replace")) or question
                except OSError:
                    pass
            combined_text = question + " " + " ".join(item["path"] for item in files) + " " + challenge_name + " " + category
            modalities = classify(combined_text, exts)
            for modality in modalities:
                modality_counts[modality] += 1
            for ext, count in exts.items():
                extension_counts[ext] += count
            try:
                rel = challenge_dir.relative_to(repo).as_posix()
            except ValueError:
                rel = challenge_dir.name
            entries.append({
                "source": repo.name,
                "event": event,
                "year": year,
                "category": category,
                "challenge": challenge_name,
                "relative_path": f"git/{repo.name}/{rel}",
                "modalities": modalities,
                "question_excerpt": question,
                "attachment_count": len(files),
                "attachment_size_bytes": total_size,
                "extensions": dict(exts.most_common()),
                "external_links": external_links(question),
                "files": files,
            })
    return entries, modality_counts, extension_counts


def scan_remote_manifests() -> tuple[list[dict], Counter, Counter]:
    repo_root = Path(__file__).resolve().parents[1]
    manifest_dir = repo_root / "corpus" / "manifests"
    entries: list[dict] = []
    modality_counts: Counter = Counter()
    extension_counts: Counter = Counter()
    mta_path = manifest_dir / "malware_traffic_analysis_exercises.json"
    if mta_path.exists():
        try:
            payload = json.loads(mta_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            payload = {}
        for item in payload.get("exercises") or []:
            title = str(item.get("title") or item.get("page") or "traffic exercise")
            remote_files = []
            pseudo_exts = Counter()
            for url in item.get("files") or []:
                name = Path(urlparse(str(url)).path).name
                ext = extension_of(Path(name))
                pseudo_exts[ext or "no_extension"] += 1
                remote_files.append({"name": name, "url": url})
            year_match = re.search(r"(20\d\d)", str(item.get("page") or ""))
            modalities = classify(title + " network traffic pcap", pseudo_exts)
            for modality in modalities:
                modality_counts[modality] += 1
            entries.append({
                "source": "malware-traffic-analysis",
                "event": "Malware Traffic Analysis Exercises",
                "year": year_match.group(1) if year_match else "",
                "category": "network",
                "challenge": title,
                "relative_path": str(mta_path.relative_to(repo_root)),
                "modalities": modalities,
                "question_excerpt": clean_readme(str(item.get("excerpt") or "")),
                "question_count": 1,
                "attachment_count": 0,
                "attachment_size_bytes": 0,
                "extensions": dict(pseudo_exts.most_common()),
                "external_links": item.get("files") or [],
                "files": [],
                "remote_files": remote_files,
            })
    gh_path = manifest_dir / "github_forensics_discovery.json"
    if gh_path.exists():
        try:
            payload = json.loads(gh_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            payload = {}
        for item in payload.get("repositories") or []:
            title = str(item.get("full_name") or "unknown")
            description = str(item.get("description") or "")
            topics = " ".join(item.get("topics") or [])
            modalities = classify(" ".join([title, description, topics, "ctf forensics"]), Counter())
            for modality in modalities:
                modality_counts[modality] += 1
            entries.append({
                "source": "github-forensics-discovery",
                "event": "GitHub Public DFIR/CTF Repositories",
                "year": str(item.get("updated_at") or "")[:4],
                "category": "repository-index",
                "challenge": title,
                "relative_path": str(gh_path.relative_to(repo_root)),
                "modalities": modalities,
                "question_excerpt": clean_readme(description),
                "question_count": 1,
                "attachment_count": 0,
                "attachment_size_bytes": int(item.get("size_kb") or 0) * 1024,
                "extensions": {},
                "external_links": [str(item.get("url") or "")],
                "files": [],
                "stars": item.get("stars") or 0,
                "matched_queries": item.get("matched_queries") or [],
            })
    hex_path = manifest_dir / "hexordia_ctf_questions.json"
    if hex_path.exists():
        try:
            payload = json.loads(hex_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            payload = {}
        for item in payload.get("questions") or []:
            platform = str(item.get("platform") or "mobile")
            modality_text = f"{platform} {item.get('title') or ''} {item.get('question') or ''}"
            if platform in {"android", "ios"}:
                modality_text += " mobile phone"
            elif platform == "macos":
                modality_text += " macos host apfs"
            modalities = classify(modality_text, Counter())
            for modality in modalities:
                modality_counts[modality] += 1
            entries.append({
                "source": "hexordia-ctf-questions",
                "event": str(item.get("event") or "Hexordia CTF"),
                "year": "2026",
                "category": f"{platform}-questions",
                "challenge": str(item.get("title") or "question"),
                "relative_path": str(hex_path.relative_to(repo_root)),
                "modalities": modalities,
                "question_excerpt": clean_readme(f"Question: {item.get('question') or ''}\nExpected answer: {item.get('answer') or ''}"),
                "question_count": 1,
                "attachment_count": 0,
                "attachment_size_bytes": 0,
                "extensions": {},
                "external_links": [str(item.get("url") or "")],
                "files": [],
                "points": item.get("points") or 0,
            })
    locker_path = repo_root / "corpus" / "evidence_locker_index.json"
    if locker_path.exists():
        try:
            payload = json.loads(locker_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            payload = {}
        for item in payload.get("datasets") or []:
            modalities = item.get("modalities") or classify(" ".join(str(item.get(key) or "") for key in ["os", "category", "evidence_name", "event"]), Counter())
            for modality in modalities:
                modality_counts[modality] += 1
            entries.append({
                "source": "the-evidence-locker",
                "event": str(item.get("event") or "Evidence Locker"),
                "year": str(item.get("year") or ""),
                "category": str(item.get("category") or "dataset"),
                "challenge": str(item.get("evidence_name") or item.get("event") or "dataset"),
                "relative_path": str(locker_path.relative_to(repo_root)),
                "modalities": modalities,
                "question_excerpt": clean_readme(f"{item.get('author') or ''} {item.get('os') or ''}"),
                "question_count": 1,
                "attachment_count": 0,
                "attachment_size_bytes": int(item.get("size_bytes_estimate") or 0),
                "extensions": {},
                "external_links": [str(item.get("evidence_url") or "")],
                "files": [],
                "hash": item.get("hash") or "",
            })
    filelist_path = repo_root / "corpus" / "evidence_locker_filelist_index.json"
    if filelist_path.exists():
        try:
            payload = json.loads(filelist_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            payload = {}
        for item in payload.get("filelists") or []:
            modality_text = json.dumps({"extensions": item.get("extension_counts"), "notable": item.get("notable_paths", [])[:20]}, ensure_ascii=False)
            pseudo_exts = Counter({str(ext).lstrip(".") or "no_extension": count for ext, count in (item.get("extension_counts") or {}).items()})
            modalities = classify("file inventory " + modality_text, pseudo_exts)
            for modality in modalities:
                modality_counts[modality] += 1
            entries.append({
                "source": "the-evidence-locker-filelist",
                "event": "Evidence Locker File Inventories",
                "year": "",
                "category": "remote-file-inventory",
                "challenge": str(item.get("evidence_source") or item.get("filelist") or "filelist"),
                "relative_path": str(filelist_path.relative_to(repo_root)),
                "modalities": modalities,
                "question_excerpt": clean_readme(json.dumps({"largest_files": item.get("largest_files", [])[:3], "notable_paths": item.get("notable_paths", [])[:3]}, ensure_ascii=False)),
                "question_count": 1,
                "attachment_count": int(item.get("file_count") or 0),
                "attachment_size_bytes": int(item.get("file_bytes_total") or 0),
                "extensions": dict(pseudo_exts.most_common(30)),
                "external_links": [],
                "files": [],
                "inventory_rows": item.get("rows_total") or 0,
            })
    question_manifest_specs = [
        ("magnet_weekly_ctf_2020.json", "magnet-weekly-ctf-2020"),
        ("cellebrite_ctf_questions.json", "cellebrite-ctf"),
        ("stark4n6_cellebrite_2021.json", "stark4n6-cellebrite-2021"),
        ("hexordia_mvs2025_questions.json", "hexordia-mvs-2025"),
        ("shuzheng_cup_2026_ai_forgeries.json", "shuzheng-cup-2026-ai"),
        ("autoforensicai_domestic_cases.json", "autoforensicai-domestic-cases"),
        ("changan_cup_2021_answers.json", "changan-cup-2021"),
        ("bluehat_2023_forensics_questions.json", "bluehat-cup-2023"),
        ("forensicskb_domestic_writeups.json", "forensicskb-domestic-writeups"),
        ("forensicskb_theory_quiz.json", "forensicskb-theory-quiz"),
        ("meiyacup_2021_2022_answers.json", "meiyacup-2021-2022"),
        ("modern_ctf_2025_2026_questions.json", "modern-ctf-2025-2026"),
        ("dcsg_2026_dfir_questions.json", "dcsg-2026-dfir"),
    ]
    for filename, source_name in question_manifest_specs:
        path = manifest_dir / filename
        if not path.exists():
            continue
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        for item in payload.get("questions") or []:
            platform = str(item.get("platform") or "mixed")
            year = str(item.get("year") or "") or ("2020" if "2020" in source_name else ("2021" if "2021" in source_name else "2025"))
            modality_text = f"{platform} {item.get('title') or ''} {item.get('question') or ''}"
            if any(token in platform.lower() for token in ["android", "ios", "iphone"]):
                modality_text += " mobile phone"
            modalities = classify(modality_text, Counter())
            for modality in modalities:
                modality_counts[modality] += 1
            entries.append({
                "source": source_name,
                "event": str(item.get("event") or source_name),
                "year": year,
                "category": f"{platform}-questions",
                "challenge": str(item.get("challenge") or item.get("title") or "question"),
                "relative_path": str(path.relative_to(repo_root)),
                "modalities": modalities,
                "question_excerpt": clean_readme(f"Question: {item.get('question') or ''}\nExpected answer: {item.get('answer') or ''}"),
                "question_count": 1,
                "attachment_count": 0,
                "attachment_size_bytes": 0,
                "extensions": {},
                "external_links": [str(item.get("url") or "")],
                "files": [],
                "points": item.get("points") or 0,
            })
    zips_path = manifest_dir / "hexordia_zip_central_directories.json"
    if zips_path.exists():
        try:
            payload = json.loads(zips_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            payload = {}
        for key, item in (payload.get("archives") or {}).items():
            event = "MVS 2026" if key.startswith("mvs") else "MSAB 2026"
            platform = "macos" if "macos" in key else ("ios" if "ios" in key else "android")
            modality_text = f"{platform} mobile phone full filesystem acquisition zip xry" if platform != "macos" else "macos host full filesystem apfs zip"
            modalities = classify(modality_text, Counter())
            for modality in modalities:
                modality_counts[modality] += 1
            pseudo_exts = Counter({"zip": len(item.get("sample_paths") or [])})
            entries.append({
                "source": "hexordia-remote-zip-inventory",
                "event": event,
                "year": "2026",
                "category": f"{platform}-acquisition",
                "challenge": key,
                "relative_path": str(zips_path.relative_to(repo_root)),
                "modalities": modalities,
                "question_excerpt": clean_readme(json.dumps({"markers": item.get("markers"), "largest_files": item.get("largest_files", [])[:3]}, ensure_ascii=False)),
                "question_count": 1,
                "attachment_count": 0,
                "attachment_size_bytes": int(item.get("archive_size_bytes") or 0),
                "extensions": dict(pseudo_exts.most_common()),
                "external_links": [str(item.get("url") or "")],
                "files": [],
                "central_directory_entries": item.get("central_directory_entries") or 0,
            })
    return entries, modality_counts, extension_counts


def write_summary(entries: list[dict], modality_counts: Counter, extension_counts: Counter, output: Path) -> None:
    events = Counter(entry["event"] for entry in entries)
    years = Counter(entry["year"] for entry in entries)
    total_size = sum(entry["attachment_size_bytes"] for entry in entries)
    external_only = sum(1 for entry in entries if entry["external_links"] and not entry["attachment_count"])
    lines = [
        "# 公开取证题库索引摘要",
        "",
        f"- 索引条目：{len(entries)}",
        f"- 题目/挑战单元：{sum(int(entry.get('question_count') or 1) for entry in entries)}",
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
    archive_root = root / "ctf-archives-index" if (root / "ctf-archives-index" / "ctfs").exists() else root
    entries, modality_counts, extension_counts = scan_ctf_archives(archive_root, args.hash_small_files)
    generic_entries, generic_modalities, generic_extensions = scan_generic_repos(root, args.hash_small_files)
    entries.extend(generic_entries)
    modality_counts.update(generic_modalities)
    extension_counts.update(generic_extensions)
    remote_entries, remote_modalities, remote_extensions = scan_remote_manifests()
    entries.extend(remote_entries)
    modality_counts.update(remote_modalities)
    extension_counts.update(remote_extensions)
    jsonl_path = output_dir / "ctf_archive_challenges.jsonl.gz"
    legacy_jsonl_path = output_dir / "ctf_archive_challenges.jsonl"
    with gzip.open(jsonl_path, "wt", encoding="utf-8") as handle:
        for entry in entries:
            handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
    legacy_jsonl_path.unlink(missing_ok=True)
    write_summary(entries, modality_counts, extension_counts, output_dir / "summary.md")
    print(json.dumps({"entries": len(entries), "question_units": sum(int(entry.get("question_count") or 1) for entry in entries), "modalities": dict(modality_counts), "output_dir": str(output_dir)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
