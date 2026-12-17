#!/usr/bin/env python3
"""Index public CyberDefenders lab cards without downloading gated evidence."""
import argparse
import json
import time
from pathlib import Path

import requests
from bs4 import BeautifulSoup

BASE = "https://cyberdefenders.org"
LIST = BASE + "/blueteam-ctf-challenges/"


def classify(text: str) -> list[str]:
    lowered = text.lower()
    rows = []
    mapping = {
        "network": ["network forensics", "pcap", "packet", "wireshark"],
        "windows": ["endpoint forensics", "windows", "registry", "evtx", "browser", "host artifacts"],
        "memory": ["memory forensics", "memory", "ram"],
        "mobile": ["android", "ios", "mobile"],
        "server_linux": ["linux", "cloud forensics", "aws", "container", "web server"],
        "database": ["database", "sql"],
        "program_reverse": ["malware analysis", "reverse", "ransomware", "maldoc"],
        "encrypted_archive": ["encrypted", "ransomware"],
        "stego_media": ["stego", "image"],
        "disk": ["disk image", "disk"],
    }
    for modality, keywords in mapping.items():
        if any(keyword in lowered for keyword in keywords):
            rows.append(modality)
    if "threat hunting" in lowered or "siem" in lowered:
        rows.append("server_linux")
    return rows or ["other"]


def parse_card(anchor) -> dict | None:
    href = anchor.get("href") or ""
    if not href.startswith("/blueteam-ctf-challenges/") or not href.endswith("/"):
        return None
    title_tag = anchor.find("h4")
    title = title_tag.get_text(" ", strip=True) if title_tag else href.rstrip("/").rsplit("/", 1)[-1]
    text = anchor.get_text(" ", strip=True)
    paragraphs = [item.get_text(" ", strip=True) for item in anchor.find_all("p")]
    category = paragraphs[0] if paragraphs else ""
    description = paragraphs[-1] if len(paragraphs) > 1 else ""
    difficulty_tag = anchor.find("span", class_=lambda value: value and "capitalize" in value)
    difficulty = difficulty_tag.get_text(" ", strip=True) if difficulty_tag else ""
    time_tag = anchor.find("time")
    duration = time_tag.get_text(" ", strip=True) if time_tag else ""
    premium = "PREMIUM" in text.upper()
    return {
        "source": "cyberdefenders",
        "event": "CyberDefenders BlueYard Labs",
        "challenge": title,
        "url": BASE + href,
        "category": category,
        "difficulty": difficulty,
        "duration": duration,
        "premium": premium,
        "description": description,
        "modalities": classify(" ".join([title, category, description])),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default="corpus/cyberdefenders_index.json")
    parser.add_argument("--delay", type=float, default=0.2)
    args = parser.parse_args()
    session = requests.Session()
    session.headers["User-Agent"] = "MacDFIR public lab metadata indexing"
    rows = {}
    pages = [1] + list(range(3, 40))
    for page in pages:
        url = LIST if page == 1 else LIST + f"?page={page}"
        response = session.get(url, timeout=30)
        soup = BeautifulSoup(response.content.decode("utf-8", "replace"), "html.parser")
        before = len(rows)
        for anchor in soup.find_all("a", href=True):
            row = parse_card(anchor)
            if row:
                rows[row["url"]] = row
        print(page, len(rows) - before, len(rows), flush=True)
        if page > 3 and len(rows) == before:
            break
        time.sleep(args.delay)
    output_rows = sorted(rows.values(), key=lambda item: item["challenge"].lower())
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(output_rows, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"labs": len(output_rows), "output": str(output)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
