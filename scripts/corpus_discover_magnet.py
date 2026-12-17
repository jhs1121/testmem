#!/usr/bin/env python3
from __future__ import annotations

import json
import re
import urllib.request
from html import unescape
from pathlib import Path

from bs4 import BeautifulSoup

URL = "https://www.magnetforensics.com/blog/magnet-weekly-ctf-2020-images-and-questions/"
OUT = Path(__file__).resolve().parents[1] / "corpus" / "manifests" / "magnet_weekly_ctf_2020.json"


def clean(text: str) -> str:
    return re.sub(r"\s+", " ", unescape(text)).strip()


def main() -> int:
    html = urllib.request.urlopen(URL, timeout=30).read().decode("utf-8", "replace")
    soup = BeautifulSoup(html, "html.parser")
    current_platform = ""
    evidence: dict[str, list[dict[str, str]]] = {}
    questions = []
    for tag in soup.find_all(["h2", "p"]):
        text = clean(tag.get_text(" ", strip=True))
        if tag.name == "h2":
            lowered = text.lower()
            if "android image" in lowered:
                current_platform = "android"
            elif "linux image" in lowered:
                current_platform = "linux"
            elif "memory image" in lowered:
                current_platform = "memory"
            elif text:
                current_platform = ""
            continue
        if not current_platform or not text:
            continue
        for link in tag.find_all("a", href=True):
            href = link["href"]
            if any(host in href for host in ["drive.google.com", "archive.org"]):
                row = {"platform": current_platform, "label": clean(link.get_text(" ", strip=True)), "url": href}
                if row not in evidence.setdefault(current_platform, []):
                    evidence[current_platform].append(row)
        match = re.match(r"(Challenge\s+\d+(?:\s+Part\s+\d+)?)\s*[:\u2013-]\s*(.*)$", text, re.I)
        if match:
            questions.append({
                "source": "magnet-weekly-ctf-2020",
                "event": "Magnet Weekly CTF 2020",
                "platform": current_platform,
                "challenge": match.group(1),
                "question": match.group(2),
                "url": URL,
                "evidence": evidence.get(current_platform, []),
            })
    output = {
        "source": "magnet-weekly-ctf-2020",
        "url": URL,
        "question_count": len(questions),
        "platform_counts": {platform: sum(1 for row in questions if row["platform"] == platform) for platform in sorted({row["platform"] for row in questions})},
        "evidence_links": evidence,
        "questions": questions,
    }
    OUT.write_text(json.dumps(output, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({key: output[key] for key in ["question_count", "platform_counts"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
