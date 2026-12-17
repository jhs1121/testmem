#!/usr/bin/env python3
from __future__ import annotations

import json
import re
import urllib.request
from html import unescape
from pathlib import Path

from bs4 import BeautifulSoup

PAGES = [
    ("MVS 2025", "windows", "https://www.hexordia.com/blog/ctf-windows"),
    ("MVS 2025", "android", "https://www.hexordia.com/blog/ctf-android"),
    ("MVS 2025", "ios", "https://www.hexordia.com/blog/ctf-ios"),
    ("MVS 2025", "android_takeout", "https://www.hexordia.com/blog/ctf-android-takeout"),
    ("MVS 2025", "chromebook", "https://www.hexordia.com/blog/ctf-chromebook"),
    ("MVS 2025", "chromebook_takeout", "https://www.hexordia.com/blog/ctf-chromebook-takeout"),
    ("MVS 2025", "ciphers", "https://www.hexordia.com/blog/ctf-ciphers"),
]
OUT = Path(__file__).resolve().parents[1] / "corpus" / "manifests" / "hexordia_mvs2025_questions.json"
PATH_RE = re.compile(r"(?:[\\/]?(?:private|data|users|system|var|root|home|Windows)(?:[\\/][^\s,;(){}\[\]<>\"']+)+)", re.I)


def clean(text: str) -> str:
    return re.sub(r"\s+", " ", unescape(text)).strip()


def scrape(event: str, platform: str, url: str) -> list[dict]:
    html = urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"}), timeout=30).read().decode("utf-8", "replace")
    soup = BeautifulSoup(html, "html.parser")
    rows = []
    current = None
    for tag in soup.find_all(["h3", "h4", "p", "li"]):
        text = clean(tag.get_text(" ", strip=True))
        if not text:
            continue
        if tag.name == "h3" and re.search(r"\d+\s*points?", text, re.I):
            if current:
                rows.append(current)
            points = re.search(r"(\d+)\s*points?", text, re.I)
            current = {
                "event": event,
                "platform": platform,
                "title": text,
                "points": int(points.group(1)) if points else 0,
                "question": "",
                "answer": "",
                "evidence_paths": [],
                "explanation": "",
                "url": url,
            }
            continue
        if not current:
            continue
        if tag.name == "h4" and text.lower().startswith("question:"):
            current["question"] = clean(text.split(":", 1)[1])
            continue
        for match in PATH_RE.finditer(text):
            path = match.group(0).rstrip(".,")
            if path not in current["evidence_paths"] and len(path) > 10:
                current["evidence_paths"].append(path)
        if len(current["explanation"]) < 2400 and tag.name in {"p", "li"}:
            current["explanation"] = clean((current["explanation"] + " " + text).strip())
    if current:
        rows.append(current)
    return rows


def main() -> int:
    rows = []
    errors = []
    for event, platform, url in PAGES:
        try:
            found = scrape(event, platform, url)
            rows.extend(found)
            print(platform, len(found), flush=True)
        except Exception as exc:
            errors.append({"platform": platform, "url": url, "error": str(exc)})
    output = {
        "source": "hexordia-mvs-2025-writeups",
        "question_count": len(rows),
        "platform_counts": {platform: sum(1 for row in rows if row["platform"] == platform) for _, platform, _ in PAGES},
        "questions": rows,
        "errors": errors,
    }
    OUT.write_text(json.dumps(output, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({key: output[key] for key in ["question_count", "platform_counts"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
