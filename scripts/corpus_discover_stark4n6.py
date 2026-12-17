#!/usr/bin/env python3
from __future__ import annotations

import json
import re
import urllib.request
from html import unescape
from pathlib import Path

from bs4 import BeautifulSoup

PAGES = [
    ("heisenberg-android", "https://www.stark4n6.com/2021/10/cellebrite-ctf-2021-heisenbergs-android.html"),
    ("beth-iphone", "https://www.stark4n6.com/2021/10/cellebrite-ctf-2021-beths-iphone.html"),
    ("marsha-iphone", "https://www.stark4n6.com/2021/10/cellebrite-ctf-2021-marshas-iphone.html"),
    ("marsha-pc", "https://www.stark4n6.com/2021/10/cellebrite-ctf-2021-marshas-pc.html"),
]
OUT = Path(__file__).resolve().parents[1] / "corpus" / "manifests" / "stark4n6_cellebrite_2021.json"


def clean(text: str) -> str:
    return re.sub(r"\s+", " ", unescape(text)).strip()


def main() -> int:
    rows = []
    links = []
    errors = []
    for platform, url in PAGES:
        try:
            html = urllib.request.urlopen(url, timeout=30).read().decode("utf-8", "replace")
        except Exception as exc:
            errors.append({"platform": platform, "url": url, "error": str(exc)})
            continue
        soup = BeautifulSoup(html, "html.parser")
        page_links = sorted(set(re.findall(r"https?://[^\s\"'<>]+", html)))
        links.extend(link for link in page_links if "cloudfront.net/CTF21" in link)
        current = None
        count = 0
        for tag in soup.find_all(["h2", "h3", "p", "blockquote"]):
            text = clean(tag.get_text(" ", strip=True))
            if not text:
                continue
            if tag.name in {"h2", "h3"} and re.search(r"\(\d+\s*points?\)", text, re.I):
                if current:
                    rows.append(current)
                points = re.search(r"\((\d+)\s*points?\)", text, re.I)
                count += 1
                current = {
                    "source": "stark4n6-writeup",
                    "event": "Cellebrite CTF 2021",
                    "platform": platform,
                    "challenge": f"{platform} {count:02d}",
                    "title": re.sub(r"\s*\(\d+\s*points?\)\s*$", "", text, flags=re.I),
                    "points": int(points.group(1)) if points else 0,
                    "question": "",
                    "answer": "",
                    "url": url,
                }
                continue
            if current and not current["question"] and tag.name in {"p", "blockquote"} and not text.lower().startswith(("figure ", "evidence:", "password:")):
                if "?" in text or len(text) > 40:
                    current["question"] = text[:1800]
        if current:
            rows.append(current)
        print(platform, count, flush=True)
    output = {
        "source": "stark4n6-cellebrite-2021-writeups",
        "question_count": len(rows),
        "platform_counts": {platform: sum(1 for row in rows if row["platform"] == platform) for platform, _ in PAGES},
        "evidence_links": sorted(set(links)),
        "questions": rows,
        "errors": errors,
    }
    OUT.write_text(json.dumps(output, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({key: output[key] for key in ["question_count", "platform_counts"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
