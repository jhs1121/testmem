#!/usr/bin/env python3
from __future__ import annotations

import json
import re
import urllib.request
from html import unescape
from pathlib import Path
from urllib.parse import urljoin

from bs4 import BeautifulSoup

PAGES = [
    ("2023-questions", "https://cellebrite.com/en/blog/ctf-2023-full-list-of-questions/"),
    ("2023-sharon-android-answers", "https://cellebrite.com/en/blog/cellebrite-ctf-2023-recap-sharons-android/"),
    ("2023-russell-android-answers", "https://cellebrite.com/en/blog/cellebrites-ctf-2023-recap-answers-for-russells-android-device/"),
    ("2023-felix-iphone-answers", "https://cellebrite.com/en/blog/cellebrites-ctf-2023-recap-answers-for-felixs-iphone-device/"),
    ("2023-abe-iphone-answers", "https://cellebrite.com/en/blog/cellebrites-ctf-2023-recap-answers-on-abes-iphone/"),
    ("2021-heisenberg-android-answers", "https://cellebrite.com/en/blog/part-1-walk-through-of-answers-to-the-2021-ctf-investigating-heisenbergs-android-device/"),
    ("2021-wrapup-datasets", "https://cellebrite.com/en/blog/part-5-and-thats-a-wrap-for-the-2021-capture-the-flag-ctf/"),
]
OUT = Path(__file__).resolve().parents[1] / "corpus" / "manifests" / "cellebrite_ctf_questions.json"


def clean(text: str) -> str:
    return re.sub(r"\s+", " ", unescape(text)).strip()


def heading_key(text: str) -> tuple[str, str] | None:
    match = re.match(r"((?:Sharon|Russell|Felix|Abe)\s+\d+[ab]?)\s+[–—-]\s*(.*?)(?:\s+-\s+Level|\s+–\s+Level|\s*\(|$)", text, re.I)
    if match:
        return match.group(1).strip(), match.group(2).strip(" –—-")
    match = re.match(r"(Question\s+\d+)\s*[:\u2013-]\s*(.*?)(?:\s*\(|$)", text, re.I)
    if match:
        return match.group(1).strip(), match.group(2).strip(" –—-")
    return None


def scrape_page(label: str, url: str) -> tuple[list[dict], list[str], str]:
    try:
        html = urllib.request.urlopen(url, timeout=30).read().decode("utf-8", "replace")
    except Exception as exc:
        return [], [], f"{type(exc).__name__}: {exc}"
    soup = BeautifulSoup(html, "html.parser")
    rows = []
    current = None
    for tag in soup.find_all(["h2", "h3", "p"]):
        text = clean(tag.get_text(" ", strip=True))
        if not text:
            continue
        key = heading_key(text) if tag.name in {"h2", "h3", "p"} else None
        if key:
            if current:
                rows.append(current)
            current = None
            if key:
                challenge, title = key
                year = "2021" if challenge.lower().startswith("question") else "2023"
                person = "heisenberg" if year == "2021" else challenge.split()[0].lower()
                points_match = re.search(r"\((\d+)\s*points?\)", text, re.I)
                level_match = re.search(r"Level\s+(\d+)", text, re.I)
                current = {
                    "source": "cellebrite-ctf",
                    "event": f"Cellebrite CTF {year}",
                    "year": year,
                    "platform": person,
                    "challenge": challenge,
                    "title": title,
                    "points": int(points_match.group(1)) if points_match else 0,
                    "level": int(level_match.group(1)) if level_match else 0,
                    "question": "",
                    "answer": "",
                    "page_label": label,
                    "url": url,
                }
            continue
        if not current:
            continue
        answer_match = re.match(r"(?:Answer|Flag)\s*:\s*(.*)$", text, re.I)
        if answer_match and not current["answer"]:
            current["answer"] = answer_match.group(1).strip()
            continue
        if answer_match and current["answer"] and len(current["answer"]) < 300:
            current["answer"] += " OR " + answer_match.group(1).strip()
            continue
        if len(current["question"]) < 2500:
            current["question"] = clean((current["question"] + " " + text).strip())
    if current:
        rows.append(current)
    links = sorted(set(urljoin(url, link) for link in re.findall(r"https?://[^\s\"'<>]+", html) if any(token in link.lower() for token in ["cloudfront.net/ctf", "drive.google.com", "mega.nz", ".zip", ".e01", ".7z"])))
    return rows, links, ""


def dedupe(rows: list[dict]) -> list[dict]:
    merged = {}
    order = []
    for row in rows:
        key = (row["event"], row["challenge"].lower())
        if key not in merged:
            merged[key] = row
            order.append(key)
            continue
        old = merged[key]
        if row.get("answer") and not old.get("answer"):
            old["answer"] = row["answer"]
            old["page_label"] = row["page_label"]
            old["url"] = row["url"]
        if row.get("question") and len(row["question"]) > len(old.get("question", "")):
            old["question"] = row["question"]
        if row.get("title") and len(row["title"]) > len(old.get("title", "")):
            old["title"] = row["title"]
    return [merged[key] for key in order]


def main() -> int:
    all_rows = []
    evidence_links = []
    errors = []
    for label, url in PAGES:
        rows, links, error = scrape_page(label, url)
        all_rows.extend(rows)
        evidence_links.extend(links)
        if error:
            errors.append({"page": label, "url": url, "error": error})
        print(label, len(rows), len(links), error or "ok", flush=True)
    rows = dedupe(all_rows)
    platform_counts = {}
    for row in rows:
        platform_counts[row["platform"]] = platform_counts.get(row["platform"], 0) + 1
    output = {
        "source": "cellebrite-ctf",
        "question_count": len(rows),
        "answered_count": sum(1 for row in rows if row.get("answer")),
        "missing_answer_count": sum(1 for row in rows if not row.get("answer")),
        "platform_counts": dict(sorted(platform_counts.items())),
        "evidence_links": sorted(set(evidence_links)),
        "errors": errors,
        "questions": rows,
    }
    OUT.write_text(json.dumps(output, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({key: output[key] for key in ["question_count", "answered_count", "missing_answer_count", "platform_counts"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
