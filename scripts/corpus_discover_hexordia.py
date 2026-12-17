#!/usr/bin/env python3
import json,re,urllib.request
from pathlib import Path
from bs4 import BeautifulSoup

PAGES = [
    ("MVS 2026", "android", "https://www.hexordia.com/blog/magnet-virtual-summit-2026-ctf-android-questions"),
    ("MVS 2026", "ios", "https://www.hexordia.com/blog/magnet-virtual-summit-2026-ctf-ios-questions"),
    ("MVS 2026", "macos", "https://www.hexordia.com/blog/magnet-virtual-summit-2026-ctf-mac-questions"),
    ("MSAB 2026", "android", "https://www.hexordia.com/blog/2026-msab-ctf-android-questions"),
    ("MSAB 2026", "ios", "https://www.hexordia.com/blog/2026-msab-ctf-ios-questions"),
]

def clean(text):
    return re.sub(r"\s+", " ", text or "").strip()

def scrape(event, platform, url):
    html = urllib.request.urlopen(url, timeout=30).read().decode("utf-8", "replace")
    soup = BeautifulSoup(html, "html.parser")
    rows = []
    current = None
    expect_answer = False
    for tag in soup.find_all(["h4", "p"]):
        text = clean(tag.get_text(" ", strip=True))
        if tag.name == "h4":
            if current:
                rows.append(current)
            title = text
            if re.search(r"\(\d+\s+Points\)", title, re.I):
                points_match = re.search(r"\((\d+)\s+Points\)", title, re.I)
                current = {
                    "event": event,
                    "platform": platform,
                    "title": title,
                    "points": int(points_match.group(1)) if points_match else 0,
                    "question": "",
                    "answer": "",
                    "evidence_paths": [],
                    "explanation": "",
                    "url": url,
                }
            else:
                current = None
            expect_answer = False
            continue
        if not current or not text:
            continue
        if text.upper() == "FLAG":
            expect_answer = True
            continue
        if expect_answer and not current["answer"]:
            current["answer"] = text
            expect_answer = False
            continue
        if not current["question"]:
            current["question"] = text
            continue
        if re.match(r"^(?:[\\/]?(?:private|data|users|system|var)[\\/]|/(?:private|data|users|system|var)/)", text, re.I):
            current["evidence_paths"].append(text)
        elif len(current["explanation"]) < 2000:
            current["explanation"] = clean((current["explanation"] + " " + text).strip())
    if current:
        rows.append(current)
    return rows

def main():
    rows = []
    errors = []
    for event, platform, url in PAGES:
        try:
            rows.extend(scrape(event, platform, url))
        except Exception as exc:
            errors.append({"url": url, "error": str(exc)})
    out = {"source": "hexordia-public-ctf-questions", "question_count": len(rows), "questions": rows, "errors": errors}
    path = Path(__file__).resolve().parents[1] / "corpus" / "manifests" / "hexordia_ctf_questions.json"
    path.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"questions": len(rows), "errors": len(errors), "path": str(path)}, ensure_ascii=False))

if __name__ == "__main__":
    main()
