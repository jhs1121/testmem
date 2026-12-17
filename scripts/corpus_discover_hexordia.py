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
    for heading in soup.find_all("h4"):
        title = clean(heading.get_text(" ", strip=True))
        if not re.search(r"\(\d+\s+Points\)", title, re.I):
            continue
        question = ""
        sibling = heading.find_next_sibling()
        while sibling and sibling.name != "h4":
            if sibling.name == "p":
                question = clean(sibling.get_text(" ", strip=True))
                break
            sibling = sibling.find_next_sibling()
        following = clean(" ".join(x.get_text(" ", strip=True) for x in heading.find_all_next(limit=35)))
        answer = ""
        flag_match = re.search(r"FLAG\s+(.{1,180}?)(?=\s+[A-Z][A-Za-z’' -]{2,80}\s+\(\d+\s+Points\)|$)", following)
        if flag_match:
            answer = clean(flag_match.group(1))
        points_match = re.search(r"\((\d+)\s+Points\)", title, re.I)
        rows.append({
            "event": event,
            "platform": platform,
            "title": title,
            "points": int(points_match.group(1)) if points_match else 0,
            "question": question,
            "answer": answer,
            "url": url,
        })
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
