#!/usr/bin/env python3
from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = Path("/tmp/public-forensic-corpus/git/meiyacup-wp")
OUT = ROOT / "corpus" / "manifests" / "meiyacup_2021_2022_answers.json"
QUESTION_RE = re.compile(r"(?:^|\n)\s*(\d{1,3})[.、]\s*(.+?)\s*答案\s*[:：]\s*([^\n]+)", re.S)


def category_for(text: str) -> str:
    lowered = text.lower()
    if "apk" in lowered:
        return "mobile_apk"
    if any(token in text for token in ["手机", "电话", "微信", "whatsapp", "蓝牙", "ios", "iphone"]):
        return "mobile"
    if any(token in text for token in ["服务器", "数据库", "mysql", "网站", "后台"]):
        return "server_linux"
    if any(token in text for token in ["计算机", "电脑", "windows", "浏览器"]):
        return "computer_windows"
    if "内存" in text:
        return "memory"
    if "流量" in text or "pcap" in lowered:
        return "network"
    if "邮件" in text:
        return "email"
    if any(token in text for token in ["磁盘", "硬盘", "u盘"]):
        return "disk"
    return "mixed"


def main() -> int:
    try:
        from pypdf import PdfReader
    except ImportError as exc:
        raise SystemExit("pypdf is required: python3 -m pip install --user pypdf") from exc
    questions = []
    documents = []
    for path in sorted(SOURCE_ROOT.glob("*.pdf")):
        reader = PdfReader(str(path))
        text = "\n".join(page.extract_text() or "" for page in reader.pages)
        year_match = re.search(r"(20\d{2})", path.name)
        event = f"美亚杯 {year_match.group(1) if year_match else ''}".strip()
        count = 0
        for match in QUESTION_RE.finditer(text):
            number = int(match.group(1))
            question = re.sub(r"\s+", " ", match.group(2)).strip()
            answer = re.sub(r"\s+", " ", match.group(3)).strip()
            if len(question) < 4 or len(question) > 1200 or not answer:
                continue
            category = category_for(question)
            questions.append({
                "event": event,
                "platform": "domestic_comprehensive",
                "title": f"{event} 第{number}题",
                "number": number,
                "points": 0,
                "category": category,
                "question": question,
                "answer": answer,
                "answer_source": "public MeiyaCup-wp PDF text extraction",
                "confidence": "medium",
                "writeup_path": path.name,
                "modalities": [category],
            })
            count += 1
        documents.append({"path": path.name, "event": event, "pages": len(reader.pages), "questions": count})
    payload = {
        "source": "mrl64/MeiyaCup-wp",
        "event": "美亚杯 2021/2022",
        "description": "Numbered questions and explicit answers extracted from public Meiya Cup writeup PDFs. PDF extraction can have line-break artifacts; use as answer hints rather than authoritative originals.",
        "question_count": len(questions),
        "answered_count": sum(bool(item.get("answer")) for item in questions),
        "documents": documents,
        "questions": questions,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"questions": len(questions), "documents": documents, "categories": dict(Counter(item["category"] for item in questions)), "output": str(OUT)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
