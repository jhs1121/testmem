#!/usr/bin/env python3
from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE_REPO = Path("/tmp/public-forensic-corpus/git/shuzheng-cup-writeups")
OUTPUT = ROOT / "corpus" / "manifests" / "shuzheng_cup_2026_ai_forgeries.json"


def clean_answer(value: str) -> str:
    value = re.sub(r"<[^>]+>", "", value)
    value = value.replace("**", "").replace("`", "").strip()
    value = re.sub(r"（.*?）", "", value).strip()
    return value


def main() -> int:
    markdown_path = SOURCE_REPO / "WP_2026数证杯初赛AI鉴伪.md"
    text = markdown_path.read_text(encoding="utf-8")
    questions = []
    for line in text.splitlines():
        match = re.match(r"\|\s*第\s*(\d+)\s*题\s*\|\s*`([^`]+)`[^|]*\|\s*([^|]+?)\s*\|\s*(.*?)\s*\|", line)
        if not match:
            continue
        number, evidence_name, category, answer = match.groups()
        section_match = re.search(rf"###\s*第\s*{number}\s*题(?P<body>.*?)(?=\n###\s*第\s*\d+\s*题|\Z)", text, re.S)
        body = section_match.group("body") if section_match else ""
        question_match = re.search(r"原题题干\*\*：(.*?)(?:\n\s*>|\n\n)", body, re.S)
        question = re.sub(r"\s+", " ", question_match.group(1)).strip() if question_match else ""
        questions.append({
            "event": "数证杯 2026 初赛",
            "platform": "ai_forgeries",
            "title": f"AI 鉴伪第 {number} 题",
            "number": int(number),
            "points": 10,
            "category": category.strip(),
            "question": question,
            "answer": clean_answer(answer),
            "answer_note": answer.replace("**", "").strip(),
            "evidence_name": evidence_name,
            "evidence_paths": [f"人工智能检材/{number}/{evidence_name}" if not evidence_name.endswith('.zip') else f"人工智能检材/{number}/"],
            "writeup_source": "https://github.com/smallmushrooms7/shuzheng-cup/blob/main/WP_2026数证杯初赛AI鉴伪.md",
            "evidence_url": "https://github.com/smallmushrooms7/shuzheng-cup/raw/main/%E6%A3%80%E6%9D%90/%E4%BA%BA%E5%B7%A5%E6%99%BA%E8%83%BD%E6%A3%80%E6%9D%90.zip",
            "modalities": ["stego_media", "ai_forgeries"],
        })
    payload = {
        "source": "smallmushrooms7/shuzheng-cup",
        "event": "数证杯 2026 初赛 AI 图像鉴伪",
        "description": "Public community writeup and evidence archive for the 2026 Shuzheng Cup preliminary AI image forgery track; answers are writeup author answers, not official answer key.",
        "question_count": len(questions),
        "questions": questions,
    }
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"questions": len(questions), "output": str(OUTPUT)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
