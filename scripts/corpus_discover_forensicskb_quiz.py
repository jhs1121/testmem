#!/usr/bin/env python3
from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = Path("/tmp/public-forensic-corpus/git/forensicskb/03-理论知识/客观题题库_题目与答案.md")
OUT = ROOT / "corpus" / "manifests" / "forensicskb_theory_quiz.json"
RE = re.compile(r"\*\*(\d+)\.\s*题目：\*\*\s*(.+?)\n+\*\*答案：\*\*\s*([^\n]+)")


def main() -> int:
    text = SOURCE.read_text(encoding="utf-8")
    questions = []
    for match in RE.finditer(text):
        question = re.sub(r"\s+", " ", match.group(2)).strip()
        answer = match.group(3).strip()
        questions.append({
            "event": "电子数据取证理论题库",
            "platform": "domestic_theory",
            "title": f"理论题库 第{int(match.group(1))}题",
            "number": int(match.group(1)),
            "points": 0,
            "category": "theory",
            "question": question,
            "answer": answer,
            "answer_source": "ForensicsKB theory quiz markdown",
            "confidence": "high",
            "modalities": ["other"],
        })
    payload = {
        "source": "YANGnh/ForensicsKB theory quiz",
        "event": "电子数据取证理论题库",
        "question_count": len(questions),
        "answered_count": len(questions),
        "questions": questions,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"questions": len(questions), "output": str(OUT)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
