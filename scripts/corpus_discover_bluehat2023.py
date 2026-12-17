#!/usr/bin/env python3
from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = Path("/tmp/public-forensic-corpus/git/bluehat-2023-quals/取证/questions.txt")
OUT = ROOT / "corpus" / "manifests" / "bluehat_2023_forensics_questions.json"


def classify_category(text: str) -> str:
    if "APK" in text:
        return "mobile_apk"
    if "手机" in text:
        return "mobile"
    if "内存" in text or "VeraCrypt" in text or "LMHASH" in text:
        return "memory"
    if "服务器" in text or "MySQL" in text or "数据库" in text or "网站" in text:
        return "server_linux"
    if "计算机" in text or "pc.e01" in text:
        return "computer_windows"
    return "mixed"


def main() -> int:
    payload = json.loads(SOURCE.read_text(encoding="utf-8"))
    questions = []
    for item in payload.get("data") or []:
        text = str(item.get("name") or "").strip()
        category = classify_category(text)
        questions.append({
            "event": "蓝帽杯 2023 初赛",
            "platform": "domestic_comprehensive",
            "title": f"蓝帽杯2023 取证 {item.get('id')}",
            "number": int(item.get("id") or 0),
            "points": float(item.get("score") or 0),
            "category": category,
            "question": re.sub(r"^【[^】]+】", "", text),
            "answer": "",
            "answer_source": "public question inventory only; answers not distributed",
            "modalities": [category],
        })
    payload_out = {
        "source": "CTF-Archives/2023-Bluehat-Quals",
        "event": "蓝帽杯 2023 初赛",
        "description": "Public question inventory for the 2023 Bluehat Cup forensics track, covering APK/mobile/computer/memory/server investigation.",
        "question_count": len(questions),
        "questions": questions,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(payload_out, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"questions": len(questions), "output": str(OUT)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
