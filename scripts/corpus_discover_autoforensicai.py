#!/usr/bin/env python3
from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = Path("/tmp/public-forensic-corpus/git/autoforensicai_data")
OUT = ROOT / "corpus" / "manifests" / "autoforensicai_domestic_cases.json"


def strip_md(value: str) -> str:
    value = re.sub(r"<[^>]+>", "", value)
    return value.replace("**", "").replace("`", "").strip()


def parse_pinghang() -> list[dict]:
    base = SOURCE / "cases" / "2025平航杯" / "wp_batches"
    rows = []
    category_names = {"C": "computer_windows", "A": "ai_reverse", "M": "mobile", "E": "program_reverse", "S": "server_linux", "N": "network"}
    for path in sorted(base.glob("*.md")):
        text = path.read_text(encoding="utf-8", errors="replace")
        for match in re.finditer(r"^##\s+(?:Q\s+)?([CMESNA])(\d+)(?:【[^】]+】)?\s*[—-]\s+([^\n]+)\n(?P<body>.*?)(?=^##\s+(?:Q\s+)?[CMESNA]\d+|\Z)", text, re.M | re.S):
            prefix, number, title, body = match.groups()
            question_match = re.search(r"^>\s*(.+?)\n\s*\n", body, re.M | re.S)
            answer_match = re.search(r"\*\*答案\*\*：\s*`([^`\n]+)`", body)
            confidence_match = re.search(r"\*\*置信\*\*：([^\n\s]+)", body)
            rows.append({
                "event": "平航杯 2025 电子取证",
                "platform": prefix,
                "title": f"{prefix}{number} {strip_md(title)}",
                "number": int(number),
                "points": 10,
                "category": category_names.get(prefix, "mixed"),
                "question": re.sub(r"\s+", " ", question_match.group(1)).strip() if question_match else strip_md(title),
                "answer": answer_match.group(1).strip() if answer_match else "",
                "confidence": confidence_match.group(1) if confidence_match else "",
                "writeup_path": str(path.relative_to(SOURCE)),
                "modalities": [category_names.get(prefix, "mixed")],
                "evidence_note": "Original evidence images are referenced by the writeup but not redistributed in the repository.",
            })
    return rows


def parse_fic() -> list[dict]:
    path = SOURCE / "cases" / "2026FIC" / "answers_final_legacy.md"
    rows = []
    if not path.exists():
        return rows
    text = path.read_text(encoding="utf-8", errors="replace")
    in_table = False
    for line in text.splitlines():
        if line.startswith("| # | 题目 |"):
            in_table = True
            continue
        if in_table and not line.startswith("|"):
            break
        if not in_table or line.startswith("|---"):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) < 5:
            continue
        number = re.sub(r"\D", "", cells[0])
        answer = strip_md(cells[2])
        resolved = bool(answer) and not answer.startswith("❌")
        rows.append({
            "event": "FIC 2026 电子取证",
            "platform": "computer",
            "title": f"FIC Q{number} {strip_md(cells[1])}",
            "number": int(number or 0),
            "points": 10,
            "category": "computer_linux",
            "question": strip_md(cells[1]),
            "answer": answer if resolved else "",
            "answer_status": "resolved" if resolved else "unresolved_or_cross_role",
            "confidence": strip_md(cells[3]),
            "evidence_position": strip_md(cells[4])[:1000],
            "writeup_path": str(path.relative_to(SOURCE)),
            "modalities": ["server_linux", "mobile", "encrypted_container"],
        })
    return rows


def main() -> int:
    questions = parse_pinghang() + parse_fic()
    payload = {
        "source": "HJSSSRX/autoforensicai_data",
        "description": "Public Chinese electronic-data forensic competition cases and writeups collected by the AutoForensicAI project.",
        "question_count": len(questions),
        "questions": questions,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"questions": len(questions), "output": str(OUT)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
