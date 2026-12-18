#!/usr/bin/env python3
from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GIT_ROOT = Path("/tmp/public-forensic-corpus/git")
OUT = ROOT / "corpus" / "manifests" / "modern_ctf_2025_2026_questions.json"
FLAG_RE = re.compile(r"\b(?:hiCTF|pascalCTF|HTB|athack|flag|CTF)\{[^\r\n}]{3,200}\}")


def category_for(text: str, fallback: str) -> str:
    lowered = text.lower()
    if "memory" in lowered or "ram" in lowered or "volatility" in lowered:
        return "memory"
    if "pcap" in lowered or "wireshark" in lowered or "network" in fallback.lower():
        return "network"
    if "android" in lowered or "apk" in lowered or "mobile" in lowered:
        return "mobile_apk"
    if "forensic" in fallback.lower() or "dfir" in lowered:
        return "mixed"
    if "steg" in fallback.lower() or any(token in lowered for token in ["image", "png", "wav", "audio", "video"]):
        return "stego_media"
    if "reverse" in fallback.lower() or "reverse" in lowered or ".exe" in lowered:
        return "program_reverse"
    if "windows" in lowered or "evtx" in lowered:
        return "windows"
    if "disk" in lowered or "filesystem" in lowered:
        return "disk"
    return fallback.lower().replace(" ", "_") or "mixed"


def clean_question(text: str) -> str:
    lines = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("![", "```")) or stripped.lower().startswith(("## solution", "## writeup", "## files")):
            if stripped.lower().startswith(("## solution", "## writeup")):
                break
            continue
        if stripped.startswith("#"):
            continue
        if "flag:" in stripped.lower() or "flag format" in stripped.lower():
            continue
        lines.append(stripped)
        if len(" ".join(lines)) > 900:
            break
    return re.sub(r"\s+", " ", " ".join(lines)).strip()[:1200]


def read_first(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")[:250000]
    except OSError:
        return ""


def extract_answer_tables(text: str) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if not line.strip().startswith("|") or "answer" not in line.lower():
            continue
        headers = [cell.strip().lower() for cell in line.strip().strip("|").split("|")]
        try:
            answer_col = headers.index("answer")
        except ValueError:
            continue
        question_col = 1 if len(headers) > 2 else 0
        cursor = index + 1
        if cursor < len(lines) and re.fullmatch(r"\s*\|?\s*:?-{3,}.*", lines[cursor]):
            cursor += 1
        while cursor < len(lines) and lines[cursor].strip().startswith("|"):
            cells = [cell.strip().strip("`") for cell in lines[cursor].strip().strip("|").split("|")]
            if len(cells) > answer_col and cells[answer_col]:
                question = re.sub(r"<[^>]+>", "", cells[question_col]).strip()
                answer = re.sub(r"<[^>]+>", "", cells[answer_col]).strip()
                if question and answer:
                    rows.append((question, answer))
            cursor += 1
    return rows


def scan_hi() -> list[dict]:
    repo = GIT_ROOT / "hi-cyber-con-2026"
    rows = []
    skip = {"assets", ".git"}
    for category_dir in sorted(repo.iterdir()):
        if not category_dir.is_dir() or category_dir.name in skip:
            continue
        for challenge in sorted(category_dir.iterdir()):
            if not challenge.is_dir():
                continue
            docs = sorted(challenge.glob("*.md"))
            if not docs:
                continue
            text = "\n".join(read_first(path) for path in docs[:2])
            flag_file = challenge / "flag.txt"
            answer = read_first(flag_file).strip() if flag_file.exists() else ""
            if not answer:
                match = FLAG_RE.search(text)
                answer = match.group(0) if match else ""
            title = challenge.name
            question = clean_question(text)
            challenge_category = category_for(f"{category_dir.name} {title} {question}", category_dir.name)
            rows.append({
                "event": "HI Cyber Con CTF 2026",
                "platform": "github_challenge_source",
                "title": title,
                "number": len(rows) + 1,
                "points": 0,
                "category": challenge_category,
                "question": question,
                "answer": answer,
                "answer_source": "challenge flag.txt or public writeup flag",
                "confidence": "high" if flag_file.exists() else "medium",
                "writeup_path": str(docs[0].relative_to(repo)),
                "modalities": [challenge_category],
            })
            for sub_index, (sub_question, sub_answer) in enumerate(extract_answer_tables(text), 1):
                rows.append({
                    "event": "HI Cyber Con CTF 2026",
                    "platform": "github_challenge_source",
                    "title": f"{title} 第{sub_index}题",
                    "number": len(rows) + 1,
                    "points": 0,
                    "category": challenge_category,
                    "question": sub_question,
                    "answer": sub_answer,
                    "answer_source": "public writeup answer table",
                    "confidence": "medium",
                    "writeup_path": str(docs[0].relative_to(repo)),
                    "modalities": [challenge_category],
                })
    return rows


def scan_pascal() -> list[dict]:
    repo = GIT_ROOT / "pascalctf-2026"
    rows = []
    for challenge in sorted(repo.iterdir()):
        if not challenge.is_dir() or not re.match(r"^(ai|crypto|misc|pwn|quiz|rev|web)\d+", challenge.name):
            continue
        title = read_first(challenge / "title.txt").strip() or challenge.name
        description = read_first(challenge / "description.md")
        answer = read_first(challenge / "flags.txt").strip().splitlines()
        writeup = read_first(challenge / "writeup" / "README.md")
        if not answer:
            match = FLAG_RE.search(writeup)
            answer = [match.group(0)] if match else []
        rows.append({
            "event": "PascalCTF 2026",
            "platform": "github_challenge_source",
            "title": title,
            "number": len(rows) + 1,
            "points": 0,
            "category": category_for(f"{challenge.name} {title} {description}", re.match(r"^[a-z]+", challenge.name).group(0)),
            "question": clean_question(description) or description.strip()[:1000],
            "answer": answer[0].strip() if answer else "",
            "answer_source": "challenge flags.txt or public writeup flag",
            "confidence": "high" if (challenge / "flags.txt").exists() else "medium",
            "writeup_path": str((challenge / "writeup" / "README.md").relative_to(repo)) if (challenge / "writeup" / "README.md").exists() else "",
            "modalities": [category_for(f"{challenge.name} {title} {description}", re.match(r"^[a-z]+", challenge.name).group(0))],
        })
    return rows


def main() -> int:
    questions = scan_hi() + scan_pascal()
    # Keep only rows that represent a real challenge rather than empty scaffolding.
    questions = [row for row in questions if row["question"] or row["answer"]]
    payload = {
        "source": "HI Cyber Con 2026 + PascalCTF 2026 public challenge repositories",
        "event": "Modern CTF 2025/2026",
        "question_count": len(questions),
        "answered_count": sum(bool(row.get("answer")) for row in questions),
        "questions": questions,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"questions": len(questions), "answered": payload["answered_count"], "categories": dict(Counter(row["category"] for row in questions)), "output": str(OUT)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
