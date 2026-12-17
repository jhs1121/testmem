#!/usr/bin/env python3
from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = Path("/tmp/public-forensic-corpus/git/forensicskb/02-WriteUp")
OUT = ROOT / "corpus" / "manifests" / "forensicskb_domestic_writeups.json"
QUESTION_RE = re.compile(r"^#{3,4}\s*(?:Q\s*)?(\d{1,3})[、.\s]+(.+?)\s*$", re.M)
SECTION_RE = re.compile(r"^##\s+(.+?)\s*$", re.M)


def frontmatter(text: str) -> dict[str, str]:
    if not text.startswith("---"):
        return {}
    end = text.find("\n---", 3)
    if end < 0:
        return {}
    data = {}
    for line in text[3:end].splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        data[key.strip()] = value.strip().strip('"')
    return data


def category_for(section: str, question: str, tags: str) -> str:
    # Prefer the immediate evidence section and question wording. Global document tags
    # often list every competition modality and otherwise swamp the per-question class.
    text = f"{section} {question}".lower()
    if "内存" in text or "veracrypt" in text:
        return "memory"
    if any(token in text for token in ["服务器", "mysql", "数据库", "docker", "k8s", "api 服务器", "网站", "redis"]):
        return "server_linux"
    if "apk" in text or "逆向包" in text:
        return "mobile_apk"
    if any(token in text for token in ["鸿蒙", "安卓", "手机", "微信", "高德地图", "通讯录", "朋友圈"]):
        return "mobile"
    if any(token in text for token in ["流量", "pcap", "wireshark", "cobaltstrike"]):
        return "network"
    if "邮件" in text:
        return "email"
    if any(token in text for token in ["计算机", "pc", "windows", "浏览器", "日志"]):
        return "computer_windows"
    if any(token in text for token in ["u盘", "磁盘", "介质", "硬盘", "删除文件"]):
        return "disk"
    if any(token in text for token in ["隐写", "图片", "音频", "视频"]):
        return "stego_media"
    if any(token in text for token in ["程序功能", "逆向", "恶意程序", "木马"]):
        return "program_reverse"
    return "mixed"


def extract_answer(body: str) -> tuple[str, str]:
    official = re.search(r"官方答案\s*[:：]\s*([^\n]+)", body)
    if official:
        return official.group(1).strip(), "official_answer_in_disputed_note"
    answer = re.search(r"\*\*答案\*\*\s*\n+\s*([^\n]+)", body)
    if answer:
        return answer.group(1).strip(), "writeup_answer"
    answer = re.search(r"\*\*Answer\*\*\s*\n+\s*([^\n]+)", body, re.I)
    if answer:
        return answer.group(1).strip(), "writeup_answer_case_insensitive"
    return "", "not_explicitly_marked"


def main() -> int:
    questions = []
    documents = []
    for path in sorted(SOURCE_ROOT.rglob("*.md")):
        if path.name == "README.md":
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            text = path.read_text(encoding="utf-8", errors="replace")
        meta = frontmatter(text)
        matches = list(QUESTION_RE.finditer(text))
        if not matches:
            continue
        event_parts = [meta.get("competition", ""), meta.get("year", ""), meta.get("stage", "")]
        event = " ".join(part.strip('"') for part in event_parts if part and part.strip('"')) or meta.get("title", path.stem).strip('"')
        document_questions = 0
        answered = 0
        section_positions = list(SECTION_RE.finditer(text))
        for index, match in enumerate(matches):
            end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
            body = text[match.end():end]
            section = ""
            for section_match in section_positions:
                if section_match.start() < match.start():
                    section = section_match.group(1)
                else:
                    break
            question = re.sub(r"\s+", " ", match.group(2)).strip()
            # Avoid mistaking technique headings inside a writeup for numbered questions when no answer block exists anywhere nearby.
            answer, answer_source = extract_answer(body)
            category = category_for(section, question, meta.get("tags", ""))
            number = int(match.group(1))
            questions.append({
                "event": event,
                "platform": "domestic_comprehensive",
                "title": f"{event} 第{number}题",
                "number": number,
                "points": 0,
                "category": category,
                "section": section,
                "question": question,
                "answer": answer,
                "answer_source": answer_source,
                "confidence": "high" if answer else "low",
                "writeup_path": str(path.relative_to(SOURCE_ROOT)),
                "modalities": [category],
                "images_in_document": int(meta.get("images") or 0),
            })
            document_questions += 1
            answered += bool(answer)
        documents.append({
            "path": str(path.relative_to(SOURCE_ROOT)),
            "event": event,
            "title": meta.get("title", path.stem).strip('"'),
            "year": meta.get("year", ""),
            "questions": document_questions,
            "answered": answered,
            "images": int(meta.get("images") or 0),
            "tags": meta.get("tags", ""),
        })
    payload = {
        "source": "YANGnh/ForensicsKB",
        "event": "国内电子数据取证比赛 Writeup 汇总",
        "description": "Machine-extracted numbered questions and marked answers from ForensicsKB domestic writeups. OCRed screenshots remain in the source repository and are not copied into git.",
        "question_count": len(questions),
        "answered_count": sum(bool(item.get("answer")) for item in questions),
        "documents": documents,
        "questions": questions,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    counts = Counter(item["category"] for item in questions)
    print(json.dumps({"questions": len(questions), "answered": payload["answered_count"], "documents": len(documents), "categories": dict(counts), "output": str(OUT)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
