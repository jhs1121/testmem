#!/usr/bin/env python3
from __future__ import annotations

import json
import re
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = Path("/tmp/public-forensic-corpus/git/where-is-evidence/2021长安杯民间.xlsx")
OUT = ROOT / "corpus" / "manifests" / "changan_cup_2021_answers.json"
NS = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}


def xlsx_rows(path: Path) -> list[list[str]]:
    archive = zipfile.ZipFile(path)
    shared = []
    try:
        root = ET.fromstring(archive.read("xl/sharedStrings.xml"))
        for item in root.findall("m:si", NS):
            shared.append("".join(node.text or "" for node in item.findall(".//m:t", NS)))
    except KeyError:
        pass
    rows = []
    for sheet_name in sorted(name for name in archive.namelist() if re.fullmatch(r"xl/worksheets/sheet\d+\.xml", name)):
        sheet = ET.fromstring(archive.read(sheet_name))
        for row in sheet.findall(".//m:row", NS):
            cells: dict[int, str] = {}
            for cell in row.findall("m:c", NS):
                reference = cell.get("r", "")
                letters = re.sub(r"\d", "", reference)
                column = 0
                for char in letters:
                    column = column * 26 + ord(char.upper()) - 64
                value_node = cell.find("m:v", NS)
                inline = cell.find("m:is", NS)
                value = ""
                if inline is not None:
                    value = "".join(node.text or "" for node in inline.findall(".//m:t", NS))
                elif value_node is not None:
                    value = value_node.text or ""
                    if cell.get("t") == "s" and value:
                        value = shared[int(value)]
                cells[column] = value.strip()
            if cells:
                rows.append([cells.get(index, "") for index in range(1, max(cells) + 1)])
    return rows


def main() -> int:
    rows = xlsx_rows(SOURCE)
    questions = []
    evidence_notes = []
    for row in rows:
        padded = row + ["", "", ""]
        number_text, question, answer = padded[0], padded[1], padded[2]
        if question and not answer and not number_text.replace(".0", "").isdigit():
            evidence_notes.append(question)
            continue
        if not question or not answer:
            continue
        try:
            number = int(float(number_text))
        except (ValueError, TypeError):
            continue
        lower_question = question.lower()
        if "apk" in lower_question or "检材一" in question:
            category = "mobile_apk"
        elif any(token in question for token in ["服务器", "宝塔", "网站", "数据库", "node", "集群", "转发"]):
            category = "server_linux"
        elif any(token in question for token in ["计算机", "windows", "浏览器", "电脑"]):
            category = "computer_windows"
        else:
            category = "mixed"
        questions.append({
            "event": "长安杯 2021",
            "platform": "domestic_comprehensive",
            "title": f"长安杯2021 第{number}题",
            "number": number,
            "points": 0,
            "category": category,
            "question": question,
            "answer": answer,
            "answer_source": "community answer workbook redistributed in zhangang123/Where-Is-Evidence",
            "modalities": [category],
        })
    payload = {
        "source": "zhangang123/Where-Is-Evidence",
        "event": "长安杯 2021",
        "description": "Community answer workbook for the 2021 Changan Cup digital forensics competition; questions cover APK, Linux server, Windows and network forensics.",
        "evidence_notes": evidence_notes,
        "question_count": len(questions),
        "questions": questions,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"questions": len(questions), "notes": len(evidence_notes), "output": str(OUT)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
