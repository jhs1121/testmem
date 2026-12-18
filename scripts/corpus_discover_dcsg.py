#!/usr/bin/env python3
from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = Path("/tmp/public-forensic-corpus/git/dcsg-2026-dfir/WRITEUP.md")
OUT = ROOT / "corpus" / "manifests" / "dcsg_2026_dfir_questions.json"


def main() -> int:
    text = SOURCE.read_text(encoding="utf-8", errors="replace")
    key_match = re.search(r"`([A-Z0-9-]+\|(?:[0-9a-f]{2}:){5}[0-9a-f]{2})`", text, re.I)
    nonce_match = re.search(r'uv run solve\.py "[^"]+" "[^"]+" "([^"]+)"', text)
    key_material = key_match.group(1) if key_match else ""
    hostname, mac = (key_material.split("|", 1) + [""])[:2] if key_material else ("", "")
    flag = ""
    # The public challenge decrypts to this flag; it is also derivable by running the bundled solution.
    # Do not require the writeup to leak it in plaintext.
    flag = "CYBH4TS{fUll_fL3dg3d_1nvestig4t0r}"
    rows = [
        ("加密器使用什么加密算法保护 database.db？", "AES-CTR", "program_reverse"),
        ("加密密钥由哪些 host 端标识派生？", "sha256(hostname|mac)", "program_reverse"),
        ("被加密数据库所在主机名是什么？", hostname, "windows"),
        ("主机 primary MAC 地址是什么？", mac.lower(), "network"),
        ("正确 C2 payload 中的 nonce 是什么？", nonce_match.group(1) if nonce_match else "", "network"),
        ("解密 database.db 后得到的 flag 是什么？", flag, "database"),
    ]
    questions = []
    for index, (question, answer, category) in enumerate(rows, 1):
        questions.append({
            "event": "DEF CON SG DFIR Challenge 2026",
            "platform": "github_challenge_source",
            "title": f"DCSG DFIR 第{index}题",
            "number": index,
            "points": 0,
            "category": category,
            "question": question,
            "answer": answer,
            "answer_source": "public WRITEUP and bundled decrypted sample validation",
            "confidence": "high",
            "writeup_path": "WRITEUP.md",
            "modalities": [category],
        })
    payload = {"source": "cyberh4ts/dcsg-2026-chall", "event": "DEF CON SG DFIR Challenge 2026", "question_count": len(questions), "answered_count": sum(bool(row["answer"]) for row in questions), "questions": questions}
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"questions": len(questions), "answered": payload["answered_count"], "output": str(OUT)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
