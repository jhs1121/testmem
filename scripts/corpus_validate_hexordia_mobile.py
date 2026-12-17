#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "sidecar"))

from macdfir_sidecar.db import connect, create_case
from macdfir_sidecar.evidence import import_evidence
from macdfir_sidecar.triage import triage_evidence


def alternatives(answer: str) -> list[str]:
    values = []
    for part in re.split(r"\s+OR\s+", answer or "", flags=re.I):
        part = part.strip().strip("'‘’\"“”")
        if not part:
            continue
        variants = [part]
        compact_space = re.sub(r"\s+", "", part)
        if len(compact_space) >= 5 and compact_space != part:
            variants.append(compact_space)
        if re.fullmatch(r"[0-9A-Fa-f]{32}", part):
            variants.append("-".join([part[0:8], part[8:12], part[12:16], part[16:20], part[20:32]]))
        if re.fullmatch(r"[-+]?\d+\.\d+,\s*[-+]?\d+\.\d+", part):
            variants.append(part.replace(", ", ","))
            variants.append(part.replace(",", ", "))
        for value in variants:
            value = value.strip()
            if len(value) >= 3:
                values.append(value)
    return list(dict.fromkeys(values))


def artifact_texts(case_path: Path) -> list[dict[str, str]]:
    conn = connect(case_path)
    rows = conn.execute("SELECT id,name,artifact_type,storage_path,row_count FROM artifacts ORDER BY id").fetchall()
    out = []
    for artifact_id, name, artifact_type, storage, row_count in rows:
        path = Path(storage or "")
        if not path.exists() or not path.is_file() or path.stat().st_size > 512 * 1024 * 1024:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        out.append({"artifact_id": str(artifact_id), "name": str(name), "artifact_type": str(artifact_type), "path": str(path), "text": text, "row_count": str(row_count or 0)})
    return out


def structured_small_numeric_hit(case_path: Path, answer: str) -> dict | None:
    """Match tiny numeric answers only against structured count-like JSON fields.

    A raw substring search for answers such as "3" is meaningless in forensic
    output, so the generic matcher intentionally ignores them. JSONL artifacts,
    however, can carry exact semantics like estimated_external_contact_count=3;
    use those fields instead of allowing false-positive substring hits.
    """
    if not re.fullmatch(r"\d{1,2}", answer or ""):
        return None
    wanted = int(answer)
    conn = connect(case_path)
    rows = conn.execute("SELECT id,name,artifact_type,storage_path FROM artifacts ORDER BY id").fetchall()
    for artifact_id, name, artifact_type, storage in rows:
        if str(artifact_type) != "mobile_app_specialized":
            continue
        path = Path(storage or "")
        if not path.exists() or not path.is_file() or path.suffix != ".jsonl" or path.stat().st_size > 128 * 1024 * 1024:
            continue
        try:
            handle = path.open("r", encoding="utf-8", errors="replace")
        except OSError:
            continue
        with handle:
            for line_number, line in enumerate(handle, 1):
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(row, dict):
                    continue
                for key, value in row.items():
                    lowered_key = str(key).lower()
                    if lowered_key not in {"estimated_external_contact_count", "external_contact_count", "contact_count"}:
                        continue
                    try:
                        numeric = int(value)
                    except (TypeError, ValueError):
                        continue
                    if numeric == wanted:
                        return {
                            "artifact": str(name),
                            "artifact_type": str(artifact_type),
                            "answer_matched": answer,
                            "context": f"line {line_number}: {key}={value}; row_type={row.get('record_type', '')}",
                        }
    return None


def evaluate(case_path: Path, event: str, platform: str) -> dict:
    manifest = json.loads((REPO / "corpus" / "manifests" / "hexordia_ctf_questions.json").read_text(encoding="utf-8"))
    questions = [q for q in manifest.get("questions", []) if q.get("event") == event and q.get("platform") == platform]
    texts = artifact_texts(case_path)
    results = []
    hits = 0
    for question in questions:
        answer = str(question.get("answer") or "")
        candidates = alternatives(answer)
        found = []
        small_numeric = structured_small_numeric_hit(case_path, answer)
        if small_numeric:
            found.append(small_numeric)
        if not found and candidates:
            lowered_candidates = [(candidate, candidate.lower()) for candidate in candidates]
            for artifact in texts:
                lowered = artifact["text"].lower()
                for candidate, candidate_lowered in lowered_candidates:
                    pos = lowered.find(candidate_lowered)
                    if pos < 0 and not re.search(r"\s", candidate):
                        compact_text = re.sub(r"\s+", "", lowered)
                        compact_pos = compact_text.find(candidate_lowered)
                        if compact_pos >= 0:
                            pos = max(0, min(len(artifact["text"]) - 1, compact_pos))
                    if pos < 0:
                        continue
                    found.append({
                        "artifact": artifact["name"],
                        "artifact_type": artifact["artifact_type"],
                        "answer_matched": candidate,
                        "context": artifact["text"][max(0, pos - 160):pos + len(candidate) + 160],
                    })
                    break
                if found:
                    break
        if found:
            hits += 1
        results.append({
            "title": question.get("title"),
            "points": question.get("points"),
            "question": question.get("question"),
            "expected_answer": answer,
            "answer_found_in_artifacts": bool(found),
            "hit": found[0] if found else None,
        })
    return {
        "event": event,
        "platform": platform,
        "questions": len(results),
        "answers_present_in_artifacts": hits,
        "artifact_files_scanned": len(texts),
        "results": results,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("evidence_zip")
    parser.add_argument("case_dir")
    parser.add_argument("--event", default="MVS 2026")
    parser.add_argument("--platform", default="ios")
    parser.add_argument("--output", default="")
    args = parser.parse_args()
    case_path = Path(args.case_dir).expanduser().resolve()
    shutil.rmtree(case_path, ignore_errors=True)
    case_path.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    create_case(case_path, f"{args.event} {args.platform} validation")
    evidence = import_evidence(str(case_path), args.evidence_zip, Path(args.evidence_zip).name)
    triage = triage_evidence(str(case_path), int(evidence["id"]), execute=True)
    evaluation = evaluate(case_path, args.event, args.platform)
    output = {
        "evidence": {"id": evidence["id"], "type": evidence["evidence_type"], "path": args.evidence_zip},
        "triage": {
            "category": triage.get("category"),
            "errors": triage.get("errors"),
            "artifact_count": triage.get("artifact_count"),
            "actions": [{"action": x.get("action"), "ok": x.get("ok"), "error": x.get("error", "")[:300]} for x in triage.get("results", [])],
        },
        "evaluation": evaluation,
        "elapsed_seconds": round(time.monotonic() - started, 3),
    }
    text = json.dumps(output, ensure_ascii=False, indent=2)
    if args.output:
        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output).write_text(text, encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
