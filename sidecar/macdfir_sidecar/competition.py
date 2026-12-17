from __future__ import annotations

import csv
import json
import re
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, row_to_dict, utc_now

CATEGORY_EVIDENCE_TYPES = {
    "mobile": {"ios_backup", "ios_backup_archive", "ios_filesystem_archive", "android_extraction", "android_archive", "androidqf_acquisition", "harmonyos_backup", "mobile"},
    "mobile_apk": {"android_apk", "harmonyos_app"},
    "memory": {"memory_image"},
    "server_linux": {"disk_image", "directory"},
    "computer_windows": {"disk_image", "directory", "windows_event_log", "windows_registry_hive"},
    "disk": {"disk_image"},
    "network": {"network_capture"},
    "email": {"email_evidence", "email_archive"},
}


def normalize_answer(answer: str) -> str:
    return re.sub(r"\s+", " ", str(answer or "").strip())


def answer_alternatives(answer: str) -> list[str]:
    value = normalize_answer(answer)
    if not value:
        return []
    parts = re.split(r"\s+or\s+|\s+OR\s+|/|；|;", value)
    output = []
    for part in [value, *parts]:
        item = normalize_answer(part).strip('"“”')
        if item and item not in output:
            output.append(item)
    return output


def answer_in_text(answer: str, text: str) -> str:
    if not text:
        return ""
    lowered = text.lower()
    for candidate in answer_alternatives(answer):
        lowered_candidate = candidate.lower()
        if re.fullmatch(r"\d{1,4}(?:\.\d+)?", candidate):
            if re.search(rf"(?<![\d.]){re.escape(lowered_candidate)}(?![\d.])", lowered):
                return candidate
        elif lowered_candidate in lowered:
            return candidate
    return ""


def import_question_manifest(case_path: str, manifest_path: str, evidence_id: int | None = None, replace_existing: bool = True) -> dict[str, Any]:
    path = Path(manifest_path).expanduser().resolve()
    payload = json.loads(path.read_text(encoding="utf-8"))
    questions = payload.get("questions") or []
    if not isinstance(questions, list):
        raise ValueError("manifest 缺少 questions 数组")
    conn = connect(case_path)
    case_id = get_case_id(conn)
    if replace_existing:
        old_ids = [int(row[0]) for row in conn.execute("SELECT id FROM competition_questions WHERE case_id=? AND manifest_name=?", (case_id, path.name)).fetchall()]
        for old_id in old_ids:
            conn.execute("DELETE FROM competition_hits WHERE question_id=?", (old_id,))
        conn.execute("DELETE FROM competition_questions WHERE case_id=? AND manifest_name=?", (case_id, path.name))
    inserted = 0
    for item in questions:
        conn.execute(
            """
            INSERT INTO competition_questions(case_id,manifest_name,event,number,title,category,question,answer,evidence_id,metadata_json,created_at)
            VALUES(?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                case_id,
                path.name,
                str(item.get("event") or payload.get("event") or ""),
                int(item.get("number") or 0),
                str(item.get("title") or f"Question {item.get('number') or inserted + 1}"),
                str(item.get("category") or "mixed"),
                str(item.get("question") or ""),
                str(item.get("answer") or ""),
                evidence_id,
                json.dumps(item, ensure_ascii=False),
                utc_now(),
            ),
        )
        inserted += 1
    conn.commit()
    audit(conn, "competition.import", {"manifest": str(path), "questions": inserted})
    return {"status": "completed", "manifest": str(path), "questions_imported": inserted}


def list_questions(case_path: str) -> list[dict[str, Any]]:
    conn = connect(case_path)
    rows = conn.execute(
        """
        SELECT q.*, COUNT(h.id) AS hit_count
        FROM competition_questions q
        LEFT JOIN competition_hits h ON h.question_id=q.id
        GROUP BY q.id
        ORDER BY q.manifest_name,q.number,q.id
        """
    ).fetchall()
    return [row_to_dict(row) for row in rows]


def bind_question(case_path: str, question_id: int, evidence_id: int | None) -> dict[str, Any]:
    conn = connect(case_path)
    conn.execute("UPDATE competition_questions SET evidence_id=? WHERE id=?", (evidence_id, question_id))
    conn.commit()
    audit(conn, "competition.bind", {"question_id": question_id, "evidence_id": evidence_id})
    return {"status": "completed", "question_id": question_id, "evidence_id": evidence_id}


def iter_artifact_rows(conn, artifact_row) -> tuple[int, str, str]:
    path = Path(str(artifact_row["storage_path"]))
    if not path.is_file() or path.stat().st_size > 1024 * 1024 * 1024:
        return
    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for row_index, line in enumerate(handle):
                if row_index >= 500000:
                    break
                yield row_index, line.rstrip("\n")[:20000], str(artifact_row["name"])
    except OSError:
        return


def grade_questions(case_path: str, evidence_id: int | None = None, max_hits_per_question: int = 5) -> dict[str, Any]:
    conn = connect(case_path)
    case_id = get_case_id(conn)
    query = "SELECT * FROM competition_questions WHERE case_id=? AND answer!=''"
    params: list[Any] = [case_id]
    if evidence_id is not None:
        query += " AND (evidence_id=? OR evidence_id IS NULL)"
        params.append(evidence_id)
    questions = conn.execute(query, params).fetchall()
    artifact_query = "SELECT * FROM artifacts WHERE case_id=?"
    artifact_params: list[Any] = [case_id]
    if evidence_id is not None:
        artifact_query += " AND evidence_id=?"
        artifact_params.append(evidence_id)
    artifacts = conn.execute(artifact_query, artifact_params).fetchall()
    conn.execute("DELETE FROM competition_hits WHERE case_id=?", (case_id,))
    hits_inserted = 0
    per_question: dict[int, int] = {}
    question_hits: dict[int, list[dict[str, Any]]] = {}
    for artifact in artifacts:
        artifact_evidence_id = int(artifact["evidence_id"] or 0)
        eligible = []
        for question in questions:
            q_evidence = question["evidence_id"]
            if q_evidence is not None and int(q_evidence) != artifact_evidence_id:
                continue
            if per_question.get(int(question["id"]), 0) >= max_hits_per_question:
                continue
            eligible.append(question)
        if not eligible:
            continue
        for row_index, text, artifact_name in iter_artifact_rows(conn, artifact) or []:
            for question in eligible:
                qid = int(question["id"])
                if per_question.get(qid, 0) >= max_hits_per_question:
                    continue
                matched = answer_in_text(str(question["answer"] or ""), text)
                if not matched:
                    continue
                context = text[:1200]
                try:
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO competition_hits(case_id,question_id,artifact_id,evidence_id,row_index,matched_answer,context,created_at)
                        VALUES(?,?,?,?,?,?,?,?)
                        """,
                        (case_id, qid, int(artifact["id"]), artifact_evidence_id, row_index, matched, context, utc_now()),
                    )
                    per_question[qid] = per_question.get(qid, 0) + 1
                    question_hits.setdefault(qid, []).append({"artifact_id": int(artifact["id"]), "artifact": artifact_name, "row_index": row_index, "matched_answer": matched, "context": context[:500]})
                    hits_inserted += 1
                except Exception:
                    pass
    conn.commit()
    answered = len(question_hits)
    total = len(questions)
    result = {"status": "completed", "questions": total, "questions_with_hits": answered, "hit_count": hits_inserted, "coverage_ratio": round(answered / total, 4) if total else 0, "hits_by_question": question_hits}
    audit(conn, "competition.grade", {"questions": total, "answered": answered, "hits": hits_inserted})
    return result


def export_answer_sheet(case_path: str, output_path: str = "") -> dict[str, Any]:
    conn = connect(case_path)
    rows = conn.execute(
        """
        SELECT q.manifest_name,q.event,q.number,q.title,q.category,q.question,q.answer,q.evidence_id,
               COUNT(h.id) AS hit_count,
               GROUP_CONCAT(DISTINCT h.matched_answer) AS matched_answers
        FROM competition_questions q
        LEFT JOIN competition_hits h ON h.question_id=q.id
        GROUP BY q.id
        ORDER BY q.manifest_name,q.number,q.id
        """
    ).fetchall()
    root = Path(case_path).expanduser().resolve()
    output = Path(output_path).expanduser().resolve() if output_path else root / "exports" / "competition_answers.csv"
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["manifest", "event", "number", "title", "category", "question", "expected_answer", "auto_hit_count", "matched_answers", "evidence_id"])
        for row in rows:
            writer.writerow([row["manifest_name"], row["event"], row["number"], row["title"], row["category"], row["question"], row["answer"], row["hit_count"], row["matched_answers"] or "", row["evidence_id"] or ""])
    audit(conn, "competition.export", {"output": str(output), "questions": len(rows)})
    return {"status": "completed", "output_path": str(output), "questions": len(rows)}
