from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Any, Iterator

from .analysis import artifacts, iter_json_rows
from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job

PATTERNS: dict[str, bytes] = {
    "url": rb"https?://[^\s\"'<>\)\]]{4,300}",
    "email": rb"\b[A-Za-z0-9._%+-]{1,80}@[A-Za-z0-9.-]{2,120}\.[A-Za-z]{2,20}\b",
    "ipv4": rb"\b(?:(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\b",
    "domain": rb"\b(?:[a-zA-Z0-9-]{1,63}\.){1,4}(?:com|net|org|cn|io|top|xyz|info|biz|me|cc|ru|su|vip)\b",
    "md5": rb"\b[a-fA-F0-9]{32}\b",
    "sha1": rb"\b[a-fA-F0-9]{40}\b",
    "sha256": rb"\b[a-fA-F0-9]{64}\b",
    "btc_address": rb"\b(?:bc1[a-zA-HJ-NP-Z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b",
    "phone_cn": rb"\b1[3-9][0-9]{9}\b",
    "id_card_cn": rb"\b[1-9][0-9]{5}(?:18|19|20)[0-9]{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12][0-9]|3[01])[0-9]{3}[0-9Xx]\b",
    "jwt": rb"\beyJ[A-Za-z0-9_-]{8,2000}\.[A-Za-z0-9_-]{8,2000}\.[A-Za-z0-9_-]{8,2000}\b",
    "private_key": rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----",
    "aws_access_key": rb"\bAKIA[0-9A-Z]{16}\b",
    "github_token": rb"\b(?:ghp|github_pat)_[A-Za-z0-9_]{20,255}\b",
    "slack_token": rb"\bxox[baprs]-[A-Za-z0-9-]{10,120}\b",
    "flag": rb"(?:flag|FLAG|ctf|CTF)\{[^\r\n}]{1,160}\}",
}
COMPILED = {name: re.compile(pattern) for name, pattern in PATTERNS.items()}


def scan_bytes(data: bytes) -> Counter[tuple[str, str]]:
    found: Counter[tuple[str, str]] = Counter()
    for name, pattern in COMPILED.items():
        for match in pattern.finditer(data):
            value = match.group(0).decode("utf-8", "replace")
            found[(name, value)] += 1
    return found


def iter_scan_files(path: Path, max_file_bytes: int = 512 * 1024 * 1024) -> Iterator[Path]:
    if path.is_file():
        if path.stat().st_size <= max_file_bytes:
            yield path
        return
    for child in sorted(path.rglob("*")):
        if child.is_file():
            try:
                if child.stat().st_size <= max_file_bytes:
                    yield child
            except OSError:
                continue


def scan_file(path: Path, chunk_size: int = 4 * 1024 * 1024, overlap: int = 512) -> Counter[tuple[str, str]]:
    found: Counter[tuple[str, str]] = Counter()
    with path.open("rb") as handle:
        previous = b""
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            data = previous + chunk
            found.update(scan_bytes(data))
            previous = data[-overlap:]
    return found


def entity_correlations(case_path: str, limit: int = 100) -> dict[str, Any]:
    conn = connect(case_path)
    rows = conn.execute(
        """
        SELECT c.artifact_id,c.ioc_type,c.value,c.count,
               a.name AS artifact_name,a.parser,a.artifact_type,a.evidence_id
        FROM artifact_ioc_cache c
        JOIN artifacts a ON a.id=c.artifact_id
        WHERE c.ioc_type != '__empty__'
        """
    ).fetchall()
    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    for row in rows:
        key = (row["ioc_type"], row["value"])
        item = grouped.setdefault(
            key,
            {
                "type": row["ioc_type"],
                "value": row["value"],
                "occurrences": 0,
                "artifact_count": 0,
                "evidence_ids": set(),
                "sources": [],
            },
        )
        count = int(row["count"] or 0)
        item["occurrences"] += count
        if row["evidence_id"] is not None:
            item["evidence_ids"].add(int(row["evidence_id"]))
        item["sources"].append(
            {
                "artifact_id": int(row["artifact_id"]),
                "artifact": row["artifact_name"],
                "parser": row["parser"],
                "artifact_type": row["artifact_type"],
                "evidence_id": row["evidence_id"],
                "count": count,
            }
        )
    entities = []
    for item in grouped.values():
        item["artifact_count"] = len({source["artifact_id"] for source in item["sources"]})
        item["evidence_count"] = len(item["evidence_ids"])
        item["evidence_ids"] = sorted(item["evidence_ids"])
        item["sources"].sort(key=lambda source: source["count"], reverse=True)
        item["sources"] = item["sources"][:10]
        item["correlation_score"] = item["artifact_count"] * 2 + item["evidence_count"] * 3 + min(item["occurrences"], 20)
        entities.append(item)
    entities.sort(key=lambda item: (item["correlation_score"], item["occurrences"]), reverse=True)
    return {
        "count": len(entities),
        "entities": entities[:limit],
        "source_rows": len(rows),
    }


HIGHLIGHT_SCORES = {
    "flag": 100,
    "private_key": 95,
    "aws_access_key": 90,
    "github_token": 90,
    "slack_token": 88,
    "jwt": 82,
    "btc_address": 20,
    "id_card_cn": 24,
    "phone_cn": 22,
    "email": 24,
    "url": 20,
    "domain": 16,
    "sha256": 18,
    "ipv4": 12,
}


def competition_highlights(case_path: str, limit: int = 200) -> dict[str, Any]:
    conn = connect(case_path)
    artifact_rows = conn.execute(
        """
        SELECT id,evidence_id,name,storage_path
        FROM artifacts
        WHERE artifact_type='ioc_extraction'
        ORDER BY id DESC
        """
    ).fetchall()
    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    scanned_artifacts = 0
    for artifact in artifact_rows:
        scanned_artifacts += 1
        try:
            rows = iter_json_rows(Path(artifact["storage_path"]))
            for row in rows:
                ioc_type = str(row.get("type") or "")
                value = str(row.get("value") or "")
                if not value or ioc_type not in HIGHLIGHT_SCORES:
                    continue
                key = (ioc_type, value)
                item = grouped.setdefault(
                    key,
                    {
                        "type": ioc_type,
                        "value": value,
                        "occurrences": 0,
                        "evidence_ids": set(),
                        "artifact_ids": set(),
                    },
                )
                item["occurrences"] += int(row.get("count") or 1)
                if artifact["evidence_id"] is not None:
                    item["evidence_ids"].add(int(artifact["evidence_id"]))
                item["artifact_ids"].add(int(artifact["id"]))
        except (OSError, json.JSONDecodeError):
            continue
    highlights = []
    for item in grouped.values():
        evidence_count = len(item["evidence_ids"])
        artifact_count = len(item["artifact_ids"])
        item["evidence_ids"] = sorted(item["evidence_ids"])
        item["artifact_ids"] = sorted(item["artifact_ids"])
        item["evidence_count"] = evidence_count
        item["artifact_count"] = artifact_count
        item["score"] = HIGHLIGHT_SCORES[item["type"]] + min(item["occurrences"], 10) + evidence_count * 4 + artifact_count * 2
        highlights.append(item)
    highlights.sort(key=lambda item: (item["score"], item["occurrences"]), reverse=True)
    truncated = highlights[: max(1, min(int(limit), 1000))]
    return {
        "count": len(highlights),
        "items": truncated,
        "scanned_artifacts": scanned_artifacts,
        "flag_count": sum(1 for item in highlights if item["type"] == "flag"),
        "secret_count": sum(1 for item in highlights if item["type"] in {"private_key", "aws_access_key", "github_token", "slack_token", "jwt"}),
    }


def extract_iocs(case_path: str, evidence_id: int, max_file_bytes: int = 512 * 1024 * 1024, include_artifacts: bool = True) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "builtin:ioc_extract", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=5, message="扫描 IOC")
    evidence_path = Path(evidence["path"])
    rows_path = output_dir / "rows.jsonl"
    total_found: Counter[tuple[str, str]] = Counter()
    scanned_files = 0
    for file_path in iter_scan_files(evidence_path, max_file_bytes=max_file_bytes):
        scanned_files += 1
        for key, count in scan_file(file_path).items():
            total_found[key] += count
    scanned_artifacts = 0
    scanned_artifact_rows = 0
    if include_artifacts:
        update_job(conn, job_id, status="running", progress=55, message="扫描结构化 artifact 中的 IOC/flag")
        cached_artifact_ids = {
            int(row[0])
            for row in conn.execute("SELECT DISTINCT artifact_id FROM artifact_ioc_cache").fetchall()
        }
        for artifact in artifacts(case_path, evidence_id):
            artifact_id = int(artifact["id"])
            if artifact.get("artifact_type") == "timeline":
                continue
            if artifact.get("parser") == "builtin" and artifact.get("name") == "IOC Extractor":
                continue
            if artifact_id in cached_artifact_ids:
                for cached in conn.execute(
                    "SELECT ioc_type,value,count FROM artifact_ioc_cache WHERE artifact_id=?",
                    (artifact_id,),
                ).fetchall():
                    if cached["ioc_type"] == "__empty__":
                        continue
                    total_found[(cached["ioc_type"], cached["value"])] += int(cached["count"])
                continue
            scanned_artifacts += 1
            artifact_found: Counter[tuple[str, str]] = Counter()
            for row in iter_json_rows(Path(artifact["storage_path"])):
                scanned_artifact_rows += 1
                serialized = json.dumps(row, ensure_ascii=False, default=str)
                artifact_found.update(scan_bytes(serialized.encode("utf-8", "replace")))
            for key, count in artifact_found.items():
                total_found[key] += count
            conn.execute("DELETE FROM artifact_ioc_cache WHERE artifact_id=?", (artifact_id,))
            conn.executemany(
                "INSERT INTO artifact_ioc_cache(artifact_id,ioc_type,value,count,scanned_at) VALUES(?,?,?,?,?)",
                [(artifact_id, ioc_type, value, count, utc_now()) for (ioc_type, value), count in artifact_found.items()],
            )
            if not artifact_found:
                conn.execute(
                    "INSERT INTO artifact_ioc_cache(artifact_id,ioc_type,value,count,scanned_at) VALUES(?,?,?,?,?)",
                    (artifact_id, "__empty__", "", 0, utc_now()),
                )
        conn.commit()
    with rows_path.open("w", encoding="utf-8") as handle:
        for (ioc_type, value), count in sorted(total_found.items()):
            handle.write(json.dumps({"type": ioc_type, "value": value, "count": count}, ensure_ascii=False) + "\n")
    row_count = len(total_found)
    type_counts = Counter(ioc_type for (ioc_type, _value) in total_found)
    cur = conn.execute(
        """
        INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
        VALUES(?,?,?,?,?,?,?,?,?,?)
        """,
        (
            case_id,
            evidence_id,
            job_id,
            "ioc_extraction",
            "builtin",
            "IOC Extractor",
            row_count,
            str(rows_path),
            utc_now(),
            json.dumps({"scanned_files": scanned_files, "scanned_artifacts": scanned_artifacts, "scanned_artifact_rows": scanned_artifact_rows, "type_counts": dict(type_counts)}, ensure_ascii=False),
        ),
    )
    conn.commit()
    result = {
        "artifact_id": int(cur.lastrowid),
        "row_count": row_count,
        "scanned_files": scanned_files,
        "scanned_artifacts": scanned_artifacts,
        "scanned_artifact_rows": scanned_artifact_rows,
    }
    update_job(conn, job_id, status="completed", progress=100, message=f"完成，{row_count} 个唯一 IOC", result=result)
    audit(conn, "ioc.extract", {"job_id": job_id, "rows": row_count, "scanned_files": scanned_files})
    return {"job_id": job_id, "status": "completed", **result}
