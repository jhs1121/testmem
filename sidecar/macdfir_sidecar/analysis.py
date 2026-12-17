from __future__ import annotations

import html
import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .db import audit, connect, get_case_id, row_to_dict, utc_now
from .jobs import create_job, update_job

ISO_DATE = re.compile(r"\d{4}-\d{2}-\d{2}[T ][0-9:.]+(?:Z|[+-][0-9:]+)?")
WINDOWS_EPOCH_DELTA_SECONDS = 11644473600


def artifacts(case_path: str, evidence_id: int | None = None) -> list[dict[str, Any]]:
    conn = connect(case_path)
    if evidence_id:
        rows = conn.execute("SELECT * FROM artifacts WHERE evidence_id=? ORDER BY id DESC", (evidence_id,)).fetchall()
    else:
        rows = conn.execute("SELECT * FROM artifacts ORDER BY id DESC").fetchall()
    return [row_to_dict(row) for row in rows]


def iter_json_rows(path: Path, limit: int | None = None) -> Iterable[dict[str, Any]]:
    count = 0
    if not path.exists():
        return
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if limit is not None and count >= limit:
                break
            count += 1
            try:
                value = json.loads(line)
                if isinstance(value, dict):
                    yield value
                else:
                    yield {"value": value}
            except json.JSONDecodeError:
                yield {"raw": line.rstrip("\n")}


def flatten(value: Any, prefix: str = "") -> Iterable[tuple[str, Any]]:
    if isinstance(value, dict):
        for key, child in value.items():
            name = f"{prefix}.{key}" if prefix else str(key)
            yield from flatten(child, name)
    elif isinstance(value, list):
        for index, child in enumerate(value[:50]):
            yield from flatten(child, f"{prefix}.{index}")
    else:
        yield prefix, value


def parse_timestamp(value: Any) -> str | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        number = float(value)
        try:
            if number > 10**17:
                unix_ns_candidate = number / 1_000_000_000
                if 946684800 <= unix_ns_candidate <= 4102444800:
                    return datetime.fromtimestamp(unix_ns_candidate, tz=timezone.utc).isoformat()
                return datetime.fromtimestamp(number / 10_000_000 - WINDOWS_EPOCH_DELTA_SECONDS, tz=timezone.utc).isoformat()
            if number > 10**14:
                unix_us_candidate = number / 1_000_000
                if 946684800 <= unix_us_candidate <= 4102444800:
                    return datetime.fromtimestamp(unix_us_candidate, tz=timezone.utc).isoformat()
            if number > 10**12:
                return datetime.fromtimestamp(number / 1000, tz=timezone.utc).isoformat()
            if number > 10**9:
                return datetime.fromtimestamp(number, tz=timezone.utc).isoformat()
        except (OverflowError, OSError, ValueError):
            return None
    if isinstance(value, str):
        match = ISO_DATE.search(value)
        if not match:
            return None
        candidate = match.group(0).replace("Z", "+00:00")
        try:
            parsed = datetime.fromisoformat(candidate)
        except ValueError:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).isoformat()
    return None


def extract_timestamps(row: dict[str, Any]) -> list[tuple[str, str]]:
    output = []
    for key, value in flatten(row):
        lowered = key.lower()
        if any(token in lowered for token in ["time", "date", "created", "modified", "accessed", "timestamp", "ts"]):
            parsed = parse_timestamp(value)
            if parsed:
                output.append((key, parsed))
    return output


def search_case(case_path: str, query: str, limit: int = 200) -> dict[str, Any]:
    if not query.strip():
        raise ValueError("搜索词不能为空")
    needle = query.lower()
    matches = []
    scanned_rows = 0
    for artifact in artifacts(case_path):
        for row_index, row in enumerate(iter_json_rows(Path(artifact["storage_path"]))):
            scanned_rows += 1
            serialized = json.dumps(row, ensure_ascii=False).lower()
            if needle in serialized:
                matches.append(
                    {
                        "artifact_id": artifact["id"],
                        "artifact": artifact["name"],
                        "parser": artifact["parser"],
                        "row_index": row_index,
                        "row": row,
                    }
                )
                if len(matches) >= limit:
                    return {"query": query, "count": len(matches), "scanned_rows": scanned_rows, "matches": matches}
    return {"query": query, "count": len(matches), "scanned_rows": scanned_rows, "matches": matches}


def build_timeline(case_path: str, evidence_id: int | None = None, max_rows: int = 100000) -> dict[str, Any]:
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "builtin:timeline", evidence_id)
    update_job(conn, job_id, status="running", progress=10, message="提取时间字段")
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    rows_path = output_dir / "rows.jsonl"
    count = 0
    scanned = 0
    index_path = output_dir / "timeline-index.sqlite"
    if index_path.exists():
        index_path.unlink()
    index_conn = sqlite3.connect(index_path)
    index_conn.execute("CREATE TABLE events(ts TEXT NOT NULL, row_json TEXT NOT NULL)")
    pending = []
    for artifact in artifacts(case_path, evidence_id=evidence_id):
        if artifact["parser"] == "builtin" and artifact["name"] == "Unified Timeline":
            continue
        for row_index, row in enumerate(iter_json_rows(Path(artifact["storage_path"]))):
            scanned += 1
            for key, timestamp in extract_timestamps(row):
                event = {
                    "timestamp": timestamp,
                    "field": key,
                    "artifact": artifact["name"],
                    "parser": artifact["parser"],
                    "artifact_id": artifact["id"],
                    "row_index": row_index,
                    "row": row,
                }
                pending.append((timestamp, json.dumps(event, ensure_ascii=False)))
                if len(pending) >= 1000:
                    index_conn.executemany("INSERT INTO events(ts,row_json) VALUES(?,?)", pending)
                    pending.clear()
    if pending:
        index_conn.executemany("INSERT INTO events(ts,row_json) VALUES(?,?)", pending)
    index_conn.commit()
    index_conn.execute("CREATE INDEX idx_events_ts ON events(ts)")
    index_conn.commit()
    with rows_path.open("w", encoding="utf-8") as handle:
        for (row_json,) in index_conn.execute("SELECT row_json FROM events ORDER BY ts LIMIT ?", (max_rows,)):
            handle.write(row_json + "\n")
            count += 1
    index_conn.close()
    try:
        index_path.unlink()
    except OSError:
        pass
    cur = conn.execute(
        """
        INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
        VALUES(?,?,?,?,?,?,?,?,?,?)
        """,
        (
            case_id,
            evidence_id,
            job_id,
            "timeline",
            "builtin",
            "Unified Timeline",
            count,
            str(rows_path),
            utc_now(),
            json.dumps({"scanned_rows": scanned, "max_rows": max_rows}, ensure_ascii=False),
        ),
    )
    conn.commit()
    result = {"artifact_id": int(cur.lastrowid), "row_count": count, "scanned_rows": scanned, "storage_path": str(rows_path)}
    update_job(conn, job_id, status="completed", progress=100, message=f"完成，{count} 条时间线事件", result=result)
    audit(conn, "timeline.build", {"job_id": job_id, "rows": count})
    return {"job_id": job_id, "status": "completed", **result}


def generate_report(case_path: str, title: str = "取证分析报告") -> dict[str, Any]:
    conn = connect(case_path)
    case = conn.execute("SELECT * FROM cases ORDER BY id LIMIT 1").fetchone()
    evidence_rows = [row_to_dict(row) for row in conn.execute("SELECT * FROM evidence ORDER BY id").fetchall()]
    job_rows = [row_to_dict(row) for row in conn.execute("SELECT * FROM jobs ORDER BY id DESC LIMIT 100").fetchall()]
    artifact_rows = artifacts(case_path)
    finding_rows = [row_to_dict(row) for row in conn.execute("SELECT * FROM findings ORDER BY id").fetchall()]
    root = Path(case_path).expanduser().resolve()
    export_dir = root / "exports"
    export_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    md_path = export_dir / f"report-{stamp}.md"
    html_path = export_dir / f"report-{stamp}.html"

    lines = [
        f"# {title}",
        "",
        f"- 案件：{case['name'] if case else '未知'}",
        f"- 生成时间：{utc_now()}",
        f"- 证据数量：{len(evidence_rows)}",
        f"- 分析任务：{len(job_rows)}",
        f"- 结构化 artifact：{len(artifact_rows)}",
        "",
        "## 证据清单",
        "",
        "| 标签 | 类型 | 大小 bytes | SHA256 |",
        "|---|---|---:|---|",
    ]
    for item in evidence_rows:
        lines.append(f"| {item['label']} | {item['evidence_type']} | {item['size_bytes']} | `{item['sha256']}` |")
    lines.extend(["", "## Artifact 汇总", "", "| 名称 | 解析器 | 类型 | 行数 |", "|---|---|---|---:|"])
    for item in artifact_rows:
        lines.append(f"| {item['name']} | {item['parser']} | {item['artifact_type']} | {item['row_count']} |")
    lines.extend(["", "## 分析发现", ""])
    if finding_rows:
        lines.extend(["| 严重级别 | 标题 | 摘要 | 标签 |", "|---|---|---|---|"])
        for item in finding_rows:
            summary = str(item.get("summary") or "").replace("|", "/").replace("\n", " ")
            lines.append(f"| {item['severity']} | {item['title']} | {summary} | {item.get('tags') or ''} |")
    else:
        lines.append("尚未手动标记分析发现。")
    lines.extend(["", "## 任务审计", "", "| ID | 类型 | 状态 | 信息 |", "|---:|---|---|---|"])
    for item in job_rows:
        lines.append(f"| {item['id']} | {item['job_type']} | {item['status']} | {str(item.get('message') or '').replace('|', '/')} |")
    lines.extend(["", "## 证据完整性说明", "", "所有证据在导入时计算 SHA256；分析输出保存在案件目录 artifacts/，任务参数、stdout、stderr 与审计日志一并保留。"])
    markdown = "\n".join(lines) + "\n"
    md_path.write_text(markdown, encoding="utf-8")
    body = html.escape(markdown).replace("\n", "<br>\n")
    html_path.write_text(
        "<!doctype html><meta charset='utf-8'><title>取证分析报告</title>"
        "<style>body{font-family:-apple-system,sans-serif;max-width:1000px;margin:40px auto;line-height:1.55}code{background:#eee;padding:2px 4px}</style>"
        f"<article>{body}</article>",
        encoding="utf-8",
    )
    audit(conn, "report.generate", {"markdown": str(md_path), "html": str(html_path)})
    return {"markdown_path": str(md_path), "html_path": str(html_path)}
