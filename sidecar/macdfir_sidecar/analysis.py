from __future__ import annotations

import csv
import fcntl
import hashlib
import html
import json
import re
import shutil
import sqlite3
import subprocess
from collections import Counter
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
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
        if match:
            candidate = match.group(0).replace("Z", "+00:00")
            try:
                parsed = datetime.fromisoformat(candidate)
            except ValueError:
                return None
        else:
            try:
                parsed = parsedate_to_datetime(value)
            except (TypeError, ValueError):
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


def build_search_index(case_path: str, batch_size: int = 500, max_cell_chars: int = 20000) -> dict[str, Any]:
    root = Path(case_path).expanduser().resolve()
    lock_dir = root / "locks"
    lock_dir.mkdir(parents=True, exist_ok=True)
    with (lock_dir / "search-index.lock").open("w") as lock_file:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
        try:
            return _build_search_index_unlocked(case_path, batch_size, max_cell_chars)
        finally:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)


def _build_search_index_unlocked(case_path: str, batch_size: int = 500, max_cell_chars: int = 20000) -> dict[str, Any]:
    conn = connect(case_path)
    completed_ids = {
        int(row["key"].removeprefix("fts_artifact_"))
        for row in conn.execute("SELECT key FROM meta WHERE key LIKE 'fts_artifact_%'").fetchall()
        if row["key"].removeprefix("fts_artifact_").isdigit()
    }
    indexed_artifacts = 0
    indexed_rows = 0
    skipped_artifacts = 0
    for artifact in artifacts(case_path):
        artifact_id = int(artifact["id"])
        if artifact_id in completed_ids:
            skipped_artifacts += 1
            continue
        conn.execute("DELETE FROM artifact_fts WHERE artifact_id=?", (artifact_id,))
        pending = []
        artifact_rows = 0
        for row_index, row in enumerate(iter_json_rows(Path(artifact["storage_path"]))):
            serialized = json.dumps(row, ensure_ascii=False, default=str)
            if len(serialized) > max_cell_chars:
                serialized = serialized[:max_cell_chars]
            pending.append((artifact_id, row_index, artifact["name"], artifact["parser"], serialized))
            artifact_rows += 1
            if len(pending) >= batch_size:
                conn.executemany(
                    "INSERT INTO artifact_fts(artifact_id,row_index,artifact_name,parser,content) VALUES(?,?,?,?,?)",
                    pending,
                )
                conn.commit()
                pending.clear()
        if pending:
            conn.executemany(
                "INSERT INTO artifact_fts(artifact_id,row_index,artifact_name,parser,content) VALUES(?,?,?,?,?)",
                pending,
            )
        conn.execute(
            "INSERT OR REPLACE INTO meta(key,value) VALUES(?,?)",
            (f"fts_artifact_{artifact_id}", utc_now()),
        )
        conn.commit()
        indexed_artifacts += 1
        indexed_rows += artifact_rows
    total_rows = conn.execute("SELECT COUNT(*) FROM artifact_fts").fetchone()[0]
    return {
        "indexed_artifacts": indexed_artifacts,
        "indexed_rows": indexed_rows,
        "skipped_artifacts": skipped_artifacts,
        "total_index_rows": total_rows,
    }


def rows_at_indices(path: Path, indices: set[int]) -> dict[int, dict[str, Any]]:
    if not indices:
        return {}
    output: dict[int, dict[str, Any]] = {}
    for row_index, row in enumerate(iter_json_rows(path, limit=max(indices) + 1)):
        if row_index in indices:
            output[row_index] = row
        if len(output) == len(indices):
            break
    return output


def search_case_fts(case_path: str, query: str, limit: int = 200) -> dict[str, Any]:
    index_stats = build_search_index(case_path)
    conn = connect(case_path)
    escaped = query.replace('"', '""')
    matches = conn.execute(
        """
        SELECT artifact_id,row_index,artifact_name,parser,
               snippet(artifact_fts, 4, '', '', '…', 32) AS snippet
        FROM artifact_fts
        WHERE artifact_fts MATCH ?
        ORDER BY rank
        LIMIT ?
        """,
        (f'"{escaped}"', limit),
    ).fetchall()
    artifact_map = {int(item["id"]): item for item in artifacts(case_path)}
    grouped: dict[int, set[int]] = {}
    for row in matches:
        grouped.setdefault(int(row["artifact_id"]), set()).add(int(row["row_index"]))
    row_lookup: dict[tuple[int, int], dict[str, Any]] = {}
    for artifact_id, indices in grouped.items():
        artifact = artifact_map.get(artifact_id)
        if not artifact:
            continue
        for row_index, value in rows_at_indices(Path(artifact["storage_path"]), indices).items():
            row_lookup[(artifact_id, row_index)] = value
    output = []
    for row in matches:
        artifact_id = int(row["artifact_id"])
        row_index = int(row["row_index"])
        output.append(
            {
                "artifact_id": artifact_id,
                "artifact": row["artifact_name"],
                "parser": row["parser"],
                "row_index": row_index,
                "row": row_lookup.get((artifact_id, row_index), {"snippet": row["snippet"]}),
                "snippet": row["snippet"],
            }
        )
    return {
        "query": query,
        "count": len(output),
        "scanned_rows": index_stats["total_index_rows"],
        "matches": output,
        "engine": "sqlite-fts5-trigram",
        "index": index_stats,
    }


def search_case_fallback(case_path: str, query: str, limit: int = 200) -> dict[str, Any]:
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
    return {"query": query, "count": len(matches), "scanned_rows": scanned_rows, "matches": matches, "engine": "substring-scan"}


def search_case(case_path: str, query: str, limit: int = 200) -> dict[str, Any]:
    if not query.strip():
        raise ValueError("搜索词不能为空")
    if len(query.strip()) < 3:
        return search_case_fallback(case_path, query, limit)
    conn = connect(case_path)
    indexed_rows = conn.execute("SELECT COUNT(*) FROM artifact_fts").fetchone()[0]
    if indexed_rows == 0 and artifacts(case_path):
        result = search_case_fallback(case_path, query, limit)
        result["index_hint"] = "尚未建立全文索引；当前使用逐行扫描。点击“建全文索引”后，同类搜索可降到亚秒级，但索引会占用额外磁盘。"
        return result
    try:
        return search_case_fts(case_path, query.strip(), limit)
    except sqlite3.Error as exc:
        result = search_case_fallback(case_path, query, limit)
        result["fallback_reason"] = str(exc)
        return result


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


def timeline_summary(case_path: str, max_buckets: int = 48) -> dict[str, Any]:
    conn = connect(case_path)
    artifact = conn.execute(
        "SELECT * FROM artifacts WHERE artifact_type='timeline' ORDER BY id DESC LIMIT 1"
    ).fetchone()
    if not artifact:
        return {"count": 0, "buckets": [], "top_artifacts": [], "first_events": [], "last_events": []}
    artifact = row_to_dict(artifact)
    buckets: Counter[str] = Counter()
    artifact_counts: Counter[str] = Counter()
    parser_counts: Counter[str] = Counter()
    count = 0
    first_events: list[dict[str, Any]] = []
    last_events: list[dict[str, Any]] = []
    for row in iter_json_rows(Path(artifact["storage_path"])):
        count += 1
        timestamp = str(row.get("timestamp") or "")
        artifact_name = str(row.get("artifact") or "unknown")
        artifact_counts[artifact_name] += 1
        parser_counts[str(row.get("parser") or "unknown")] += 1
        if len(timestamp) >= 13:
            buckets[timestamp[:13] + ":00"] += 1
        compact = {
            "timestamp": timestamp,
            "artifact": artifact_name,
            "field": row.get("field"),
            "row_index": row.get("row_index"),
        }
        if len(first_events) < 5:
            first_events.append(compact)
        last_events.append(compact)
        if len(last_events) > 5:
            last_events.pop(0)
    bucket_items = sorted(({"time": key, "count": value} for key, value in buckets.items()), key=lambda item: item["time"])
    if len(bucket_items) > max_buckets:
        step = max(1, len(bucket_items) // max_buckets + 1)
        merged: dict[str, int] = {}
        for index, item in enumerate(bucket_items):
            group_index = index // step
            group_time = bucket_items[min(group_index * step, len(bucket_items) - 1)]["time"]
            merged[group_time] = merged.get(group_time, 0) + item["count"]
        bucket_items = sorted(({"time": key, "count": value} for key, value in merged.items()), key=lambda item: item["time"])
    max_count = max((item["count"] for item in bucket_items), default=0)
    return {
        "artifact_id": artifact["id"],
        "count": count,
        "buckets": bucket_items,
        "max_bucket_count": max_count,
        "top_artifacts": [{"name": name, "count": value} for name, value in artifact_counts.most_common(8)],
        "top_parsers": [{"name": name, "count": value} for name, value in parser_counts.most_common(8)],
        "first_events": first_events,
        "last_events": last_events,
    }


def summarize_iocs(case_path: str, evidence_id: int | None = None, top: int = 15) -> dict[str, Any]:
    artifact_rows = artifacts(case_path, evidence_id=evidence_id)
    ioc_values: dict[tuple[str, str], int] = {}
    for item in artifact_rows:
        if item.get("artifact_type") != "ioc_extraction":
            continue
        for row in iter_json_rows(Path(item["storage_path"])):
            ioc_type = str(row.get("type") or "unknown")
            value = str(row.get("value") or "")
            if not value:
                continue
            ioc_values[(ioc_type, value)] = ioc_values.get((ioc_type, value), 0) + int(row.get("count") or 1)
    type_stats: dict[str, dict[str, Any]] = {}
    for (ioc_type, value), count in ioc_values.items():
        stats = type_stats.setdefault(ioc_type, {"type": ioc_type, "unique": 0, "occurrences": 0, "examples": []})
        stats["unique"] += 1
        stats["occurrences"] += count
        stats["examples"].append({"value": value, "count": count})
    types = []
    for stats in type_stats.values():
        stats["examples"] = sorted(stats["examples"], key=lambda item: item["count"], reverse=True)[:5]
        types.append(stats)
    types.sort(key=lambda item: item["occurrences"], reverse=True)
    top_values = [
        {"type": ioc_type, "value": value, "count": count}
        for (ioc_type, value), count in sorted(ioc_values.items(), key=lambda item: item[1], reverse=True)[:top]
    ]
    return {
        "types": types,
        "top_values": top_values,
        "total_unique": len(ioc_values),
        "total_occurrences": sum(ioc_values.values()),
    }


def md_cell(value: Any, limit: int = 160) -> str:
    text = str(value if value is not None else "").replace("|", "/").replace("\n", " ")
    return text if len(text) <= limit else text[:limit] + "…"


def inline_markdown(text: str) -> str:
    escaped = html.escape(text)
    return re.sub(r"`([^`]+)`", r"<code>\1</code>", escaped)


def split_md_table_row(line: str) -> list[str]:
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def markdown_to_html(markdown: str) -> str:
    lines = markdown.splitlines()
    output: list[str] = []
    index = 0
    in_list = False
    while index < len(lines):
        line = lines[index]
        stripped = line.strip()
        if not stripped:
            if in_list:
                output.append("</ul>")
                in_list = False
            index += 1
            continue
        if stripped.startswith("```"):
            index += 1
            code_lines = []
            while index < len(lines) and not lines[index].strip().startswith("```"):
                code_lines.append(lines[index])
                index += 1
            if index < len(lines):
                index += 1
            output.append("<pre>" + html.escape("\n".join(code_lines)) + "</pre>")
            continue
        if stripped.startswith("|") and index + 1 < len(lines) and re.match(r"^\s*\|?\s*:?-+", lines[index + 1]):
            headers = split_md_table_row(stripped)
            index += 2
            rows = []
            while index < len(lines) and lines[index].strip().startswith("|"):
                rows.append(split_md_table_row(lines[index]))
                index += 1
            output.append("<table><thead><tr>" + "".join(f"<th>{inline_markdown(cell)}</th>" for cell in headers) + "</tr></thead><tbody>")
            for row in rows:
                output.append("<tr>" + "".join(f"<td>{inline_markdown(cell)}</td>" for cell in row) + "</tr>")
            output.append("</tbody></table>")
            continue
        if stripped.startswith("### "):
            output.append(f"<h3>{inline_markdown(stripped[4:])}</h3>")
        elif stripped.startswith("## "):
            output.append(f"<h2>{inline_markdown(stripped[3:])}</h2>")
        elif stripped.startswith("# "):
            output.append(f"<h1>{inline_markdown(stripped[2:])}</h1>")
        elif stripped.startswith("- "):
            if not in_list:
                output.append("<ul>")
                in_list = True
            output.append(f"<li>{inline_markdown(stripped[2:])}</li>")
        else:
            if in_list:
                output.append("</ul>")
                in_list = False
            output.append(f"<p>{inline_markdown(stripped)}</p>")
        index += 1
    if in_list:
        output.append("</ul>")
    return "\n".join(output)


PROCESS_ARTIFACT_NAMES = {
    "process",
    "windows.pslist.pslist",
    "linux.pslist.pslist",
    "mac.pslist",
    "pslist",
}


def row_value(row: dict[str, Any], *names: str) -> Any:
    lowered = {str(key).lower(): value for key, value in row.items()}
    for name in names:
        value = lowered.get(name.lower())
        if value not in (None, ""):
            return value
    return ""


def int_value(value: Any) -> int | None:
    try:
        return int(str(value), 0)
    except (TypeError, ValueError):
        return None


def process_tree(case_path: str, evidence_id: int | None = None) -> dict[str, Any]:
    candidates = [item for item in artifacts(case_path, evidence_id) if str(item.get("name", "")).lower() in PROCESS_ARTIFACT_NAMES]
    selected = next((item for item in candidates if int(item.get("row_count") or 0) > 0), None)
    if not selected:
        raise ValueError("未找到进程 artifact；请先运行 pslist 插件、内存流水线或 MemProcFS forensic")

    processes: dict[int, dict[str, Any]] = {}
    insertion_order: list[int] = []
    for row in iter_json_rows(Path(selected["storage_path"])):
        pid = int_value(row_value(row, "PID", "pid", "ProcessId", "process_id"))
        if pid is None or pid in processes:
            continue
        ppid = int_value(row_value(row, "PPID", "ppid", "ParentPID", "InheritedFromUniqueProcessId")) or 0
        name = str(row_value(row, "ImageFileName", "Name", "ShortName", "COMM", "comm") or f"pid-{pid}")
        command = str(row_value(row, "CommandLine", "CmdLine", "cmdline", "Arguments") or "")
        user = str(row_value(row, "User", "Username", "Owner") or "")
        created = str(row_value(row, "CreateTime", "Created", "StartTime") or "")
        processes[pid] = {
            "pid": pid,
            "ppid": ppid,
            "name": name,
            "command": command,
            "user": user,
            "created": created,
            "children": [],
        }
        insertion_order.append(pid)
    if not processes:
        raise ValueError(f"进程 artifact {selected['name']} 中没有可识别的 PID 行")

    roots: list[dict[str, Any]] = []
    for pid in insertion_order:
        node = processes[pid]
        parent = processes.get(node["ppid"])
        if parent and parent is not node:
            parent["children"].append(node)
        else:
            roots.append(node)

    for node in processes.values():
        node["children"].sort(key=lambda item: item["pid"])
    roots.sort(key=lambda item: item["pid"])

    lines: list[str] = []
    max_depth = 0

    def detail(node: dict[str, Any]) -> str:
        details = []
        if node.get("user"):
            details.append(str(node["user"]))
        if node.get("created"):
            details.append(str(node["created"]))
        if node.get("command"):
            command = str(node["command"])
            details.append(command if len(command) <= 90 else command[:90] + "…")
        return f" — {' | '.join(details)}" if details else ""

    def render(node: dict[str, Any], line_prefix: str, child_prefix: str, depth: int, ancestry: set[int]) -> None:
        nonlocal max_depth
        max_depth = max(max_depth, depth)
        lines.append(f"{line_prefix}{node['name']} (PID {node['pid']}){detail(node)}")
        if node["pid"] in ancestry:
            lines.append(f"{child_prefix}↳ 循环引用已截断")
            return
        next_ancestry = set(ancestry)
        next_ancestry.add(node["pid"])
        for index, child in enumerate(node["children"]):
            last = index == len(node["children"]) - 1
            branch = "└─ " if last else "├─ "
            continuation = "   " if last else "│  "
            render(child, child_prefix + branch, child_prefix + continuation, depth + 1, next_ancestry)

    for index, root in enumerate(roots):
        render(root, "", "", 0, set())
        if index != len(roots) - 1:
            lines.append("")

    return {
        "artifact_id": selected["id"],
        "artifact_name": selected["name"],
        "process_count": len(processes),
        "root_count": len(roots),
        "max_depth": max_depth,
        "tree": roots,
        "text": "\n".join(lines),
    }


def export_artifact(case_path: str, artifact_id: int, output_format: str = "csv", max_rows: int = 100000) -> dict[str, Any]:
    output_format = output_format.lower()
    if output_format not in {"csv", "jsonl"}:
        raise ValueError("导出格式仅支持 csv 或 jsonl")
    conn = connect(case_path)
    row = conn.execute("SELECT * FROM artifacts WHERE id=?", (artifact_id,)).fetchone()
    if not row:
        raise ValueError(f"artifact #{artifact_id} 不存在")
    artifact = row_to_dict(row)
    source = Path(artifact["storage_path"])
    if not source.exists():
        raise FileNotFoundError(f"artifact 数据文件不存在：{source}")
    root = Path(case_path).expanduser().resolve()
    export_dir = root / "exports"
    export_dir.mkdir(parents=True, exist_ok=True)
    safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(artifact["name"])).strip("_")[:80] or "artifact"
    destination = export_dir / f"artifact-{artifact_id}-{safe_name}.{output_format}"
    rows_written = 0
    if output_format == "jsonl":
        with source.open("r", encoding="utf-8", errors="replace") as src, destination.open("w", encoding="utf-8") as dst:
            for line in src:
                if rows_written >= max_rows:
                    break
                dst.write(line if line.endswith("\n") else line + "\n")
                rows_written += 1
        columns: list[str] = []
    else:
        columns = []
        seen_columns: set[str] = set()
        for row in iter_json_rows(source, limit=max_rows):
            for key in row.keys():
                if key not in seen_columns:
                    seen_columns.add(key)
                    columns.append(str(key))
        if not columns:
            columns = ["value"]
        with destination.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=columns, extrasaction="ignore")
            writer.writeheader()
            for row in iter_json_rows(source, limit=max_rows):
                serializable = {}
                for key in columns:
                    value = row.get(key)
                    if isinstance(value, (dict, list)):
                        value = json.dumps(value, ensure_ascii=False)
                    serializable[key] = value
                writer.writerow(serializable)
                rows_written += 1
    citation = f"[A{artifact_id}] {artifact['parser']}/{artifact['name']} ({rows_written}/{artifact['row_count']} rows, evidence #{artifact.get('evidence_id') or 'n/a'})"
    result = {
        "artifact_id": artifact_id,
        "format": output_format,
        "output_path": str(destination),
        "rows_written": rows_written,
        "total_rows": int(artifact["row_count"]),
        "columns": columns,
        "citation": citation,
    }
    audit(conn, "artifacts.export", {"artifact_id": artifact_id, "format": output_format, "rows": rows_written, "output": str(destination)})
    return result


def reset_analysis(case_path: str) -> dict[str, Any]:
    root = Path(case_path).expanduser().resolve()
    conn = connect(root)
    active_jobs = conn.execute("SELECT COUNT(*) FROM jobs WHERE status IN ('queued','running')").fetchone()[0]
    if active_jobs:
        raise RuntimeError(f"仍有 {active_jobs} 个任务在运行；请先取消或等待完成后再重置分析结果")
    counts = {
        "artifacts": conn.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0],
        "jobs": conn.execute("SELECT COUNT(*) FROM jobs").fetchone()[0],
        "findings": conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0],
        "fts_rows": conn.execute("SELECT COUNT(*) FROM artifact_fts").fetchone()[0],
    }
    conn.execute("DELETE FROM artifact_fts")
    conn.execute("DELETE FROM artifact_ioc_cache")
    conn.execute("DELETE FROM findings")
    conn.execute("DELETE FROM artifacts")
    conn.execute("DELETE FROM jobs")
    for row in conn.execute("SELECT key FROM meta WHERE key LIKE 'fts_artifact_%'").fetchall():
        conn.execute("DELETE FROM meta WHERE key=?", (row["key"],))
    conn.commit()
    artifacts_dir = root / "artifacts"
    removed_dirs = 0
    if artifacts_dir.exists():
        for child in artifacts_dir.iterdir():
            if child.is_dir():
                shutil.rmtree(child)
                removed_dirs += 1
            elif child.is_file():
                child.unlink()
    result = {**counts, "removed_output_dirs": removed_dirs, "evidence_preserved": True, "exports_preserved": True}
    audit(conn, "case.reset_analysis", result)
    return result


def write_generic_job_handoffs(root: Path) -> list[Path]:
    artifacts_root = root / "artifacts"
    if not artifacts_root.exists():
        return []
    written: list[Path] = []
    for job_dir in sorted(path for path in artifacts_root.glob("job_*") if path.is_dir()):
        if list(job_dir.glob("*_analyst_handoff.md")):
            continue
        files = []
        total_size = 0
        for path in sorted(item for item in job_dir.rglob("*") if item.is_file()):
            if path.name in {"job_analyst_handoff.md", "job_analyst_handoff.json"}:
                continue
            try:
                size = path.stat().st_size
            except OSError:
                continue
            total_size += size
            files.append((path, size))
        if not files:
            continue
        rows = []
        for path, size in files[:160]:
            rel = path.relative_to(job_dir).as_posix()
            sha256 = ""
            if size <= 20 * 1024 * 1024:
                try:
                    sha256 = hashlib.sha256(path.read_bytes()).hexdigest()
                except OSError:
                    pass
            preview = ""
            if size <= 2 * 1024 * 1024 and path.suffix.lower() in {".txt", ".log", ".json", ".jsonl", ".csv", ".md", ".xml", ".html", ".htm", ".sql", ".py", ".js"}:
                try:
                    preview = re.sub(r"\s+", " ", path.read_text(encoding="utf-8", errors="replace")[:360]).strip()
                except OSError:
                    pass
            rows.append({"file": rel, "size": size, "sha256": sha256, "preview": preview})
        payload = {
            "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "job_directory": job_dir.name,
            "file_count": len(files),
            "total_bytes": total_size,
            "truncated": len(files) > len(rows),
            "files": rows,
        }
        (job_dir / "job_analyst_handoff.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        lines = [
            "# Generic Analyst Handoff",
            "",
            f"- job directory: `{job_dir.name}`",
            f"- files: {len(files)}",
            f"- total bytes: {total_size}",
            "",
            "This task did not have a domain-specific handoff, so this index preserves every output path, size, small-file SHA256, and a short text preview. Open the listed files directly or use `rows.jsonl`/JSON output as the starting point for manual continuation.",
            "",
            "| file | size | sha256 | preview |",
            "|---|---:|---|---|",
        ]
        for row in rows:
            preview = str(row.get("preview") or "").replace("|", "\\|").replace("`", "'")[:120]
            lines.append(f"| `{row['file']}` | {row['size']} | `{row.get('sha256', '')}` | {preview} |")
        if len(files) > len(rows):
            lines.append(f"| … |  |  | truncated after {len(rows)} files; see job_analyst_handoff.json and the job directory |")
        md_path = job_dir / "job_analyst_handoff.md"
        md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        written.append(md_path)
    return written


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
    lines.extend(["", "## Artifact 汇总", "", "| 引用 | 名称 | 解析器 | 类型 | 行数 |", "|---|---|---|---|---:|"])
    for item in artifact_rows:
        lines.append(f"| [A{item['id']}] | {item['name']} | {item['parser']} | {item['artifact_type']} | {item['row_count']} |")

    try:
        tree = process_tree(case_path)
    except Exception:
        tree = None
    if tree:
        tree_lines = str(tree["text"]).splitlines()
        truncated = len(tree_lines) > 90
        lines.extend(["", "## 内存进程树", "", f"- 来源 artifact：{tree['artifact_name']}", f"- 进程数：{tree['process_count']}，最大深度：{tree['max_depth']}", "", "```text"])
        lines.extend(tree_lines[:90])
        if truncated:
            lines.append(f"…… 进程树过长，报告中省略剩余 {len(tree_lines) - 90} 行；完整树请在界面查看。")
        lines.append("```")

    try:
        from .ioc import competition_highlights

        highlights = competition_highlights(case_path, limit=30)
    except Exception:
        highlights = {"items": []}
    if highlights.get("items"):
        lines.extend(["", "## 比赛高价值线索", "", "| 分数 | 类型 | 值 | 次数 | 证据 ID |", "|---:|---|---|---:|---|"])
        for item in highlights["items"]:
            evidence_ids = ",".join(str(value) for value in item.get("evidence_ids", []))
            lines.append(f"| {item['score']} | {item['type']} | `{md_cell(item['value'], 110)}` | {item['occurrences']} | {evidence_ids} |")

    write_generic_job_handoffs(root)
    handoff_files = sorted((root / "artifacts").glob("job_*/*_analyst_handoff.md")) if (root / "artifacts").exists() else []
    case_handoff_path = export_dir / f"analyst-handoff-{stamp}.md"
    if handoff_files:
        handoff_lines = [
            "# 人工接手中间产物索引",
            "",
            "以下文件由网络、媒体等分析任务生成，包含导出文件相对路径、原始来源、端点/时间、哈希、解码链和建议的人工续作步骤。",
            "",
        ]
        for path in handoff_files:
            try:
                relative = path.relative_to(root)
            except ValueError:
                relative = path
            handoff_lines.append(f"- `{relative}`")
        case_handoff_path.write_text("\n".join(handoff_lines) + "\n", encoding="utf-8")
        lines.extend(["", "## 人工接手中间产物", "", f"- 汇总索引：`{case_handoff_path.relative_to(root)}`", "", "| 任务输出 | 交接文件 |", "|---|---|"])
        for path in handoff_files:
            try:
                relative = path.relative_to(root)
                job_name = path.parent.name
            except ValueError:
                relative = path
                job_name = ""
            lines.append(f"| {job_name} | `{relative}` |")

    behavior_artifacts = [item for item in artifact_rows if item.get("artifact_type") == "windows_behavior"]
    if behavior_artifacts:
        behavior_artifact = behavior_artifacts[0]
        behavior_rows = list(iter_json_rows(Path(behavior_artifact["storage_path"]), limit=30))
        try:
            metadata = json.loads(behavior_artifact.get("metadata_json") or "{}")
        except (TypeError, ValueError):
            metadata = {}
        category_counts = metadata.get("category_counts") or {}
        lines.extend(["", "## Windows 行为摘要", ""])
        if category_counts:
            lines.append("- 分类统计：" + "；".join(f"{key} {value}" for key, value in sorted(category_counts.items())))
        lines.extend(["", "| 时间 | 分类 | 行为 | 对象 | 严重性 |", "|---|---|---|---|---|"])
        for row in behavior_rows[:20]:
            lines.append(f"| {md_cell(row.get('timestamp',''), 32)} | {row.get('category','')} | {md_cell(row.get('action',''), 42)} | {md_cell(row.get('subject',''), 80)} | {row.get('severity','')} |")

    detection_artifacts = [item for item in artifact_rows if item.get("artifact_type") == "security_detection"]
    if detection_artifacts:
        detection_artifact = detection_artifacts[0]
        detections = list(iter_json_rows(Path(detection_artifact["storage_path"]), limit=30))
        if detections:
            lines.extend(["", "## 安全检测结果", "", "| 严重级别 | 规则 | 标题 | 时间 | 摘要 |", "|---|---|---|---|---|"])
            for item in detections:
                lines.append(
                    f"| {item.get('severity','')} | {item.get('rule_id','')} | {md_cell(str(item.get('title','')), 48)} | {md_cell(str(item.get('timestamp','')), 32)} | {md_cell(str(item.get('description','')), 130)} |"
                )

    ioc_summary = summarize_iocs(case_path)
    if ioc_summary["total_unique"]:
        lines.extend(["", "## IOC 实体摘要", "", "| 类型 | 唯一值 | 出现次数 | 高频样本 |", "|---|---:|---:|---|"])
        for stats in ioc_summary["types"]:
            examples = "；".join(md_cell(item["value"], 48) for item in stats["examples"][:3])
            lines.append(f"| {stats['type']} | {stats['unique']} | {stats['occurrences']} | {examples} |")
        lines.extend(["", "### 高频 IOC Top 15", "", "| 类型 | 值 | 次数 |", "|---|---|---:|"])
        for item in ioc_summary["top_values"]:
            lines.append(f"| {item['type']} | `{md_cell(item['value'], 110)}` | {item['count']} |")

    try:
        from .ioc import entity_correlations

        correlations = entity_correlations(case_path, limit=15)
    except Exception:
        correlations = {"entities": []}
    if correlations.get("entities"):
        lines.extend(["", "## 跨 Artifact 实体关联 Top 15", "", "| 类型 | 值 | 次数 | Artifact 数 | 主要来源 |", "|---|---|---:|---:|---|"])
        for item in correlations["entities"]:
            sources = "；".join(f"{source['parser']}/{source['artifact']}" for source in item.get("sources", [])[:3])
            lines.append(f"| {item['type']} | `{md_cell(item['value'], 90)}` | {item['occurrences']} | {item['artifact_count']} | {md_cell(sources, 110)} |")

    timeline_items = [item for item in artifact_rows if item.get("artifact_type") == "timeline"]
    if timeline_items:
        timeline = timeline_items[0]
        lines.extend(["", "## 时间线最早事件", "", "| 时间 | Artifact | 字段 | 摘要 |", "|---|---|---|---|"])
        for event in iter_json_rows(Path(timeline["storage_path"]), limit=8):
            row_summary = json.dumps(event.get("row") or {}, ensure_ascii=False, default=str)
            lines.append(f"| {event.get('timestamp','')} | {md_cell(event.get('artifact',''), 60)} | {md_cell(event.get('field',''), 40)} | {md_cell(row_summary, 120)} |")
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
    body = markdown_to_html(markdown)
    html_path.write_text(
        "<!doctype html><meta charset='utf-8'><title>取证分析报告</title>"
        "<style>"
        "body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;max-width:1180px;margin:36px auto;padding:0 24px;line-height:1.55;color:#17202a;background:#fbfcfe}"
        "article{background:white;border:1px solid #d9e2ec;border-radius:12px;padding:34px;box-shadow:0 8px 28px #10203014}"
        "h1{border-bottom:3px solid #1f6feb;padding-bottom:12px}h2{margin-top:32px;border-bottom:1px solid #d9e2ec;padding-bottom:6px}"
        "table{border-collapse:collapse;width:100%;margin:14px 0;font-size:13px}th{background:#eef4fb;text-align:left}th,td{border:1px solid #d9e2ec;padding:7px;vertical-align:top}"
        "code{background:#eef2f6;border-radius:4px;padding:2px 4px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:90%}"
        "pre{background:#0d1117;color:#d6e2ee;border-radius:8px;padding:14px;overflow:auto;font-size:12px;line-height:1.45}"
        "</style>"
        f"<article>{body}</article>",
        encoding="utf-8",
    )
    pdf_path = export_dir / f"report-{stamp}.pdf"
    pdf_error = ""
    browser_candidates = [
        shutil.which("google-chrome"),
        shutil.which("chromium"),
        shutil.which("chromium-browser"),
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    ]
    browser = next((str(item) for item in browser_candidates if item and Path(str(item)).exists()), "")
    if browser:
        try:
            completed = subprocess.run(
                [
                    browser,
                    "--headless",
                    "--disable-gpu",
                    "--no-sandbox",
                    f"--print-to-pdf={pdf_path}",
                    html_path.as_uri(),
                ],
                text=True,
                capture_output=True,
                timeout=45,
            )
            if completed.returncode != 0 or not pdf_path.exists() or pdf_path.stat().st_size == 0:
                pdf_error = (completed.stderr or completed.stdout or "PDF 输出为空")[-1000:]
        except Exception as exc:
            pdf_error = str(exc)[-1000:]
    else:
        pdf_error = "未找到 Chrome/Chromium/Edge，PDF 导出已跳过；HTML/Markdown 报告仍可用"
    pdf_result = str(pdf_path) if pdf_path.exists() and pdf_path.stat().st_size else ""
    audit(conn, "report.generate", {"markdown": str(md_path), "html": str(html_path), "pdf": pdf_result, "pdf_error": pdf_error, "analyst_handoff": str(case_handoff_path) if case_handoff_path.exists() else ""})
    result = {"markdown_path": str(md_path), "html_path": str(html_path)}
    if case_handoff_path.exists():
        result["analyst_handoff_path"] = str(case_handoff_path)
    if pdf_result:
        result["pdf_path"] = pdf_result
    if pdf_error:
        result["pdf_error"] = pdf_error
    return result
