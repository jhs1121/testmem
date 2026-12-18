from __future__ import annotations

import csv
import json
import re
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any

from .db import connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job

TABULAR_EXTENSIONS = {".csv", ".tsv"}
KEYWORDS = ["password", "passwd", "secret", "token", "key", "flag", "invoice", "offshore", "routing", "account", "金额", "密码", "密钥", "发票", "账户", "洗钱"]
TIMESTAMP_RE = re.compile(r"^(?:\d{4}[-/]\d{1,2}[-/]\d{1,2}|\d{1,2}[-/]\d{1,2}[-/]\d{2,4}|\d{10}(?:\.\d+)?)(?:[ T]\d{1,2}:\d{2}(?::\d{2}(?:\.\d+)?)?)?")


def tabular_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target] if target.suffix.lower() in TABULAR_EXTENSIONS else []
    return sorted(path for path in target.rglob("*") if path.is_file() and path.suffix.lower() in TABULAR_EXTENSIONS)


def infer_kind(value: str) -> str:
    text = value.strip()
    if not text:
        return "empty"
    if re.fullmatch(r"[-+]?\d+", text):
        return "integer"
    if re.fullmatch(r"[-+]?(?:\d+\.\d*|\d*\.\d+)", text):
        return "float"
    if TIMESTAMP_RE.match(text):
        return "timestamp-like"
    if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", text):
        return "ipv4"
    if re.fullmatch(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", text):
        return "email"
    if re.fullmatch(r"\+?[0-9][0-9 .()\-]{6,24}", text):
        return "phone-like"
    return "text"



def normalize_header(value: str) -> str:
    return re.sub(r"[\s_\-（）()]+", "", value.strip().lower())


def choose_column(headers: list[str], aliases: set[str]) -> str:
    for header in headers:
        normalized = normalize_header(header)
        if normalized in aliases or any(alias in normalized for alias in aliases if len(alias) >= 2):
            return header
    return ""


def parse_amount(value: str) -> float:
    try:
        return float(str(value).replace(",", "").replace("￥", "").replace("¥", "").strip())
    except Exception:
        return 0.0


def parse_row_datetime(value: str) -> datetime | None:
    text = str(value).strip()
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y/%m/%d %H:%M", "%Y-%m-%d"):
        try:
            return datetime.strptime(text[:19], fmt)
        except Exception:
            pass
    try:
        number = float(text)
        if 946684800 <= number <= 4102444800:
            return datetime.utcfromtimestamp(number)
    except Exception:
        pass
    return None


CALLER_ALIASES = {"caller", "calling", "callingnumber", "from", "src", "主叫", "主叫号码", "呼出号码", "a号码"}
CALLEE_ALIASES = {"callee", "called", "callednumber", "to", "dst", "被叫", "被叫号码", "呼入号码", "b号码"}
DURATION_ALIASES = {"duration", "callduration", "durationseconds", "通话时长", "时长", "时长秒"}
TIME_ALIASES = {"time", "datetime", "starttime", "calltime", "通话时间", "开始时间", "交易时间", "日期"}
PAYER_ALIASES = {"payer", "fromaccount", "outaccount", "outcard", "付款方", "付款账号", "付款卡号", "转出账号", "转出卡号", "转出方", "from"}
PAYEE_ALIASES = {"payee", "toaccount", "inaccount", "incard", "收款方", "收款账号", "收款卡号", "转入账号", "转入卡号", "转入方", "to"}
AMOUNT_ALIASES = {"amount", "money", "transactionamount", "金额", "交易金额", "转账金额"}


def init_semantic_stats() -> dict[str, Any]:
    return {
        "call_pairs": defaultdict(lambda: {"count": 0, "duration": 0.0, "night_count": 0, "weekend_count": 0}),
        "call_parties": defaultdict(lambda: {"outgoing_count": 0, "incoming_count": 0, "duration": 0.0, "counterparties": set()}),
        "bank_pairs": defaultdict(lambda: {"count": 0, "amount": 0.0, "weekend_count": 0}),
        "bank_cards": defaultdict(lambda: {"inflow": 0.0, "outflow": 0.0, "total": 0.0, "count": 0}),
    }


def update_semantic_stats(stats: dict[str, Any], row: dict[str, str], columns: dict[str, str]) -> None:
    time_value = row.get(columns.get("time", ""), "")
    dt = parse_row_datetime(time_value)
    night = bool(dt and 2 <= dt.hour < 6)
    weekend = bool(dt and dt.weekday() >= 5)
    caller = row.get(columns.get("caller", ""), "").strip()
    callee = row.get(columns.get("callee", ""), "").strip()
    if caller and callee:
        duration = parse_amount(row.get(columns.get("duration", ""), "0"))
        pair = stats["call_pairs"][(caller, callee)]
        pair["count"] += 1
        pair["duration"] += duration
        pair["night_count"] += 1 if night else 0
        pair["weekend_count"] += 1 if weekend else 0
        for party, other, direction in ((caller, callee, "outgoing"), (callee, caller, "incoming")):
            item = stats["call_parties"][party]
            item[direction + "_count"] += 1
            item["duration"] += duration
            item["counterparties"].add(other)
    payer = row.get(columns.get("payer", ""), "").strip()
    payee = row.get(columns.get("payee", ""), "").strip()
    amount = parse_amount(row.get(columns.get("amount", ""), "0"))
    if payer and payee and amount:
        pair = stats["bank_pairs"][(payer, payee)]
        pair["count"] += 1
        pair["amount"] += amount
        pair["weekend_count"] += 1 if weekend else 0
        out_card = stats["bank_cards"][payer]
        out_card["outflow"] += amount
        out_card["total"] += amount
        out_card["count"] += 1
        in_card = stats["bank_cards"][payee]
        in_card["inflow"] += amount
        in_card["total"] += amount
        in_card["count"] += 1


def semantic_summary_rows(path: Path, stats: dict[str, Any], max_rows: int = 50000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for (caller, callee), item in sorted(stats["call_pairs"].items(), key=lambda pair: (-pair[1]["duration"], -pair[1]["count"]))[:max_rows]:
        rows.append({"kind": "call_pair_summary", "file": str(path), "caller": caller, "callee": callee, "call_count": item["count"], "total_duration_seconds": round(item["duration"], 3), "night_2_6_count": item["night_count"], "weekend_count": item["weekend_count"], "manual_next_step": "Sort/filter caller-callee pairs for masked suspect numbers; pair duration/count/night/weekend fields are precomputed for competition-style communication analysis."})
        if len(rows) >= max_rows:
            return rows
    for party, item in sorted(stats["call_parties"].items(), key=lambda pair: (-pair[1]["duration"], pair[0]))[:max_rows]:
        rows.append({"kind": "call_party_summary", "file": str(path), "phone": party, "outgoing_count": item["outgoing_count"], "incoming_count": item["incoming_count"], "total_duration_seconds": round(item["duration"], 3), "counterparty_count": len(item["counterparties"]), "manual_next_step": "Use party summaries to identify frequent contacts and then inspect exact call_pair_summary rows for counterparties."})
        if len(rows) >= max_rows:
            return rows
    for (payer, payee), item in sorted(stats["bank_pairs"].items(), key=lambda pair: -pair[1]["amount"])[:max_rows]:
        rows.append({"kind": "bank_transfer_pair_summary", "file": str(path), "payer": payer, "payee": payee, "transfer_count": item["count"], "total_amount": round(item["amount"], 2), "weekend_count": item["weekend_count"], "manual_next_step": "Pair totals answer ranking questions such as second-largest transferor; filter payer/payee cards manually for named-account ownership groups."})
        if len(rows) >= max_rows:
            return rows
    for card, item in sorted(stats["bank_cards"].items(), key=lambda pair: -pair[1]["inflow"])[:max_rows]:
        ratio = item["inflow"] / item["total"] if item["total"] else 0.0
        rows.append({"kind": "bank_card_flow_summary", "file": str(path), "card": card, "inflow_amount": round(item["inflow"], 2), "outflow_amount": round(item["outflow"], 2), "total_amount": round(item["total"], 2), "transaction_count": item["count"], "inflow_ratio": round(ratio, 6), "possible_parking_card": bool(ratio >= 0.8 and item["inflow"] >= 3_000_000), "manual_next_step": "inflow_ratio and possible_parking_card implement the common fund-parking heuristic (inflow / total >= 80%, inflow >= 3m); validate whether total should include both directions in the specific challenge wording."})
        if len(rows) >= max_rows:
            return rows
    return rows


def scan_tabular(target: Path, max_files: int = 500, max_rows_per_file: int = 200000) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    files = tabular_files(target)[:max_files]
    total_data_rows = 0
    for path in files:
        try:
            raw = path.read_bytes()
        except OSError:
            continue
        if len(raw) > 256 * 1024 * 1024:
            rows.append({"kind": "tabular_error", "file": str(path), "error": "file too large"})
            continue
        text = raw.decode("utf-8-sig", errors="replace")
        sample = text[:8192]
        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=",\t;|")
        except csv.Error:
            dialect = csv.excel_tab if path.suffix.lower() == ".tsv" else csv.excel
        reader = csv.reader(text.splitlines(), dialect)
        try:
            header = next(reader)
        except StopIteration:
            rows.append({"kind": "tabular_summary", "file": str(path), "rows": 0, "columns": 0, "error": "empty"})
            continue
        header = [item.strip() or f"column_{index+1}" for index, item in enumerate(header)]
        column_stats = [{"name": name, "kinds": {}, "non_empty": 0, "examples": []} for name in header]
        semantic_columns = {
            "caller": choose_column(header, CALLER_ALIASES),
            "callee": choose_column(header, CALLEE_ALIASES),
            "duration": choose_column(header, DURATION_ALIASES),
            "time": choose_column(header, TIME_ALIASES),
            "payer": choose_column(header, PAYER_ALIASES),
            "payee": choose_column(header, PAYEE_ALIASES),
            "amount": choose_column(header, AMOUNT_ALIASES),
        }
        semantic_stats = init_semantic_stats()
        keyword_hits = []
        row_count = 0
        for record in reader:
            row_count += 1
            if row_count > max_rows_per_file:
                break
            if len(record) < len(header):
                record = record + [""] * (len(header) - len(record))
            row_text = " ".join(record)
            lowered = row_text.lower()
            row_dict = {header[index]: record[index] if index < len(record) else "" for index in range(len(header))}
            update_semantic_stats(semantic_stats, row_dict, semantic_columns)
            if len(keyword_hits) < 500 and any(keyword in lowered for keyword in KEYWORDS):
                keyword_hits.append({"row_number": row_count + 1, "row": row_dict})
            for index, value in enumerate(record[:len(header)]):
                value = value.strip()
                if not value:
                    continue
                stat = column_stats[index]
                stat["non_empty"] += 1
                kind = infer_kind(value)
                stat["kinds"][kind] = stat["kinds"].get(kind, 0) + 1
                if len(stat["examples"]) < 5 and value not in stat["examples"]:
                    stat["examples"].append(value[:200])
        total_data_rows += row_count
        rows.append({
            "kind": "tabular_summary",
            "file": str(path),
            "delimiter": "\\t" if dialect.delimiter == "\t" else dialect.delimiter,
            "rows": row_count,
            "columns": len(header),
            "headers": header,
            "column_profiles": [{**stat, "dominant_kind": max(stat["kinds"], key=stat["kinds"].get) if stat["kinds"] else "empty"} for stat in column_stats],
            "keyword_hit_count": len(keyword_hits),
        })
        rows.extend(semantic_summary_rows(path, semantic_stats))
        for hit in keyword_hits:
            rows.append({"kind": "tabular_keyword_hit", "file": str(path), **hit})
    return rows, {"files": len(files), "data_rows": total_data_rows, "keyword_hits": sum(row.get("keyword_hit_count", 0) for row in rows if row.get("kind") == "tabular_summary")}


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")


def run_tabular_scan(case_path: str, evidence_id: int, max_files: int = 500) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    target = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "tabular:scan", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=25, message="解析 CSV/TSV 表格结构与金融/凭据关键词")
    try:
        rows, summary = scan_tabular(target, max_files=max_files)
        rows_path = output_dir / "tabular_rows.jsonl"
        write_jsonl(rows_path, rows)
        cur = conn.execute(
            """
            INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (case_id, evidence_id, job_id, "tabular_data", "tabular-scan", "CSV/TSV Tabular Data", len(rows), str(rows_path), utc_now(), json.dumps(summary, ensure_ascii=False)),
        )
        conn.commit()
        result = {"artifact_id": int(cur.lastrowid), "row_count": len(rows), "output_dir": str(output_dir), **summary}
        update_job(conn, job_id, status="completed", progress=100, message=f"完成，{summary['files']} 个表格，{summary['data_rows']} 行", result=result)
        return {"job_id": job_id, "status": "completed", **result}
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="表格解析失败", error=str(exc)[-4000:])
        return {"job_id": job_id, "status": "failed", "error": str(exc)[-4000:]}
