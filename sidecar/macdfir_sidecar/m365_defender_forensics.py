from __future__ import annotations

import csv
import io
import json
import re
from pathlib import Path
from typing import Any

SENSITIVE_FILE_TOKENS = ("credential", "password", "vpn", "bank", "vendor", "invoice", "payment", "secret", "key", "finance", "book.xlsx")


def parse_table_records(path: Path, max_bytes: int = 256 * 1024 * 1024) -> tuple[list[tuple[dict[str, Any], int]], str]:
    try:
        text = path.read_text(encoding="utf-8-sig", errors="replace")[:max_bytes]
    except Exception:
        return [], "unreadable"
    stripped = text.lstrip()
    try:
        if stripped.startswith("["):
            obj = json.loads(text)
            records = obj if isinstance(obj, list) else []
            return [(row, index + 1) for index, row in enumerate(records) if isinstance(row, dict)], "json-array" if records else "unsupported"
        if stripped.startswith("{"):
            obj = json.loads(text)
            if isinstance(obj, dict) and isinstance(obj.get("value"), list):
                return [(row, index + 1) for index, row in enumerate(obj["value"]) if isinstance(row, dict)], "graph-value-json"
            if isinstance(obj, dict) and isinstance(obj.get("records"), list):
                return [(row, index + 1) for index, row in enumerate(obj["records"]) if isinstance(row, dict)], "records-json"
    except Exception:
        pass
    ndjson_rows = []
    for line_number, line in enumerate(text.splitlines(), 1):
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        if isinstance(obj, dict):
            ndjson_rows.append((obj, line_number))
    if ndjson_rows:
        return ndjson_rows, "ndjson"
    sample = text[:65536]
    first_line = sample.splitlines()[0] if sample.splitlines() else ""
    if "," in first_line and any(token in first_line for token in ("ActionType", "RequestUri", "Application", "ObjectName", "UserPrincipalName")):
        try:
            reader = csv.DictReader(io.StringIO(text))
            rows = [(dict(row), index + 2) for index, row in enumerate(reader)]
            return rows, "csv"
        except Exception:
            return [], "unsupported"
    return [], "unsupported"


def value(row: dict[str, Any], *names: str) -> str:
    for name in names:
        if name in row and row[name] not in {None, ""}:
            return str(row[name])
    lowered = {str(key).lower(): item for key, item in row.items()}
    for name in names:
        item = lowered.get(name.lower())
        if item not in {None, ""}:
            return str(item)
    return ""


def looks_like_m365_defender_file(path: Path) -> bool:
    if not path.is_file() or path.suffix.lower() not in {".json", ".jsonl", ".ndjson", ".csv"} or path.stat().st_size > 256 * 1024 * 1024:
        return False
    records, detected = parse_table_records(path, max_bytes=1024 * 1024)
    if not records:
        return False
    sample_keys = {str(key).lower() for row, _ in records[:10] for key in row}
    return bool({"actiontype", "objectname", "application"} & sample_keys or {"requesturi", "requestmethod", "responsestatuscode"} & sample_keys or "cloudappevents" in path.name.lower() or "graphactivity" in path.name.lower())


def analyze_m365_defender_file(path: Path, root: Path) -> list[dict[str, Any]]:
    records, detected = parse_table_records(path)
    rows: list[dict[str, Any]] = []
    try:
        relative = str(path.relative_to(root))
    except ValueError:
        relative = path.name
    normalized_events = []
    for record, source_line in records:
        timestamp = value(record, "Timestamp", "TimeGenerated", "createdDateTime")
        user = value(record, "UserPrincipalName", "AccountDisplayName", "AccountObjectId", "AccountId", "UserId")
        ip = value(record, "IPAddress", "ClientIP", "IpAddress")
        app = value(record, "Application", "AppDisplayName", "ServiceSource")
        action = value(record, "ActionType", "Operation", "RequestMethod")
        object_name = value(record, "ObjectName", "ObjectId", "Resource", "Target")
        uri = value(record, "RequestUri", "Uri", "Url")
        status = value(record, "ResponseStatusCode", "ResultStatus", "Status")
        user_agent = value(record, "UserAgent", "UserAgentString")
        session_id = value(record, "SessionId", "SignInActivityId", "CorrelationId", "RequestId")
        lower_app = app.lower()
        lower_action = action.lower()
        lower_uri = uri.lower()
        lower_object = object_name.lower()
        kind = "m365_defender_event"
        severity = "info"
        reasons = []
        if uri:
            kind = "graph_activity_event"
            if re.search(r"/(send|forward)\b", lower_uri) or lower_uri.rstrip("/").endswith(("/send", "/forward")):
                kind = "graph_mail_forward_or_send"
                severity = "critical"
                reasons.append("Graph mail send/forward endpoint")
            elif "messagerules" in lower_uri or "inboxrules" in lower_uri:
                kind = "graph_inbox_rule_access"
                severity = "critical"
                reasons.append("Graph inbox-rule endpoint")
            elif "/messages" in lower_uri or "/mailfolders" in lower_uri:
                severity = "high"
                reasons.append("Graph mailbox access")
            elif re.search(r"/(users|groups|memberof)\b", lower_uri):
                severity = "medium"
                reasons.append("Graph directory/context discovery")
        if "flow" in lower_app or "power automate" in lower_app or "flow" in lower_action:
            if kind == "m365_defender_event" or severity in {"info", "medium"}:
                kind = "power_automate_activity"
                severity = "high"
            reasons.append("Power Automate/Flow activity")
        if "teams" in lower_app:
            kind = "teams_activity" if kind == "m365_defender_event" else kind
            if severity == "info":
                severity = "medium"
            reasons.append("Teams workload activity")
        if any(token in lower_action for token in ("filedownloaded", "download")) or any(token in lower_object for token in SENSITIVE_FILE_TOKENS):
            if "download" in lower_action or "filedownloaded" in lower_action:
                kind = "cloud_file_download"
                severity = "high" if any(token in lower_object for token in SENSITIVE_FILE_TOKENS) else "medium"
                reasons.append("file download")
        normalized = {
            "kind": kind,
            "severity": severity,
            "severity_reasons": reasons,
            "source_file": str(path),
            "relative_path": relative,
            "source_format": detected,
            "source_line": source_line,
            "timestamp": timestamp,
            "user": user,
            "ip_address": ip,
            "application": app,
            "action": action,
            "object_name": object_name,
            "request_uri": uri,
            "status": status,
            "user_agent": user_agent,
            "session_or_request_id": session_id,
            "raw_record": record,
            "answer_candidate": object_name or uri or action or app,
            "manual_next_step": "Defender/Graph telemetry is API/workload evidence, not intent. Pivot on exact RequestUri/ActionType, user, IP, session/request ids and adjacent OfficeActivity rows before declaring forwarding or exfiltration.",
        }
        rows.append(normalized)
        normalized_events.append(normalized)
    # Workflow exfiltration correlation: Power Automate/Flow plus Graph send/forward in same user/IP context.
    flow_events = [row for row in normalized_events if row.get("kind") == "power_automate_activity"]
    graph_mail = [row for row in normalized_events if row.get("kind") == "graph_mail_forward_or_send"]
    for flow in flow_events[:50]:
        related_graph = [row for row in graph_mail if row.get("user") == flow.get("user") or (flow.get("ip_address") and row.get("ip_address") == flow.get("ip_address"))]
        if related_graph:
            rows.append({
                "kind": "cloud_workflow_mail_exfiltration_chain",
                "severity": "critical",
                "timestamp": min(str(item.get("timestamp") or "") for item in [flow] + related_graph),
                "user": flow.get("user"),
                "ip_address": flow.get("ip_address"),
                "power_automate_source_lines": [flow.get("source_line")],
                "graph_send_forward_source_lines": [row.get("source_line") for row in related_graph[:20]],
                "graph_endpoints": [row.get("request_uri") for row in related_graph[:20]],
                "source_file": str(path),
                "answer_candidate": f"Power Automate plus Graph mail forwarding by {flow.get('user')}",
                "manual_next_step": "Power Automate plus Graph send/forward correlation is strong evidence of workflow-operationalized mail handling, but inspect exact flow definition/action payload and message ids before claiming content exfiltration.",
            })
    downloads = [row for row in normalized_events if row.get("kind") == "cloud_file_download"]
    if downloads:
        by_context: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for row in downloads:
            by_context.setdefault((str(row.get("user") or ""), str(row.get("ip_address") or "")), []).append(row)
        for (user, ip), group in by_context.items():
            files = sorted({str(row.get("object_name") or "") for row in group if row.get("object_name")})
            sensitive = [name for name in files if any(token in name.lower() for token in SENSITIVE_FILE_TOKENS)]
            if files and len(files) <= 10 and (sensitive or len(files) <= 5):
                rows.append({
                    "kind": "cloud_selective_file_exfiltration_lead",
                    "severity": "critical" if sensitive else "high",
                    "timestamp": min(str(row.get("timestamp") or "") for row in group),
                    "user": user,
                    "ip_address": ip,
                    "download_count": len(group),
                    "distinct_file_count": len(files),
                    "file_names": files,
                    "sensitive_file_names": sensitive,
                    "source_lines": [row.get("source_line") for row in group[:50]],
                    "source_file": str(path),
                    "answer_candidate": ",".join(files),
                    "manual_next_step": "Selective download aggregation is a strong lead because the file count is small, not because downloading itself is malicious. Review authorization, file contents/hash and downstream sharing/message evidence before declaring exfiltration.",
                })
    return rows


def scan_m365_defender_files(root: Path, output_dir: Path, max_files: int = 100) -> list[dict[str, Any]]:
    rows = []
    files = [root] if root.is_file() else sorted(path for pattern in ("*.json", "*.jsonl", "*.ndjson", "*.csv") for path in root.rglob(pattern))
    count = 0
    for path in files:
        if count >= max_files:
            break
        if looks_like_m365_defender_file(path):
            rows.extend(analyze_m365_defender_file(path, root if root.is_dir() else root.parent))
            count += 1
    return rows
