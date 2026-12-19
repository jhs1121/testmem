from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job

AWS_ACCESS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b")
AWS_SECRET_CANDIDATE_RE = re.compile(r"(?i)(?:AWS_SECRET_ACCESS_KEY|aws_secret_access_key|secretAccessKey|secret_access_key)\s*[:=]?\s*(?:\{\{\s*)?[\"']?([A-Za-z0-9/+=]{3,80})")
SNAPSHOT_RE = re.compile(r"\b(?:snap|snapshot|vol)-[0-9a-fA-F]{8,40}\b")
IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")
VALUES_RE = re.compile(r"\{\{\s*\.Values\.([A-Za-z0-9_.-]+)\s*\}\}")


def looks_like_helm_chart(path: Path) -> bool:
    return path.is_dir() and (path / "Chart.yaml").is_file() and (path / "templates").is_dir()


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")


def scan_helm_chart_root(root: Path, output_dir: Path) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, Any]] = []
    files = sorted(path for path in root.rglob("*") if path.is_file() and path.stat().st_size <= 8 * 1024 * 1024)
    for path in files:
        relative = path.relative_to(root).as_posix()
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line_number, line in enumerate(lines, 1):
            for match in AWS_ACCESS_KEY_RE.finditer(line):
                token = match.group(0)
                rows.append({"kind": "helm_aws_access_key_reference", "file": relative, "line_number": line_number, "key_type": token[:4], "masked_value": token[:8] + "…" + token[-4:], "value_sha256": hashlib.sha256(token.encode()).hexdigest(), "line_excerpt": line[:500], "manual_next_step": "Access key ID is preserved only masked plus hash. Recover the full secret from the original chart/version in a controlled workflow; do not commit or publish credential material."})
            for match in AWS_SECRET_CANDIDATE_RE.finditer(line):
                token = match.group(1)
                if token.upper() in {"REDACTED", "REDCATED"} or token.startswith("{{"):
                    status = "redacted-placeholder"
                else:
                    status = "possible-secret"
                rows.append({"kind": "helm_aws_secret_reference", "file": relative, "line_number": line_number, "status": status, "masked_value": token[:4] + "…" + token[-4:] if len(token) > 8 else "…", "value_sha256": hashlib.sha256(token.encode()).hexdigest(), "line_excerpt": line[:500], "manual_next_step": "Secret value is masked in artifacts. If this is redacted in the current chart, inspect prior object versions, Helm release secrets or cloud object history for the original value."})
            for match in SNAPSHOT_RE.finditer(line):
                token = match.group(0)
                rows.append({"kind": "helm_snapshot_reference", "file": relative, "line_number": line_number, "snapshot_id": token, "snapshot_sha256": hashlib.sha256(token.encode()).hexdigest(), "line_excerpt": line[:500], "manual_next_step": "Snapshot IDs are durable cloud leads. With authorized cloud credentials, check createVolumePermission and region/account ownership before creating a volume."})
            ips = []
            for value in IP_RE.findall(line):
                try:
                    parsed_ip = ipaddress.ip_address(value)
                    if not (parsed_ip.is_private or parsed_ip.is_loopback or parsed_ip.is_link_local):
                        ips.append(value)
                except ValueError:
                    continue
            for ip in ips:
                rows.append({"kind": "helm_external_ip_reference", "file": relative, "line_number": line_number, "ip": ip, "line_excerpt": line[:500], "manual_next_step": "External service IPs can identify cloud-controlled hosts. Correlate service ExecStart/user and allowed metadata access before assuming a live target."})
            for match in VALUES_RE.finditer(line):
                rows.append({"kind": "helm_values_dependency", "file": relative, "line_number": line_number, "values_key": match.group(1), "line_excerpt": line[:300], "manual_next_step": "Template value dependency; compare Chart.yaml, values.yaml and prior object versions for changed secrets or endpoints."})
    write_jsonl(output_dir / "helm_chart_forensics.jsonl", rows)
    manifest = {
        "status": "completed",
        "files_scanned": len(files),
        "rows": len(rows),
        "aws_access_keys": sum(1 for row in rows if row["kind"] == "helm_aws_access_key_reference"),
        "aws_secret_refs": sum(1 for row in rows if row["kind"] == "helm_aws_secret_reference"),
        "snapshot_refs": sum(1 for row in rows if row["kind"] == "helm_snapshot_reference"),
        "external_ip_refs": sum(1 for row in rows if row["kind"] == "helm_external_ip_reference"),
        "values_dependencies": sum(1 for row in rows if row["kind"] == "helm_values_dependency"),
    }
    (output_dir / "helm_chart_manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    handoff = output_dir / "helm_analyst_handoff.md"
    handoff.write_text(
        "# Helm chart analyst handoff\n\n"
        f"- rows: `{output_dir / 'helm_chart_forensics.jsonl'}`\n"
        "- Secret values are masked and hashed, not printed. Use original files/object versions for authorized recovery.\n"
        "- Follow snapshot IDs, external service IPs and Values dependencies into cloud/version-history artifacts; the chart alone does not prove credentials are valid.\n",
        encoding="utf-8",
    )
    manifest["handoff_path"] = str(handoff)
    manifest["rows_path"] = str(output_dir / "helm_chart_forensics.jsonl")
    return manifest


def run_helm_scan(case_path: str, evidence_id: int) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    root_path = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "helm:scan", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    try:
        result = scan_helm_chart_root(root_path, output_dir)
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="Helm chart 解析失败", error=str(exc)[-2000:])
        return {"job_id": job_id, "status": "failed", "error": str(exc)[-2000:]}
    artifact_ids = []
    if result.get("status") == "completed":
        for artifact_type, name, path, count in [
            ("helm_chart_forensics", "Helm Chart Secret/Cloud Leads", Path(result["rows_path"]), int(result.get("rows") or 0)),
            ("analyst_handoff", "Helm Analyst Handoff", Path(result["handoff_path"]), 1),
        ]:
            cur = conn.execute(
                "INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (case_id, evidence_id, job_id, artifact_type, "helm-forensics", name, count, str(path), utc_now(), json.dumps({"rows": result.get("rows")}, ensure_ascii=False)),
            )
            artifact_ids.append(int(cur.lastrowid))
        conn.commit()
    result.update({"job_id": job_id, "artifact_ids": artifact_ids})
    update_job(conn, job_id, status="completed", progress=100, message="Helm chart 取证完成", result=result)
    audit(conn, "helm.scan", {"job_id": job_id, "rows": result.get("rows", 0)})
    return result
