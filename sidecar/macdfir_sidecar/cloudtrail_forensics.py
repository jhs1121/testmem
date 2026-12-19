from __future__ import annotations

import gzip
import hashlib
import json
import re
from itertools import islice
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

SENSITIVE_DATA_TOKENS = ("customer", "export", "backup", "credential", "secret", "private", "finance", "payroll", "pii", "patient", "medical", "password", "key", "internal", "confidential")
SECRET_FIELD_TOKENS = ("password", "secretaccesskey", "secret_key", "privatekey", "private_key", "sessiontoken", "session_token", "token", "credential", "keymaterial", "secret")
PERSISTENCE_EVENTS = {"CreateUser", "CreateAccessKey", "CreateLoginProfile", "UpdateLoginProfile", "AttachUserPolicy", "PutUserPolicy", "AddUserToGroup", "CreateRole", "AttachRolePolicy", "PutRolePolicy", "UpdateAssumeRolePolicy"}
LOGGING_EVASION_EVENTS = {"StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors", "DeleteFlowLogs", "DisableEbsEncryptionByDefault"}
PUBLIC_EXPOSURE_EVENTS = {"PutBucketAcl", "PutBucketPolicy", "ModifyImageAttribute", "ModifySnapshotAttribute", "AuthorizeSecurityGroupIngress", "AuthorizeSecurityGroupEgress"}


def parse_time(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def canonical_hash(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode("utf-8")).hexdigest()


def sanitize(value: Any, depth: int = 0) -> Any:
    if depth > 8:
        return "<max-depth>"
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            lowered = str(key).lower().replace("-", "").replace("_", "")
            if any(token.replace("_", "") in lowered for token in SECRET_FIELD_TOKENS):
                result[key] = {"redacted_sha256": hashlib.sha256(str(item).encode("utf-8", "replace")).hexdigest(), "redacted_type": type(item).__name__}
            else:
                result[key] = sanitize(item, depth + 1)
        return result
    if isinstance(value, list):
        return [sanitize(item, depth + 1) for item in value[:100]] + (["<truncated>"] if len(value) > 100 else [])
    if isinstance(value, str) and len(value) > 2000:
        return value[:2000] + "<truncated>"
    return value


def text_records(path: Path) -> Iterable[tuple[int, str]]:
    opener = gzip.open if path.name.lower().endswith(".gz") else open
    mode = "rt"
    with opener(path, mode, encoding="utf-8", errors="replace") as handle:  # type: ignore[arg-type]
        for number, line in enumerate(handle, 1):
            if line.strip():
                yield number, line


def iter_json_documents(path: Path) -> Iterable[tuple[int, Any]]:
    opener = gzip.open if path.name.lower().endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as handle:  # type: ignore[arg-type]
        text = handle.read()
    try:
        yield 1, json.loads(text)
        return
    except json.JSONDecodeError:
        pass
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            yield number, json.loads(line)
        except json.JSONDecodeError:
            continue


def looks_like_cloudtrail_file(path: Path) -> bool:
    if not path.is_file():
        return False
    lowered = path.name.lower()
    if not ("cloudtrail" in lowered or lowered.endswith((".json", ".jsonl", ".ndjson", ".json.gz"))):
        return False
    try:
        for _, parsed in islice(iter_json_documents(path), 3):
            records = parsed.get("Records") if isinstance(parsed, dict) else None
            if isinstance(records, list) and records and isinstance(records[0], dict) and {"eventTime", "eventSource", "eventName"}.issubset(records[0]):
                return True
            if isinstance(parsed, dict) and {"eventTime", "eventSource", "eventName"}.issubset(parsed):
                return True
            if isinstance(parsed, dict) and ("digestS3Object" in parsed or "digestPublicKeyFingerprint" in parsed):
                return True
    except (OSError, EOFError, gzip.BadGzipFile):
        return False
    except Exception:
        return False
    return False


def resource_arns(record: dict[str, Any]) -> list[str]:
    rows = []
    for item in record.get("resources") or []:
        if isinstance(item, dict) and item.get("ARN"):
            rows.append(str(item.get("ARN")))
    return rows


def access_key_metadata(value: Any) -> dict[str, str]:
    text = str(value or "")
    if not text:
        return {}
    return {"access_key_id_prefix": text[:8], "access_key_id_sha256": hashlib.sha256(text.encode()).hexdigest(), "access_key_id_length": len(text)}


def normalize_cloudtrail_event(record: dict[str, Any], source_file: str, source_sha256: str, event_index: int, line_number: int | None = None) -> dict[str, Any]:
    identity = record.get("userIdentity") or {}
    if not isinstance(identity, dict):
        identity = {}
    session_context = identity.get("sessionContext") or {}
    session_issuer = session_context.get("sessionIssuer") if isinstance(session_context, dict) else {}
    request = record.get("requestParameters") if isinstance(record.get("requestParameters"), dict) else {}
    response = record.get("responseElements") if isinstance(record.get("responseElements"), dict) else {}
    principal = identity.get("userName") or identity.get("principalId") or identity.get("arn") or identity.get("type") or ""
    access_key_id = identity.get("accessKeyId") or ""
    response_access_key = ""
    access = response.get("accessKey") if isinstance(response.get("accessKey"), dict) else {}
    if access:
        response_access_key = access.get("accessKeyId") or ""
    row = {
        "kind": "cloudtrail_event",
        "severity": "info",
        "source_file": source_file,
        "source_sha256": source_sha256,
        "event_index": event_index,
        "line_number": line_number,
        "event_id": record.get("eventID"),
        "event_time": record.get("eventTime"),
        "event_source": record.get("eventSource"),
        "event_name": record.get("eventName"),
        "event_type": record.get("eventType"),
        "event_category": record.get("eventCategory"),
        "management_event": record.get("managementEvent"),
        "read_only": record.get("readOnly"),
        "aws_region": record.get("awsRegion"),
        "recipient_account_id": record.get("recipientAccountId"),
        "source_ip": record.get("sourceIPAddress"),
        "user_agent": record.get("userAgent"),
        "error_code": record.get("errorCode") or "",
        "error_message": record.get("errorMessage") or "",
        "identity_type": identity.get("type") or "",
        "principal": principal,
        "identity_arn": identity.get("arn") or "",
        "identity_account_id": identity.get("accountId") or "",
        "user_name": identity.get("userName") or "",
        "session_issuer_type": session_issuer.get("type") if isinstance(session_issuer, dict) else "",
        "session_issuer_user_name": session_issuer.get("userName") if isinstance(session_issuer, dict) else "",
        "mfa_authenticated": (session_context.get("attributes") or {}).get("mfaAuthenticated") if isinstance(session_context, dict) else "",
        "target_user_name": request.get("userName") or "",
        "target_policy_arn": request.get("policyArn") or "",
        "target_role_name": request.get("roleName") or "",
        "bucket_name": request.get("bucketName") or request.get("bucket") or "",
        "object_key": request.get("key") or request.get("objectKey") or "",
        "resource_arns": resource_arns(record),
        "request_parameters": sanitize(request),
        "response_elements": sanitize(response),
        "raw_record_sha256": canonical_hash(record),
    }
    row.update({f"identity_{k}": v for k, v in access_key_metadata(access_key_id).items()})
    row.update({f"created_{k}": v for k, v in access_key_metadata(response_access_key).items()})
    if response_access_key:
        row["created_access_key_owner"] = access.get("userName") or request.get("userName") or ""
    if record.get("errorCode"):
        row["severity"] = "medium" if record.get("errorCode") in {"AccessDenied", "UnauthorizedOperation", "Client.UnauthorizedOperation"} else "info"
    return row


def analyze_cloudtrail_file(path: Path, root: Path | None = None) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        blob = path.read_bytes()
    except OSError:
        return rows
    source_sha256 = hashlib.sha256(blob).hexdigest()
    try:
        source_file = str(path.relative_to(root)) if root and path.resolve().is_relative_to(root.resolve()) else str(path)
    except Exception:
        source_file = str(path)
    event_index = 0
    try:
        for line_number, parsed in iter_json_documents(path):
            if isinstance(parsed, dict) and ("digestS3Object" in parsed or "digestPublicKeyFingerprint" in parsed):
                rows.append({
                    "kind": "cloudtrail_digest_file",
                    "severity": "info",
                    "source_file": source_file,
                    "source_sha256": source_sha256,
                    "digest_s3_object": parsed.get("digestS3Object") or "",
                    "digest_public_key_fingerprint": parsed.get("digestPublicKeyFingerprint") or "",
                    "digest_signature_algorithm": parsed.get("digestSignatureAlgorithm") or "",
                    "previous_digest_hash": parsed.get("previousDigestHash") or "",
                    "record_count": parsed.get("recordCount") or "",
                    "manual_next_step": "CloudTrail digest metadata is integrity evidence, not proof of authenticity by itself. Validate digest signatures/hash chain against AWS documentation and preserve original gzip files before deleting local copies.",
                })
                continue
            records = parsed.get("Records") if isinstance(parsed, dict) else None
            if isinstance(records, list):
                for record in records:
                    if isinstance(record, dict) and {"eventTime", "eventSource", "eventName"}.issubset(record):
                        event_index += 1
                        rows.append(normalize_cloudtrail_event(record, source_file, source_sha256, event_index, line_number))
            elif isinstance(parsed, dict) and {"eventTime", "eventSource", "eventName"}.issubset(parsed):
                event_index += 1
                rows.append(normalize_cloudtrail_event(parsed, source_file, source_sha256, event_index, line_number))
    except Exception as exc:
        rows.append({"kind": "cloudtrail_parse_error", "severity": "medium", "source_file": source_file, "source_sha256": source_sha256, "error": str(exc)[:500], "manual_next_step": "Preserve the original CloudTrail gzip/json file and inspect truncation/corruption manually; partial rows before the error remain usable evidence."})
    return rows


def sensitive_tokens(text: str) -> list[str]:
    lowered = text.lower()
    return sorted({token for token in SENSITIVE_DATA_TOKENS if token in lowered})


def public_cidr_present(parameters: Any) -> bool:
    text = json.dumps(parameters, default=str).lower() if parameters is not None else ""
    return "0.0.0.0/0" in text or "::/0" in text


def analyze_cloudtrail_behavior(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    events = [row for row in rows if row.get("kind") == "cloudtrail_event"]
    findings: list[dict[str, Any]] = []

    by_principal: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in events:
        by_principal[str(row.get("principal") or "")].append(row)

    for principal, items in by_principal.items():
        persistence = [row for row in items if row.get("event_name") in PERSISTENCE_EVENTS]
        if persistence:
            targets = sorted({str(row.get("target_user_name") or row.get("created_access_key_owner") or row.get("target_role_name") or "") for row in persistence if row.get("target_user_name") or row.get("created_access_key_owner") or row.get("target_role_name")})
            findings.append({
                "kind": "cloudtrail_iam_persistence_activity",
                "severity": "high" if len(persistence) >= 2 or any(row.get("event_name") in {"AttachUserPolicy", "PutUserPolicy", "CreateAccessKey"} for row in persistence) else "medium",
                "principal": principal,
                "event_count": len(persistence),
                "event_names": sorted({row.get("event_name") for row in persistence}),
                "target_identities": targets,
                "first_seen": min(str(row.get("event_time") or "") for row in persistence),
                "last_seen": max(str(row.get("event_time") or "") for row in persistence),
                "source_ips": sorted({str(row.get("source_ip") or "") for row in persistence}),
                "evidence_event_ids": [row.get("event_id") for row in persistence[:30]],
                "answer_candidate": ",".join(targets) if targets else principal,
                "manual_next_step": "IAM creation/key/policy events are configuration evidence, not proof of compromise. Validate whether the actor normally performs provisioning, inspect exact policy ARNs/documents in the raw events, and correlate first use of created access keys with source IP/user-agent changes.",
            })

        evasion = [row for row in items if row.get("event_name") in LOGGING_EVASION_EVENTS]
        for row in evasion:
            successful = not row.get("error_code")
            findings.append({
                "kind": "cloudtrail_logging_evasion_attempt",
                "severity": "critical" if successful else "high",
                "principal": principal,
                "event_name": row.get("event_name"),
                "event_time": row.get("event_time"),
                "source_ip": row.get("source_ip"),
                "error_code": row.get("error_code"),
                "target": (row.get("request_parameters") or {}).get("name") or "",
                "evidence_event_id": row.get("event_id"),
                "manual_next_step": "Logging-control modification attempts are high-value anti-forensic evidence. A denied attempt still proves attempted control-plane access but not log interruption; verify trail state after the event and gaps in subsequent telemetry before claiming evasion succeeded.",
            })

    # Track identities created or given keys/policies, then correlate their later activity.
    provisioning: dict[str, dict[str, Any]] = {}
    for row in sorted(events, key=lambda item: str(item.get("event_time") or "")):
        target = str(row.get("target_user_name") or row.get("created_access_key_owner") or "")
        if not target:
            continue
        if row.get("event_name") in {"CreateUser", "CreateAccessKey", "AttachUserPolicy", "PutUserPolicy", "CreateLoginProfile", "AddUserToGroup"}:
            state = provisioning.setdefault(target, {"target_user": target, "created_by": row.get("principal"), "creation_time": "", "user_created": False, "provisioning_events": [], "policy_arns": set(), "source_ips": set()})
            if row.get("event_name") == "CreateUser":
                state["user_created"] = True
                if not state.get("creation_time"):
                    state["creation_time"] = row.get("event_time")
            state["provisioning_events"].append({"event_name": row.get("event_name"), "event_time": row.get("event_time"), "actor": row.get("principal"), "event_id": row.get("event_id")})
            if row.get("target_policy_arn"):
                state["policy_arns"].add(row.get("target_policy_arn"))
            if row.get("source_ip"):
                state["source_ips"].add(row.get("source_ip"))

    s3_groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in events:
        if row.get("event_name") in {"GetObject", "CopyObject", "PutObject"}:
            principal = str(row.get("user_name") or row.get("principal") or "")
            s3_groups[(principal, str(row.get("source_ip") or ""))].append(row)

    bulk_rows = []
    for (principal, source_ip), items in s3_groups.items():
        keys = [str(row.get("object_key") or "") for row in items if row.get("object_key")]
        sensitive_hits = [(row, sensitive_tokens(str(row.get("object_key") or ""))) for row in items]
        sensitive_rows = [(row, tokens) for row, tokens in sensitive_hits if tokens]
        distinct_keys = sorted(set(keys))
        prefixes = sorted({key.rsplit("/", 1)[0] if "/" in key else "" for key in distinct_keys})
        if (len(items) >= 8 and len(sensitive_rows) >= 4) or (len(items) >= 50 and len(distinct_keys) >= 20):
            sensitive_count = len(sensitive_rows)
            token_counter = Counter(token for _, tokens in sensitive_rows for token in tokens)
            row = {
                "kind": "cloudtrail_sensitive_s3_bulk_access",
                "severity": "high" if sensitive_count >= 8 else "medium",
                "principal": principal,
                "source_ip": source_ip,
                "s3_operation_count": len(items),
                "distinct_object_count": len(distinct_keys),
                "sensitive_object_count": sensitive_count,
                "sensitive_token_counts": dict(token_counter.most_common(20)),
                "object_prefixes": prefixes[:50],
                "sample_object_keys": distinct_keys[:50],
                "first_seen": min(str(item.get("event_time") or "") for item in items),
                "last_seen": max(str(item.get("event_time") or "") for item in items),
                "evidence_event_ids": [item.get("event_id") for item in items[:80]],
                "answer_candidate": prefixes[0] if prefixes else principal,
                "manual_next_step": "Bulk S3 reads are a data-access pattern, not proof of exfiltration. Compare against the identity's baseline, verify byte counts/egress destination outside CloudTrail, and inspect object sensitivity. Health probes or build indexes can be benign even when numerous.",
            }
            findings.append(row)
            bulk_rows.append(row)

    for target, state in provisioning.items():
        target_bulk = [row for row in bulk_rows if row.get("principal") == target]
        target_events = [row for row in events if str(row.get("user_name") or row.get("principal") or "") == target]
        if state.get("user_created") and (target_bulk or len(target_events) >= 5):
            sensitive_total = sum(int(row.get("sensitive_object_count") or 0) for row in target_bulk)
            findings.append({
                "kind": "cloudtrail_provisioned_identity_activity_chain",
                "severity": "critical" if sensitive_total >= 4 else "high",
                "target_user": target,
                "provisioned_by": state.get("created_by"),
                "creation_time": state.get("creation_time"),
                "provisioning_events": state.get("provisioning_events", [])[:50],
                "policy_arns": sorted(state.get("policy_arns", set())),
                "provisioning_source_ips": sorted(state.get("source_ips", set())),
                "later_event_count": len(target_events),
                "later_event_names": sorted({row.get("event_name") for row in target_events}),
                "later_source_ips": sorted({str(row.get("source_ip") or "") for row in target_events}),
                "bulk_access_groups": target_bulk,
                "first_later_event": min((str(row.get("event_time") or "") for row in target_events), default=""),
                "last_later_event": max((str(row.get("event_time") or "") for row in target_events), default=""),
                "answer_candidate": target,
                "manual_next_step": "This is cross-event correlation: an identity was provisioned and later used. Validate whether the provisioning actor and target are expected service accounts, then inspect exact policy scope, first-use timing, object paths and network egress. Treat it as a strong incident lead rather than standalone attribution.",
            })

    root_events = [row for row in events if row.get("identity_type") == "Root"]
    if root_events:
        findings.append({
            "kind": "cloudtrail_root_account_activity",
            "severity": "high",
            "event_count": len(root_events),
            "event_names": sorted({row.get("event_name") for row in root_events}),
            "source_ips": sorted({str(row.get("source_ip") or "") for row in root_events}),
            "first_seen": min(str(row.get("event_time") or "") for row in root_events),
            "last_seen": max(str(row.get("event_time") or "") for row in root_events),
            "evidence_event_ids": [row.get("event_id") for row in root_events[:50]],
            "manual_next_step": "Root control-plane activity is high risk but may be account setup or break-glass use. Validate MFA field, expected change windows and exact API actions before escalation.",
        })

    for row in events:
        if row.get("event_name") in PUBLIC_EXPOSURE_EVENTS and public_cidr_present(row.get("request_parameters")):
            findings.append({
                "kind": "cloudtrail_public_exposure_change",
                "severity": "high",
                "principal": row.get("principal"),
                "event_name": row.get("event_name"),
                "event_time": row.get("event_time"),
                "source_ip": row.get("source_ip"),
                "request_parameters": row.get("request_parameters"),
                "evidence_event_id": row.get("event_id"),
                "manual_next_step": "Public CIDR/resource exposure evidence is extracted from request parameters. Validate effective policy after later denies/updates; do not infer internet accessibility without network reachability evidence.",
            })

    login_failures = [row for row in events if row.get("event_name") == "ConsoleLogin" and row.get("error_code")]
    if len(login_failures) >= 3:
        grouped = defaultdict(list)
        for row in login_failures:
            grouped[(row.get("principal"), row.get("source_ip"))].append(row)
        for (principal, source_ip), items in grouped.items():
            if len(items) >= 3:
                findings.append({
                    "kind": "cloudtrail_console_login_failure_burst",
                    "severity": "medium",
                    "principal": principal,
                    "source_ip": source_ip,
                    "failure_count": len(items),
                    "first_seen": min(str(row.get("event_time") or "") for row in items),
                    "last_seen": max(str(row.get("event_time") or "") for row in items),
                    "manual_next_step": "Console failure bursts are behavioral evidence, not proof of password guessing. Correlate MFA, success-after-failure timing, user-agent and account-lockout/support context.",
                })
    return findings


def write_cloudtrail_handoff(rows: list[dict[str, Any]], output_dir: Path, evidence_root: str) -> dict[str, Any]:
    events = [row for row in rows if row.get("kind") == "cloudtrail_event"]
    findings = [row for row in rows if str(row.get("kind", "")).startswith("cloudtrail_") and row.get("kind") != "cloudtrail_event"]
    payload = {
        "evidence_root": evidence_root,
        "cloudtrail_events": len(events),
        "cloudtrail_finding_rows": len(findings),
        "critical_findings": sum(1 for row in findings if row.get("severity") == "critical"),
        "rows_file": str(output_dir / "cloudtrail_events.jsonl"),
        "manual_notes": [
            "Rows preserve source gzip/json path, file SHA256, event index/line and canonical raw-record SHA256. Open the original file for full request/response context; normalized output redacts obvious secrets.",
            "CloudTrail records control/data-plane API calls, not packet-level proof of bytes leaving AWS. Exfiltration conclusions require object sensitivity, byte counts, network egress or recipient evidence.",
            "Access key identifiers are fingerprinted/prefixed rather than fully repeated in behavior rows when possible; original evidence remains in source logs.",
        ],
    }
    (output_dir / "cloudtrail_analyst_handoff.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = [
        "# CloudTrail analyst handoff",
        "",
        f"- normalized events: `{len(events)}`; finding/correlation rows: `{len(findings)}`",
        f"- rows: `{payload['rows_file']}`",
        "",
        "## Highest-priority pivots",
    ]
    priority = [row for row in findings if row.get("severity") in {"critical", "high"}][:30]
    for row in priority:
        lines.append(f"- `{row.get('kind')}` severity `{row.get('severity')}` principal/target `{row.get('principal') or row.get('target_user') or ''}` candidate `{row.get('answer_candidate', '')}`")
    lines.extend(["", "## Caveats", *[f"- {note}" for note in payload["manual_notes"]]])
    (output_dir / "cloudtrail_analyst_handoff.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return payload
