from __future__ import annotations

import base64
import json
import re
from pathlib import Path
from typing import Any

HIGH_RISK_OPERATIONS = {
    "microsoft.compute/virtualmachines/runcommand/action": ("azure_vm_run_command", "high"),
    "microsoft.authorization/roleassignments/write": ("azure_role_assignment_written", "critical"),
    "microsoft.storage/storageaccounts/listkeys/action": ("azure_storage_key_list", "critical"),
    "microsoft.keyvault/vaults/secrets/getsecret": ("azure_keyvault_secret_access", "critical"),
    "microsoft.keyvault/vaults/write": ("azure_keyvault_configuration_change", "high"),
    "microsoft.network/networksecuritygroups/securityrules/write": ("azure_network_security_rule_change", "high"),
    "microsoft.network/azurefirewalls/write": ("azure_firewall_configuration_change", "high"),
}
BASE64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{16,80}={0,2})(?![A-Za-z0-9+/=])")


def value_of(value: Any) -> str:
    if isinstance(value, dict):
        return str(value.get("value") or value.get("localizedValue") or "")
    return str(value or "")


def maybe_json(value: Any) -> Any:
    if not isinstance(value, str):
        return value
    try:
        return json.loads(value)
    except Exception:
        return value


def parse_azure_activity_records(path: Path, max_bytes: int = 256 * 1024 * 1024) -> tuple[list[tuple[dict[str, Any], int]], str]:
    try:
        text = path.read_text(encoding="utf-8-sig", errors="replace")[:max_bytes]
    except Exception:
        return [], "unreadable"
    try:
        obj = json.loads(text)
    except Exception:
        return [], "unsupported"
    records = []
    detected = ""
    if isinstance(obj, list) and any(isinstance(item, dict) and (item.get("operationName") or item.get("OperationNameValue")) for item in obj):
        records = obj
        detected = "log-analytics-azureactivity" if any("OperationNameValue" in item for item in obj if isinstance(item, dict)) else "azure-activity-log-json"
    elif isinstance(obj, dict) and isinstance(obj.get("events"), list):
        records = obj["events"]
        detected = "ctf-azure-activity-events"
    elif isinstance(obj, dict) and isinstance(obj.get("records"), list):
        records = obj["records"]
        detected = "diagnostic-settings-records"
    return [(item, index) for index, item in enumerate(records) if isinstance(item, dict)], detected


def normalize_activity_record(record: dict[str, Any]) -> dict[str, Any]:
    props = record.get("properties")
    if isinstance(props, dict) and any(key in props for key in ("operationName", "OperationNameValue", "eventTimestamp")):
        merged = dict(props)
        merged.setdefault("correlationId", record.get("correlationId", record.get("CorrelationId", "")))
        merged.setdefault("resourceId", record.get("resourceId", record.get("ResourceId", "")))
        record = merged
    if record.get("OperationNameValue"):
        operation = str(record.get("OperationNameValue"))
    elif isinstance(record.get("operationName"), dict):
        operation = value_of(record.get("operationName"))
    else:
        operation = str(record.get("operationName") or record.get("OperationName") or "")
    authorization = maybe_json(record.get("authorization") or record.get("Authorization"))
    scope = ""
    action = ""
    if isinstance(authorization, dict):
        action = str(authorization.get("action") or "")
        scope = str(authorization.get("scope") or "")
    if not operation:
        operation = action or str(record.get("operationName", {}).get("value", "") if isinstance(record.get("operationName"), dict) else "")
    claims = record.get("claims") if isinstance(record.get("claims"), dict) else {}
    caller_ip = str(record.get("callerIpAddress") or record.get("CallerIpAddress") or claims.get("ipaddr") or "")
    status = str(record.get("status") or value_of(record.get("status")) or record.get("ActivityStatus") or record.get("ActivityStatusValue") or "")
    if isinstance(record.get("status"), dict):
        status = value_of(record.get("status"))
    resource_id = str(record.get("resourceId") or record.get("ResourceId") or scope)
    return {
        "timestamp": str(record.get("eventTimestamp") or record.get("TimeGenerated") or record.get("time") or ""),
        "operation": operation,
        "action": action,
        "caller": str(record.get("caller") or record.get("Caller") or record.get("identity.claims.http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn") or ""),
        "caller_ip": caller_ip,
        "status": status,
        "level": str(record.get("level") or record.get("Level") or ""),
        "category": str(value_of(record.get("category")) or record.get("Category") or record.get("CategoryValue") or ""),
        "resource_id": resource_id,
        "resource_group": str(record.get("resourceGroupName") or record.get("ResourceGroup") or ""),
        "resource_type": str(value_of(record.get("resourceType")) or record.get("ResourceType") or ""),
        "resource_provider": str(value_of(record.get("resourceProviderName")) or record.get("ResourceProvider") or record.get("ResourceProviderValue") or ""),
        "subscription_id": str(record.get("subscriptionId") or record.get("SubscriptionId") or ""),
        "tenant_id": str(record.get("tenantId") or record.get("TenantId") or ""),
        "correlation_id": str(record.get("correlationId") or record.get("CorrelationId") or ""),
        "operation_id": str(record.get("operationId") or record.get("OperationId") or ""),
        "raw_record": record,
    }


def looks_like_azure_activity_file(path: Path) -> bool:
    if not path.is_file() or path.suffix.lower() not in {".json", ".jsonl", ".ndjson"} or path.stat().st_size > 256 * 1024 * 1024:
        return False
    records, detected = parse_azure_activity_records(path, max_bytes=1024 * 1024)
    return bool(records and detected)


def extract_base64_decodes(text: str, limit: int = 20) -> list[str]:
    decoded = []
    for token in BASE64_TOKEN_RE.findall(text):
        try:
            value = base64.b64decode(token, validate=True).decode("utf-8", "strict")
        except Exception:
            continue
        if value.isprintable() and value not in decoded:
            decoded.append(value)
        if len(decoded) >= limit:
            break
    return decoded


def analyze_azure_activity_file(path: Path, root: Path) -> list[dict[str, Any]]:
    records, detected = parse_azure_activity_records(path)
    rows: list[dict[str, Any]] = []
    normalized_events: list[dict[str, Any]] = []
    try:
        relative = str(path.relative_to(root))
    except ValueError:
        relative = path.name
    for record, record_index in records:
        normalized = normalize_activity_record(record)
        normalized["record_index"] = record_index
        serialized = json.dumps(record, ensure_ascii=False, default=str)
        decoded = extract_base64_decodes(serialized)
        operation_key = normalized["operation"].strip().lower()
        kind, severity = HIGH_RISK_OPERATIONS.get(operation_key, ("azure_activity_event", "info"))
        if kind == "azure_activity_event":
            if "run command" in operation_key and "virtual machine" in operation_key:
                kind, severity = HIGH_RISK_OPERATIONS["microsoft.compute/virtualmachines/runcommand/action"]
            elif operation_key in {"endrequest", "end request"} and "runc" not in operation_key:
                pass
        if operation_key in {"add user", "add member to role", "list keys", "sign-in activity"}:
            severity = "high" if operation_key != "list keys" else "critical"
            kind = {
                "add user": "azure_user_creation",
                "add member to role": "azure_privileged_role_assignment_lead",
                "list keys": "azure_storage_key_list",
                "sign-in activity": "azure_signin_activity",
            }.get(operation_key, "azure_activity_event")
        row = {
            "kind": kind,
            "severity": severity,
            "source_file": str(path),
            "relative_path": relative,
            "source_format": detected,
            **normalized,
            "base64_decodes": decoded,
            "answer_candidate": normalized["caller"] if severity in {"high", "critical"} else "",
            "manual_next_step": "Azure Activity Log rows prove control-plane telemetry, not attacker intent. Pivot on caller, correlation/operation id, exact resource scope and adjacent records; verify role assignment targets and storage/key-vault access in downstream data-plane evidence.",
        }
        if severity in {"high", "critical"} or decoded:
            row["manual_next_step"] += " Base64-decoded display/metadata strings are only decoding leads; validate charset and context before treating them as answers."
        rows.append(row)
        normalized_events.append(row)
    # Privilege persistence chain: user creation + role assignment followed by key/secret access.
    user_creations = [row for row in normalized_events if row.get("kind") == "azure_user_creation"]
    role_assignments = [row for row in normalized_events if row.get("kind") in {"azure_privileged_role_assignment_lead", "azure_role_assignment_written"}]
    access_events = [row for row in normalized_events if row.get("kind") in {"azure_storage_key_list", "azure_keyvault_secret_access"}]
    for creation in user_creations[:20]:
        serialized_users = json.dumps(creation.get("raw_record") or {}, ensure_ascii=False)
        users = set(re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", serialized_users))
        related_access = []
        for access in access_events:
            if access.get("caller") in users or any(user in json.dumps(access.get("raw_record") or {}, ensure_ascii=False) for user in users):
                related_access.append(access)
        if role_assignments and (related_access or access_events):
            rows.append({
                "kind": "azure_privilege_persistence_chain",
                "severity": "critical",
                "timestamp": creation.get("timestamp"),
                "caller": creation.get("caller"),
                "created_principals": sorted(users),
                "role_assignment_indexes": [row.get("record_index") for row in role_assignments[:20]],
                "access_indexes": [row.get("record_index") for row in (related_access or access_events)[:20]],
                "source_file": str(path),
                "relative_path": relative,
                "answer_candidate": ",".join(sorted(users)),
                "manual_next_step": "Persistence-chain correlation is a strong investigative lead, not proof. Verify the exact created principal, target role, assignment scope and subsequent key/secret access rows in timestamp order.",
            })
    return rows


def scan_azure_activity_files(root: Path, output_dir: Path, max_files: int = 100) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    files = [root] if root.is_file() else sorted(path for pattern in ("*.json", "*.jsonl", "*.ndjson") for path in root.rglob(pattern))
    count = 0
    for path in files:
        if count >= max_files:
            break
        if looks_like_azure_activity_file(path):
            rows.extend(analyze_azure_activity_file(path, root if root.is_dir() else root.parent))
            count += 1
    return rows
