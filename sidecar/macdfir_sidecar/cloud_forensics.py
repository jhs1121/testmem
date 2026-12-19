from __future__ import annotations

import csv
import hashlib
import io
import json
import tarfile
import re
import ipaddress
from email.utils import parsedate_to_datetime
import shutil
from pathlib import Path
from typing import Any

from .db import connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job

SENSITIVE_KEY_TOKENS = ("backup", "internal", "private", "secret", "credential", "config", ".env", "snapshot", "dump", "flag", "key")


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")


def aws_wildcard_match(pattern: str, value: str) -> bool:
    regex = "^" + re.escape(pattern).replace(r"\*", ".*").replace(r"\?", ".") + "$"
    return bool(re.match(regex, value))


def principal_is_public(principal: Any) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, dict):
        values = principal.get("AWS") or principal.get("Service") or []
        if isinstance(values, str):
            values = [values]
        return "*" in values
    return False


def action_matches(action: Any, wanted: str) -> bool:
    actions = action if isinstance(action, list) else [action]
    wanted_service, _, wanted_name = wanted.partition(":")
    for item in actions:
        text = str(item)
        service, _, name = text.partition(":")
        if service not in {"*", wanted_service}:
            continue
        if aws_wildcard_match(name, wanted_name):
            return True
    return False


def resource_patterns(resource: Any) -> list[str]:
    if isinstance(resource, list):
        return [str(item) for item in resource]
    return [str(resource)] if resource else []


def object_key_from_resource(resource: str) -> tuple[str, str] | None:
    match = re.match(r"arn:aws:s3:::([^/]+)/(.*)$", resource)
    if not match:
        return None
    return match.group(1), match.group(2)


def statement_rows(policy: dict[str, Any], source_file: str) -> list[dict[str, Any]]:
    rows = []
    statements = policy.get("Statement") or []
    if isinstance(statements, dict):
        statements = [statements]
    for index, statement in enumerate(statements):
        if not isinstance(statement, dict):
            continue
        rows.append({
            "kind": "cloud_s3_policy_statement",
            "source_file": source_file,
            "statement_index": index,
            "sid": statement.get("Sid") or "",
            "effect": statement.get("Effect") or "",
            "public_principal": principal_is_public(statement.get("Principal")),
            "actions": statement.get("Action"),
            "resources": statement.get("Resource"),
            "conditional": bool(statement.get("Condition")),
            "manual_next_step": "Evaluate AWS wildcard semantics exactly: a wildcard is a prefix match, not directory-aware. Conditional deny statements require validating the condition rather than treating them as blanket denies.",
        })
    return rows


def analyze_s3_policy_objects(policy: dict[str, Any], index: dict[str, Any], policy_file: str, index_file: str, root: Path | None = None, output_dir: Path | None = None) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    bucket = str(index.get("Name") or "")
    contents = index.get("Contents") or []
    statements = policy.get("Statement") or []
    if isinstance(statements, dict):
        statements = [statements]
    allows = []
    denies = []
    for statement_index, statement in enumerate(statements):
        if not isinstance(statement, dict) or not principal_is_public(statement.get("Principal")):
            continue
        item = {"statement_index": statement_index, "sid": statement.get("Sid") or "", "resources": resource_patterns(statement.get("Resource")), "conditional": bool(statement.get("Condition")), "condition": statement.get("Condition")}
        if not action_matches(statement.get("Action"), "s3:GetObject"):
            continue
        if str(statement.get("Effect")) == "Allow":
            allows.append(item)
        elif str(statement.get("Effect")) == "Deny":
            denies.append(item)
    for object_index, obj in enumerate(contents):
        if not isinstance(obj, dict):
            continue
        key = str(obj.get("Key") or "")
        matching_allow = []
        matching_deny = []
        for entry in allows:
            for resource in entry["resources"]:
                parsed = object_key_from_resource(resource)
                if parsed and (not bucket or parsed[0] == bucket) and aws_wildcard_match(parsed[1], key):
                    matching_allow.append({"sid": entry["sid"], "resource": resource, "statement_index": entry["statement_index"]})
        for entry in denies:
            if entry["conditional"]:
                continue
            for resource in entry["resources"]:
                parsed = object_key_from_resource(resource)
                if parsed and (not bucket or parsed[0] == bucket) and aws_wildcard_match(parsed[1], key):
                    matching_deny.append({"sid": entry["sid"], "resource": resource, "statement_index": entry["statement_index"]})
        exposed = bool(matching_allow) and not bool(matching_deny)
        segments = key.split("/")
        intended_public = len(segments) >= 2 and segments[-2] == "public" or key.startswith("public/")
        prefix_collision = exposed and not intended_public and any("/public*" in item["resource"] or "public*" in item["resource"].rsplit("/", 1)[-1] for item in matching_allow)
        sensitive_tokens = [token for token in SENSITIVE_KEY_TOKENS if token in key.lower()]
        local_path = ""
        local_sha256 = ""
        exported_path = ""
        if root is not None:
            candidates = [root / "objects" / key, root / key]
            for candidate in candidates:
                try:
                    if candidate.is_file() and candidate.resolve().is_relative_to(root.resolve()):
                        local_path = str(candidate)
                        data = candidate.read_bytes()
                        local_sha256 = hashlib.sha256(data).hexdigest()
                        if output_dir is not None and exposed:
                            safe_key = re.sub(r"[^A-Za-z0-9._/-]", "_", key).strip("/") or "object"
                            destination = output_dir / "exported_objects" / safe_key
                            destination.parent.mkdir(parents=True, exist_ok=True)
                            shutil.copy2(candidate, destination)
                            exported_path = str(destination)
                        break
                except (OSError, ValueError):
                    continue
        rows.append({
            "kind": "cloud_s3_object_exposure",
            "severity": "critical" if exposed and sensitive_tokens else "high" if exposed and not intended_public else "info",
            "bucket": bucket,
            "object_index": object_index,
            "key": key,
            "size": obj.get("Size"),
            "last_modified": obj.get("LastModified") or obj.get("last_modified") or "",
            "etag": str(obj.get("ETag") or "").strip('"'),
            "anonymous_read": exposed,
            "intended_public_path": intended_public,
            "prefix_collision": prefix_collision,
            "sensitive_tokens": sensitive_tokens,
            "matching_allow": matching_allow,
            "matching_unconditional_deny": matching_deny,
            "local_object_path": local_path,
            "local_object_sha256": local_sha256,
            "exported_object_path": exported_path,
            "source_policy": policy_file,
            "source_index": index_file,
            "answer_candidate": key if exposed and (prefix_collision or sensitive_tokens) else "",
            "manual_next_step": "Anonymous readability is derived statically from public Allow statements and unconditional Deny overlap. Fetch only the exact object key in an authorized workflow; keys outside public/ but matched by public* are prime prefix-collision candidates.",
        })
    return rows




def analyze_s3_object_versions(path: Path, root: Path, output_dir: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return rows
    versions = data.get("Versions") or []
    delete_markers = data.get("DeleteMarkers") or []
    if not isinstance(versions, list):
        return rows
    relative = str(path.relative_to(root)) if str(path).startswith(str(root)) else path.name
    by_key: dict[str, list[dict[str, Any]]] = {}
    for item in versions:
        if isinstance(item, dict) and item.get("Key"):
            by_key.setdefault(str(item.get("Key")), []).append(item)
    for key, items in by_key.items():
        items.sort(key=lambda item: str(item.get("LastModified") or ""))
        for position, item in enumerate(items):
            is_latest = bool(item.get("IsLatest"))
            sensitive_tokens = [token for token in SENSITIVE_KEY_TOKENS if token in key.lower()]
            local_candidates = [
                root / "versions" / key / str(item.get("VersionId") or ""),
                root / "object-versions" / key / str(item.get("VersionId") or ""),
                root / str(item.get("VersionId") or ""),
            ]
            local_path = ""
            local_sha256 = ""
            exported_path = ""
            for candidate in local_candidates:
                try:
                    if candidate.is_file():
                        blob = candidate.read_bytes()
                        local_path = str(candidate)
                        local_sha256 = hashlib.sha256(blob).hexdigest()
                        if not is_latest:
                            safe_key = re.sub(r"[^A-Za-z0-9._/-]", "_", key).strip("/") or "object"
                            destination = output_dir / "exported_object_versions" / safe_key / str(item.get("VersionId") or "version")
                            destination.parent.mkdir(parents=True, exist_ok=True)
                            shutil.copy2(candidate, destination)
                            exported_path = str(destination)
                        break
                except OSError:
                    continue
            rows.append({
                "kind": "cloud_s3_object_version",
                "severity": "high" if not is_latest and (sensitive_tokens or "notes" in key.lower() or "helper" in key.lower()) else "medium" if not is_latest else "info",
                "source_file": relative,
                "key": key,
                "version_id": item.get("VersionId") or "",
                "is_latest": is_latest,
                "version_position": position,
                "version_count_for_key": len(items),
                "last_modified": item.get("LastModified") or "",
                "size": item.get("Size"),
                "etag": str(item.get("ETag") or "").strip('\"'),
                "sensitive_tokens": sensitive_tokens,
                "local_version_path": local_path,
                "local_version_sha256": local_sha256,
                "exported_version_path": exported_path,
                "manual_next_step": "Non-latest object versions are high-value anti-forensics/cloud history leads. Compare content with the latest object locally or fetch by exact VersionId only in an authorized cloud workflow; do not assume deletion means unrecoverable.",
            })
    for marker in delete_markers:
        if isinstance(marker, dict) and marker.get("Key"):
            rows.append({
                "kind": "cloud_s3_delete_marker",
                "severity": "medium",
                "source_file": relative,
                "key": marker.get("Key"),
                "version_id": marker.get("VersionId") or "",
                "is_latest": bool(marker.get("IsLatest")),
                "last_modified": marker.get("LastModified") or "",
                "manual_next_step": "Delete markers hide current objects while prior versions may remain. Enumerate Versions for the same key before concluding data is gone.",
            })
    return rows

# ----- GCP Cloud Audit / IAM / Artifact Registry forensic extraction -----

def nested_value(row: dict[str, Any], path: str, default: Any = "") -> Any:
    current: Any = row
    for part in path.split("."):
        if isinstance(current, dict):
            current = current.get(part, default)
        else:
            return default
    return current


def flattened_gcp_value(row: dict[str, Any], path: str, default: Any = "") -> Any:
    if path in row:
        return row.get(path, default)
    value = nested_value(row, path, default)
    if value != default:
        return value
    # CSV exports often preserve protoPayload as JSON text or flatten only below it.
    proto = row.get("protoPayload") or row.get("protopayload")
    if isinstance(proto, str) and proto.strip().startswith("{"):
        try:
            parsed = json.loads(proto)
            prefix = "protoPayload."
            if path.startswith(prefix):
                return nested_value(parsed, path[len(prefix):], default)
        except Exception:
            pass
    elif isinstance(proto, dict):
        prefix = "protoPayload."
        if path.startswith(prefix):
            return nested_value(proto, path[len(prefix):], default)
    return default


def parse_jsonish_scalar(value: Any) -> Any:
    if not isinstance(value, str):
        return value
    text = value.strip()
    if not text or text[0] not in "[{":
        return value
    try:
        return json.loads(text)
    except Exception:
        return value


def iter_gcp_audit_rows(path: Path, max_rows: int = 50000) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        if path.suffix.lower() == ".csv":
            with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as handle:
                for row in csv.DictReader(handle):
                    rows.append(dict(row))
                    if len(rows) >= max_rows:
                        break
        elif path.suffix.lower() in {".jsonl", ".ndjson"}:
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    if line.strip():
                        try:
                            rows.append(json.loads(line))
                        except json.JSONDecodeError:
                            pass
                    if len(rows) >= max_rows:
                        break
        elif path.suffix.lower() == ".json":
            parsed = json.loads(path.read_text(encoding="utf-8", errors="replace"))
            if isinstance(parsed, list):
                rows.extend(item for item in parsed[:max_rows] if isinstance(item, dict))
            elif isinstance(parsed, dict):
                for key in ("entries", "logEntries", "rows"):
                    if isinstance(parsed.get(key), list):
                        rows.extend(item for item in parsed[key][:max_rows] if isinstance(item, dict))
                        break
                else:
                    rows.append(parsed)
    except Exception:
        return []
    return rows


def service_account_from_resource(value: str) -> str:
    match = re.search(r"serviceAccounts/([^/\s]+)", value or "")
    if match:
        return match.group(1)
    match = re.search(r"projects/-/serviceAccounts/([^/\s]+)", value or "")
    return match.group(1) if match else ""


def delegation_chain(auth_info: Any) -> list[str]:
    if isinstance(auth_info, str):
        auth_info = parse_jsonish_scalar(auth_info)
    if not isinstance(auth_info, dict):
        return []
    info = auth_info.get("serviceAccountDelegationInfo") or auth_info.get("serviceaccountdelegationinfo") or []
    if isinstance(info, str):
        info = parse_jsonish_scalar(info)
    chain: list[str] = []
    for item in info if isinstance(info, list) else []:
        if not isinstance(item, dict):
            continue
        first = item.get("firstPartyPrincipal") or item.get("firstpartyprincipal") or {}
        third = item.get("thirdPartyPrincipal") or item.get("thirdpartyprincipal") or {}
        email = ""
        if isinstance(first, dict):
            email = str(first.get("principalEmail") or first.get("principalemail") or "")
        if not email and isinstance(third, dict):
            email = str(third.get("principalEmail") or third.get("principalemail") or "")
        if email and email not in chain:
            chain.append(email)
    return chain


def analyze_gcp_audit_file(path: Path, root: Path) -> list[dict[str, Any]]:
    relative = str(path.relative_to(root)) if str(path).startswith(str(root)) else path.name
    rows: list[dict[str, Any]] = []
    for index, event in enumerate(iter_gcp_audit_rows(path)):
        method = str(flattened_gcp_value(event, "protoPayload.methodName") or flattened_gcp_value(event, "methodName") or "")
        if not method:
            continue
        timestamp = str(event.get("timestamp") or flattened_gcp_value(event, "timestamp") or flattened_gcp_value(event, "protoPayload.requestMetadata.requestAttributes.time") or "")
        auth_raw = flattened_gcp_value(event, "protoPayload.authenticationInfo") or flattened_gcp_value(event, "authenticationInfo") or {}
        auth = parse_jsonish_scalar(auth_raw)
        principal = str(flattened_gcp_value(event, "protoPayload.authenticationInfo.principalEmail") or (auth.get("principalEmail") if isinstance(auth, dict) else "") or "")
        metadata_raw = flattened_gcp_value(event, "protoPayload.requestMetadata") or flattened_gcp_value(event, "requestMetadata") or {}
        metadata = parse_jsonish_scalar(metadata_raw)
        caller_ip = str(flattened_gcp_value(event, "protoPayload.requestMetadata.callerIp") or (metadata.get("callerIp") if isinstance(metadata, dict) else "") or "")
        user_agent = str(flattened_gcp_value(event, "protoPayload.requestMetadata.callerSuppliedUserAgent") or (metadata.get("callerSuppliedUserAgent") if isinstance(metadata, dict) else "") or "")
        resource_name = str(flattened_gcp_value(event, "protoPayload.resourceName") or flattened_gcp_value(event, "resourceName") or "")
        request_raw = flattened_gcp_value(event, "protoPayload.request") or flattened_gcp_value(event, "request") or {}
        request = parse_jsonish_scalar(request_raw)
        response_raw = flattened_gcp_value(event, "protoPayload.response") or flattened_gcp_value(event, "response") or {}
        response = parse_jsonish_scalar(response_raw)
        chain = delegation_chain({"serviceAccountDelegationInfo": flattened_gcp_value(event, "protoPayload.authenticationInfo.serviceAccountDelegationInfo") or (auth.get("serviceAccountDelegationInfo") if isinstance(auth, dict) else [])})
        base = {
            "timestamp": timestamp,
            "source_file": relative,
            "event_index": index,
            "method_name": method,
            "principal_email": principal,
            "caller_ip": caller_ip,
            "user_agent": user_agent,
            "resource_name": resource_name,
            "delegation_chain": chain,
        }
        severity = "info"
        kind = "gcp_audit_event"
        manual = "Normalized Cloud Audit event. Pivot on method, principal, resource and caller IP."
        answer = ""
        lower_method = method.lower()
        if "generateaccesstoken" in lower_method or "generateidtoken" in lower_method:
            kind = "gcp_service_account_impersonation"
            severity = "high"
            target = service_account_from_resource(str(request.get("name") if isinstance(request, dict) else "") or resource_name)
            base["target_service_account"] = target
            base["oauth_scope"] = request.get("scope", "") if isinstance(request, dict) else ""
            answer = target
            manual = "GenerateAccessToken/IDToken shows one service-account identity minting credentials for another. Sort hops by timestamp/caller IP and compare principal versus target; this is delegation evidence, not proof of malicious intent by itself."
        elif "setiampolicy" in lower_method:
            kind = "gcp_iam_policy_write"
            severity = "critical" if "/serviceaccounts/" in resource_name.lower() or "/serviceaccounts/" in str(request.get("resource", "")).lower() else "high"
            policy = request.get("policy") if isinstance(request, dict) else {}
            if isinstance(policy, str):
                policy = parse_jsonish_scalar(policy)
            bindings = policy.get("bindings") if isinstance(policy, dict) else []
            base["binding_count"] = len(bindings) if isinstance(bindings, list) else 0
            base["resource_scope"] = "service_account_resource" if severity == "critical" else "project_or_other"
            answer = resource_name or str(request.get("resource", "") if isinstance(request, dict) else "")
            manual = "IAM policy write. Service-account-resource bindings can persist invisibly to project-level IAM reviews; compare members/roles with iam_exports snapshots and cleanup events."
        elif "createserviceaccountkey" in lower_method:
            kind = "gcp_service_account_key_created"
            severity = "critical"
            response_name = str(response.get("name") if isinstance(response, dict) else "")
            base["key_id"] = response_name.rsplit("/keys/", 1)[-1] if "/keys/" in response_name else response_name.rsplit("/", 1)[-1]
            answer = base["key_id"]
            manual = "Service-account key creation is durable credential material. Correlate key id with later GenerateAccessToken/SetIamPolicy events and revoke/rotate through incident response rather than assuming use."
        elif "storage.objects.delete" in lower_method:
            kind = "gcp_storage_object_delete"
            severity = "high"
            answer = resource_name
            manual = "Object deletion during cleanup. Correlate same caller IP/user agent with IAM writes and secret destruction; object deletion alone is not attribution."
        elif "destroysecretversion" in lower_method:
            kind = "gcp_secret_version_destroyed"
            severity = "critical"
            answer = resource_name
            manual = "Secret version destruction. Correlate exact timestamp/caller IP with storage object deletion and policy writes to reconstruct cleanup."
        elif "storage.buckets.update" in lower_method:
            kind = "gcp_storage_bucket_update"
            severity = "high"
            answer = resource_name.rsplit("/", 1)[-1]
            manual = "Bucket update. Inspect whether IAM/allUsers exposure changed and correlate nearby storage.objects.create events in the same event window."
        elif "storage.objects.create" in lower_method:
            kind = "gcp_storage_object_create"
            severity = "medium"
            answer = resource_name.rsplit("/objects/", 1)[-1] if "/objects/" in resource_name else resource_name.rsplit("/", 1)[-1]
            manual = "Object creation. Correlate bucket exposure and object name with recovered archives or leaked credential material."
        rows.append({**base, "kind": kind, "severity": severity, "answer_candidate": answer, "manual_next_step": manual})
        if kind == "gcp_iam_policy_write":
            policy = request.get("policy") if isinstance(request, dict) else {}
            if isinstance(policy, str):
                policy = parse_jsonish_scalar(policy)
            for binding in (policy.get("bindings") if isinstance(policy, dict) else []) or []:
                if not isinstance(binding, dict):
                    continue
                for member in binding.get("members") or []:
                    rows.append({**base, "kind": "gcp_iam_policy_binding_written", "severity": severity, "member": str(member), "role": str(binding.get("role") or ""), "canonical_binding": f"{member}:{binding.get('role') or ''}", "answer_candidate": f"{member}:{binding.get('role') or ''}", "manual_next_step": "Canonical member:role binding written in this policy operation. Verify final iam_exports snapshot because malicious bindings may be transient or cleaned up."})
    return rows


def analyze_gcp_iam_exports(path: Path, root: Path) -> list[dict[str, Any]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return []
    relative = str(path.relative_to(root)) if str(path).startswith(str(root)) else path.name
    rows: list[dict[str, Any]] = []

    def emit(scope: str, resource: str, binding: dict[str, Any]) -> None:
        role = str(binding.get("role") or "")
        for member in binding.get("members") or []:
            member_text = str(member)
            high_risk = role in {"roles/iam.serviceAccountTokenCreator", "roles/iam.securityAdmin", "roles/resourcemanager.projectIamAdmin", "roles/owner", "roles/editor"}
            rows.append({
                "kind": "gcp_iam_snapshot_binding",
                "severity": "critical" if high_risk and scope == "service_account_resource" else "high" if high_risk else "medium",
                "source_file": relative,
                "scope": scope,
                "resource": resource,
                "member": member_text,
                "role": role,
                "canonical_binding": f"{member_text}:{role}",
                "answer_candidate": member_text if high_risk else "",
                "manual_next_step": "Final IAM snapshot binding. Service-account resource TokenCreator bindings can survive cleanup while missing from project IAM; validate against SetIAMPolicy audit rows before calling it a surviving backdoor.",
            })
    project = data.get("project") if isinstance(data, dict) else {}
    if isinstance(project, dict):
        for binding in project.get("bindings") or []:
            if isinstance(binding, dict):
                emit("project", str(project.get("name") or project.get("projectId") or "project"), binding)
    if isinstance(data, dict) and isinstance(data.get("bindings"), list):
        for binding in data["bindings"]:
            if isinstance(binding, dict):
                emit("project", str(data.get("projectId") or data.get("name") or "project"), binding)
    accounts = data.get("service_accounts") if isinstance(data, dict) else []
    if isinstance(accounts, dict):
        iterable = []
        for email, value in accounts.items():
            if isinstance(value, dict):
                value = dict(value)
                value.setdefault("email", email)
                iterable.append(value)
    else:
        iterable = accounts if isinstance(accounts, list) else []
    for account in iterable:
        if not isinstance(account, dict):
            continue
        email = str(account.get("email") or account.get("name") or "")
        policy = account.get("policy") or account.get("iam_policy") or account
        bindings = policy.get("bindings") if isinstance(policy, dict) else []
        for binding in bindings or []:
            if isinstance(binding, dict):
                emit("service_account_resource", email, binding)
    return rows


def analyze_artifact_registry_inventory(path: Path, root: Path) -> list[dict[str, Any]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return []
    if isinstance(data, dict):
        entries = data.get("entries") or data.get("images") or data.get("artifacts") or [data]
    else:
        entries = data
    if not isinstance(entries, list):
        return []
    relative = str(path.relative_to(root)) if str(path).startswith(str(root)) else path.name
    rows: list[dict[str, Any]] = []
    grouped: dict[str, list[dict[str, Any]]] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        metadata = entry.get("metadata") if isinstance(entry.get("metadata"), dict) else entry
        name = str(metadata.get("name") or entry.get("name") or "")
        package = str(entry.get("package") or metadata.get("package") or name.rsplit("/packages/", 1)[-1].split("/")[0])
        image = package.rsplit("/", 1)[-1]
        tags = entry.get("tags") or metadata.get("tags") or []
        create_time = str(entry.get("createTime") or metadata.get("createTime") or "")
        media_type = str(entry.get("mediaType") or metadata.get("mediaType") or "")
        repo = ""
        match = re.search(r"/repositories/([^/]+)", name)
        if match:
            repo = match.group(1)
        row = {"kind": "gcp_artifact_registry_entry", "severity": "info", "source_file": relative, "repository": repo, "package": package, "image": image, "tags": tags, "create_time": create_time, "media_type": media_type, "resource_name": name, "manual_next_step": "Artifact Registry inventory entry. Group by package and compare baseline versus attack-window createTime/tags before selecting suspicious image."}
        rows.append(row)
        if image:
            grouped.setdefault(image, []).append(row)
    for image, items in grouped.items():
        times = sorted({row["create_time"] for row in items if row.get("create_time")})
        if len(times) >= 2:
            latest = max(items, key=lambda row: str(row.get("create_time") or ""))
            rows.append({**latest, "kind": "gcp_artifact_registry_latest_push_lead", "severity": "high", "answer_candidate": image, "distinct_create_times": times, "manual_next_step": "Latest createTime differs from earlier inventory entries. Validate attack-window boundaries and inspect the referenced image tar/config rather than assuming latest is malicious."})
    return rows

OCI_MANIFEST_MEDIA_TYPES = {
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
}
OCI_INDEX_MEDIA_TYPES = {
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
}
OCI_INTERESTING_TOKENS = ("key", "token", "secret", "password", "credential", "config", ".env", "service", "flag", "state", "backup", "internal")
OCI_INTERESTING_SUFFIXES = (".json", ".txt", ".env", ".conf", ".config", ".yaml", ".yml", ".xml", ".ini", ".pem", ".key")


def oci_blob_name(digest: str) -> str:
    algorithm, _, value = str(digest).partition(":")
    return f"blobs/{algorithm}/{value}" if algorithm and value else str(digest)


def oci_interesting_path(path: str) -> bool:
    lowered = path.lower()
    return lowered.endswith(OCI_INTERESTING_SUFFIXES) or any(token in lowered for token in OCI_INTERESTING_TOKENS)


def normalize_layer_path(name: str) -> str:
    return str(name or "").lstrip("./").lstrip("/")


def export_oci_content(output_dir: Path, image_label: str, layer_index: int, layer_path: str, data: bytes) -> str:
    safe_image = re.sub(r"[^A-Za-z0-9_.-]+", "_", image_label)[:80]
    safe_path = re.sub(r"[^A-Za-z0-9_.-]+", "_", layer_path)[:140]
    export_dir = output_dir / "oci_layer_exports" / safe_image / f"layer_{layer_index:03d}"
    export_dir.mkdir(parents=True, exist_ok=True)
    target = export_dir / safe_path
    if not target.exists():
        target.write_bytes(data)
    return str(target)


def oci_descriptor_platform(descriptor: dict[str, Any]) -> str:
    platform = descriptor.get("platform") if isinstance(descriptor.get("platform"), dict) else {}
    os_name = str(platform.get("os") or "")
    arch = str(platform.get("architecture") or "")
    variant = str(platform.get("variant") or "")
    return "/".join(part for part in (os_name, arch, variant) if part)


def analyze_oci_layer_semantics(path: Path, relative: str, output_dir: Path, max_file_bytes: int = 1024 * 1024, max_export_bytes: int = 100 * 1024 * 1024) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        outer = tarfile.open(path, "r:*")
    except Exception:
        return rows
    with outer:
        names = set(outer.getnames())
        images: list[dict[str, Any]] = []

        def read_member(name: str) -> bytes | None:
            try:
                member = outer.extractfile(name)
                return member.read() if member else None
            except Exception:
                return None

        def blob_bytes(digest: str) -> bytes | None:
            data = read_member(oci_blob_name(digest))
            if data is not None and str(digest).startswith("sha256:") and "sha256:" + hashlib.sha256(data).hexdigest() != digest:
                return None
            return data

        def walk_index(data: bytes, digest: str) -> None:
            try:
                index = json.loads(data.decode("utf-8", "replace"))
            except Exception:
                return
            for descriptor in index.get("manifests") or []:
                if not isinstance(descriptor, dict):
                    continue
                child_digest = str(descriptor.get("digest") or "")
                media_type = str(descriptor.get("mediaType") or "")
                child = blob_bytes(child_digest)
                platform = oci_descriptor_platform(descriptor)
                if child is None:
                    rows.append({"kind": "oci_missing_blob", "severity": "medium", "source_file": relative, "parent_index_digest": digest, "digest": child_digest, "media_type": media_type, "manual_next_step": "OCI descriptor references a blob absent or digest-mismatched in this archive. Do not assume the missing content is empty; acquire the complete image export."})
                    continue
                if media_type in OCI_INDEX_MEDIA_TYPES or child.lstrip().startswith(b'{') and b'"manifests"' in child[:4096]:
                    walk_index(child, child_digest)
                    continue
                try:
                    manifest = json.loads(child.decode("utf-8", "replace"))
                except Exception:
                    continue
                layers = [str(layer.get("digest") or "") for layer in manifest.get("layers") or [] if isinstance(layer, dict)]
                images.append({"manifest_digest": child_digest, "config_digest": str(manifest.get("config", {}).get("digest") or "") if isinstance(manifest.get("config"), dict) else "", "platform": platform, "layers": layers, "media_type": media_type})

        index_data = read_member("index.json")
        if index_data:
            walk_index(index_data, "index.json")
        manifest_data = read_member("manifest.json")
        if manifest_data:
            try:
                entries = json.loads(manifest_data.decode("utf-8", "replace"))
            except Exception:
                entries = []
            if isinstance(entries, dict):
                entries = [entries]
            for entry_index, entry in enumerate(entries if isinstance(entries, list) else []):
                if isinstance(entry, dict) and entry.get("Layers"):
                    images.append({"manifest_digest": str(entry.get("Config") or f"docker-image-{entry_index}"), "config_digest": str(entry.get("Config") or ""), "platform": "", "layers": [str(layer) for layer in entry.get("Layers") or []], "repo_tags": entry.get("RepoTags") or [], "docker_archive": True})

        total_exported = 0
        for image_number, image in enumerate(images[:20]):
            label = image.get("manifest_digest") or f"image-{image_number}"
            rows.append({"kind": "oci_image_manifest", "source_file": relative, "image_number": image_number, "manifest_digest": image.get("manifest_digest", ""), "config_digest": image.get("config_digest", ""), "platform": image.get("platform", ""), "repo_tags": image.get("repo_tags", []), "layer_count": len(image.get("layers") or []), "manual_next_step": "Manifest digest/platform are preserved. Select the platform referenced by deployment evidence manually; a mutable tag or parent image index is not the same as the immutable image manifest digest."})
            state: dict[str, dict[str, Any]] = {}
            for layer_index, layer_ref in enumerate(image.get("layers") or []):
                if image.get("docker_archive"):
                    layer_data = read_member(layer_ref)
                    layer_digest = layer_ref
                else:
                    layer_data = blob_bytes(layer_ref)
                    layer_digest = layer_ref
                if layer_data is None:
                    rows.append({"kind": "oci_missing_layer", "severity": "medium", "source_file": relative, "manifest_digest": label, "layer_index": layer_index, "layer_digest": layer_digest, "manual_next_step": "Layer blob absent or digest mismatch. Historical evidence in this layer cannot be reconstructed from the supplied archive."})
                    continue
                try:
                    layer_archive = tarfile.open(fileobj=io.BytesIO(layer_data), mode="r:*")
                except Exception:
                    rows.append({"kind": "oci_layer_parse_error", "source_file": relative, "manifest_digest": label, "layer_index": layer_index, "layer_digest": layer_digest})
                    continue
                with layer_archive:
                    regular_contents: dict[str, bytes] = {}
                    members = layer_archive.getmembers()
                    for member in members[:20000]:
                        member_name = normalize_layer_path(member.name)
                        if not member_name:
                            continue
                        base = member_name.rsplit("/", 1)[-1]
                        directory = member_name.rsplit("/", 1)[0] if "/" in member_name else ""
                        if base == ".wh..wh..opq":
                            prefix = directory.rstrip("/") + "/" if directory else ""
                            removed = sorted(item for item in state if item.startswith(prefix))
                            for item in removed:
                                state.pop(item, None)
                            rows.append({"kind": "oci_opaque_whiteout", "severity": "high", "source_file": relative, "manifest_digest": label, "platform": image.get("platform", ""), "layer_index": layer_index, "layer_digest": layer_digest, "directory": directory, "hidden_existing_paths": removed[:100], "hidden_existing_path_count": len(removed), "manual_next_step": "Opaque whiteout hides all earlier entries in this directory in the final view. Historical layer exports remain valid evidence of prior content; do not interpret final image absence as proof the data never existed."})
                            continue
                        if base.startswith(".wh."):
                            target = (directory + "/" if directory else "") + base[4:]
                            existed = target in state
                            state.pop(target, None)
                            rows.append({"kind": "oci_whiteout", "source_file": relative, "manifest_digest": label, "platform": image.get("platform", ""), "layer_index": layer_index, "layer_digest": layer_digest, "deleted_path": target, "existed_in_earlier_layers": existed, "manual_next_step": "Whiteout deletion preserved. Compare earlier layer versions and hardlink backing files before deciding whether content was truly erased or merely hidden from the final filesystem view."})
                            continue
                        entry: dict[str, Any] = {"type": "dir" if member.isdir() else "file" if member.isreg() else "hardlink" if member.islnk() else "symlink" if member.issym() else "other", "layer_index": layer_index, "size": member.size, "mode": member.mode, "mtime": member.mtime}
                        if member.isreg():
                            data = b""
                            if member.size <= max_file_bytes:
                                try:
                                    extracted = layer_archive.extractfile(member)
                                    data = extracted.read() if extracted else b""
                                except Exception:
                                    data = b""
                            entry["sha256"] = hashlib.sha256(data).hexdigest() if data or member.size == 0 else ""
                            if data:
                                regular_contents[member_name] = data
                        elif member.islnk() or member.issym():
                            entry["link_target"] = normalize_layer_path(member.linkname)
                            rows.append({"kind": "oci_layer_hardlink" if member.islnk() else "oci_layer_symlink", "source_file": relative, "manifest_digest": label, "platform": image.get("platform", ""), "layer_index": layer_index, "path": member_name, "link_target": entry["link_target"], "manual_next_step": "Layer link preserved. Resolve the backing target across earlier/current layers manually; hardlink indirection can preserve a historical value even when the visible path is later whiteout-hidden."})
                        state[member_name] = entry
                        interesting = member.isreg() and oci_interesting_path(member_name)
                        if interesting and member.size <= max_file_bytes:
                            data = regular_contents.get(member_name, b"")
                            if data or member.size == 0:
                                export_path = ""
                                if total_exported + len(data) <= max_export_bytes:
                                    export_path = export_oci_content(output_dir, label, layer_index, member_name, data)
                                    total_exported += len(data)
                                rows.append({"kind": "oci_layer_file_version", "source_file": relative, "manifest_digest": label, "platform": image.get("platform", ""), "layer_index": layer_index, "layer_digest": layer_digest, "path": member_name, "size": member.size, "sha256": hashlib.sha256(data).hexdigest(), "export_path": export_path, "text_preview": data[:2000].decode("utf-8", "replace"), "manual_next_step": "Interesting file content exported with immutable layer provenance. Use layer order, hardlink backing targets and later whiteouts to distinguish historical/current values; never infer currency from filename alone."})
            final_interesting = []
            for final_path, entry in state.items():
                if entry.get("type") not in {"file", "hardlink", "symlink"} or not oci_interesting_path(final_path):
                    continue
                resolution_path = final_path
                seen_links = set()
                hops = 0
                while hops < 8 and resolution_path in state and state[resolution_path].get("type") in {"hardlink", "symlink"} and resolution_path not in seen_links:
                    seen_links.add(resolution_path)
                    resolution_path = state[resolution_path].get("link_target", resolution_path)
                    hops += 1
                final_entry = state.get(resolution_path, entry)
                final_interesting.append({"path": final_path, "resolved_path": resolution_path, "type": entry.get("type"), "sha256": final_entry.get("sha256", ""), "size": final_entry.get("size", 0), "layer_index": final_entry.get("layer_index", "")})
            if final_interesting:
                rows.append({"kind": "oci_final_interesting_file_summary", "source_file": relative, "manifest_digest": label, "platform": image.get("platform", ""), "files": final_interesting[:300], "file_count": len(final_interesting), "manual_next_step": "Final overlay view of interesting paths after applying whiteouts/links in layer order. Compare with oci_layer_file_version rows for deleted/hidden historical values."})
    return rows


def analyze_oci_image_tar(path: Path, root: Path, output_dir: Path) -> list[dict[str, Any]]:
    relative = str(path.relative_to(root)) if str(path).startswith(str(root)) else path.name
    rows: list[dict[str, Any]] = []
    controlled: list[dict[str, Any]] = []
    try:
        with tarfile.open(path, "r:*") as archive:
            try:
                manifest_member = archive.extractfile("manifest.json")
                manifest = json.loads(manifest_member.read().decode("utf-8", "replace")) if manifest_member else []
            except Exception:
                manifest = []
            entries = manifest if isinstance(manifest, list) else [manifest]
            if not entries:
                # OCI layout or single-config tar fallback.
                names = [name for name in archive.getnames() if name.endswith(".json")][:20]
                entries = [{"Config": name, "RepoTags": []} for name in names]
            for image_index, entry in enumerate(entries):
                if not isinstance(entry, dict):
                    continue
                config_name = str(entry.get("Config") or entry.get("config") or "")
                if not config_name:
                    continue
                try:
                    member = archive.extractfile(config_name)
                    config = json.loads(member.read().decode("utf-8", "replace")) if member else {}
                except Exception:
                    continue
                inner = config.get("config") if isinstance(config.get("config"), dict) else config
                env_values = inner.get("Env") or config.get("Env") or []
                tags = entry.get("RepoTags") or entry.get("repoTags") or []
                history = config.get("history") or []
                suspicious_count = 0
                for env in env_values if isinstance(env_values, list) else []:
                    text = str(env)
                    key, _, value = text.partition("=")
                    sensitive_key = any(token in key.lower() for token in ("key", "token", "secret", "password", "credential", "webhook", "auth"))
                    suspicious_value = any(token in value.lower() for token in ("http", "token", "key", "secret", "password", "webhook", "c2", "apt", "flag{", "base64"))
                    if sensitive_key or suspicious_value:
                        suspicious_count += 1
                    rows.append({
                        "kind": "oci_image_env_variable",
                        "severity": "critical" if sensitive_key and suspicious_value else "high" if sensitive_key or suspicious_value else "medium",
                        "source_file": relative,
                        "image_index": image_index,
                        "repo_tags": tags,
                        "config_blob": config_name,
                        "env_key": key,
                        "env_value_masked": value[:2] + "…" + value[-2:] if len(value) > 4 else "…" if value else "",
                        "env_value_length": len(value),
                        "env_value_sha256": hashlib.sha256(value.encode()).hexdigest(),
                        "sensitive_key": sensitive_key,
                        "suspicious_value": suspicious_value,
                        "controlled_env_path": str(output_dir / "oci_image_env_controlled.json"),
                        "manual_next_step": "OCI image config environment variable. Exact value is restricted to controlled export because image env often embeds credentials/IOCs; correlate image tag/createTime with Artifact Registry before treating it as malicious.",
                    })
                    controlled.append({"source_file": relative, "image_index": image_index, "repo_tags": tags, "env": text})
                for layer_index, hist in enumerate(history[:100] if isinstance(history, list) else []):
                    created_by = str(hist.get("created_by") or "") if isinstance(hist, dict) else ""
                    if any(token in created_by.lower() for token in ("curl", "wget", "nc ", "base64", "token", "webhook", "chmod +x", "/tmp/", "powershell")):
                        rows.append({
                            "kind": "oci_image_suspicious_layer_command",
                            "severity": "high",
                            "source_file": relative,
                            "image_index": image_index,
                            "repo_tags": tags,
                            "layer_index": layer_index,
                            "created_by_preview": created_by[:1000],
                            "manual_next_step": "Suspicious image layer command preserved. Reconstruct filesystem layers manually; a command in build history is a lead, not proof it executed in the victim environment.",
                        })
    except Exception:
        return []
    if controlled:
        controlled_path = output_dir / "oci_image_env_controlled.json"
        existing = []
        if controlled_path.exists():
            try:
                existing = json.loads(controlled_path.read_text(encoding="utf-8"))
            except Exception:
                existing = []
        controlled_path.write_text(json.dumps(existing + controlled, ensure_ascii=False, indent=2), encoding="utf-8")
        controlled_path.chmod(0o600)
    rows.extend(analyze_oci_layer_semantics(path, relative, output_dir))
    return rows


def ip_context(value: Any) -> dict[str, Any]:
    text = str(value or "")
    try:
        ip = ipaddress.ip_address(text)
    except Exception:
        return {"ip": text, "valid": False}
    documentation_networks = (ipaddress.ip_network("192.0.2.0/24"), ipaddress.ip_network("198.51.100.0/24"), ipaddress.ip_network("203.0.113.0/24"), ipaddress.ip_network("2001:db8::/32"))
    documentation = any(ip in network for network in documentation_networks)
    classification = "global" if ip.is_global else "documentation" if documentation else "loopback" if ip.is_loopback else "reserved" if ip.is_reserved else "private" if ip.is_private else "non-global"
    return {"ip": text, "valid": True, "classification": classification, "is_global": bool(ip.is_global), "is_private": bool(ip.is_private), "is_reserved": bool(ip.is_reserved), "is_documentation_range": documentation}


def sequence_time_key(value: Any) -> str:
    text = str(value or "")
    try:
        return parsedate_to_datetime(text).isoformat()
    except Exception:
        return text


def write_bec_chain_handoff(rows: list[dict[str, Any]], output_dir: Path) -> None:
    chains = [row for row in rows if row.get("kind") == "cloud_bec_attack_chain"]
    if not chains:
        return
    lines = ["# BEC attack-chain analyst handoff", "", "This is evidence-linked correlation, not standalone proof. Validate every referenced source row before testimony or automated containment.", ""]
    for chain_index, chain in enumerate(chains, 1):
        lines.extend([
            f"## Chain {chain_index}: `{chain.get('user', '')}`",
            "",
            f"- suspected ingress IP: `{chain.get('ip_address', '')}` (`{chain.get('attacker_ip_context', {}).get('classification', 'unknown')}`)",
            f"- initial-access failures: `{chain.get('initial_access_failures', 0)}` starting `{chain.get('initial_access_first_time', '')}`; baseline IPs `{', '.join(chain.get('baseline_signin_ips', []))}`",
            f"- persistence: `{'; '.join(chain.get('persistence_mechanisms', []))}`",
            f"- OAuth app/scopes: `{chain.get('oauth_app_display_name', '')}` / `{', '.join(chain.get('oauth_scopes', []))}`",
            f"- forwarding targets: `{', '.join(chain.get('forwarding_addresses', []))}`",
            f"- file evidence: `{', '.join(chain.get('file_names', []))}`",
            f"- sharing operations: `{', '.join(chain.get('sharing_operations', []))}`",
            f"- external recipients/subjects: `{', '.join(chain.get('external_message_recipients', []))}` / `{'; '.join(chain.get('external_message_subjects', []))}`",
            f"- spoofed email subjects: `{'; '.join(chain.get('spoofed_email_subjects', []))}`",
            f"- reply-to values: `{'; '.join(chain.get('email_reply_to_values', []))}`",
            f"- attachments: `{', '.join(chain.get('email_attachment_names', []))}`",
            f"- cleanup operations: `{', '.join(chain.get('cleanup_operations', []))}`",
            f"- mailbox item accesses: `{chain.get('mail_access_count', 0)}`",
            f"- payment safety lead: `{chain.get('payment_safety_lead', '')}`",
            "",
            "### Header anomalies",
        ])
        for anomaly in chain.get("email_header_anomalies", [])[:100]:
            lines.append(f"- {anomaly}")
        lines.extend(["", "### Evidence-specific containment recommendations"])
        for step in chain.get("recommended_containment", [])[:100]:
            lines.append(f"- {step}")
        lines.extend(["", "### Correlated sequence", "", "| time | phase | operation | record | summary |", "|---|---|---|---|---|"])
        for item in chain.get("correlated_sequence", [])[:200]:
            summary = str(item.get("summary") or "").replace("|", "\|")[:180]
            lines.append(f"| `{item.get('timestamp', '')}` | {item.get('phase', '')} | `{item.get('operation', '')}` | `{item.get('record_index', '')}` | {summary} |")
        lines.extend(["", "### Attribution caveat", "", str(chain.get("attribution_assessment", "")), ""])
    (output_dir / "bec_attack_chain_handoff.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    serializable = [{"chain_index": index, **chain} for index, chain in enumerate(chains, 1)]
    (output_dir / "bec_attack_chain_handoff.json").write_text(json.dumps(serializable, ensure_ascii=False, indent=2, default=str), encoding="utf-8")


def scan_cloud_dataset(root: Path, output_dir: Path) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, Any]] = []
    if root.is_file():
        cloudtrail_rows: list[dict[str, Any]] = []
        try:
            from .cloudtrail_forensics import looks_like_cloudtrail_file, analyze_cloudtrail_file, analyze_cloudtrail_behavior, write_cloudtrail_handoff
            if looks_like_cloudtrail_file(root):
                cloudtrail_rows = analyze_cloudtrail_file(root, root.parent)
                cloudtrail_rows.extend(analyze_cloudtrail_behavior(cloudtrail_rows))
                rows.extend(cloudtrail_rows)
        except Exception:
            pass
        if looks_like_m365_audit_file(root):
            rows.extend(analyze_m365_audit_file(root, root.parent))
        try:
            from .entra_forensics import looks_like_entra_signin_file, analyze_entra_signin_file
            if looks_like_entra_signin_file(root):
                rows.extend(analyze_entra_signin_file(root, root.parent))
            try:
                from .entra_forensics import looks_like_entra_audit_file, analyze_entra_audit_file
                if looks_like_entra_audit_file(root):
                    rows.extend(analyze_entra_audit_file(root, root.parent))
            except Exception:
                pass
            try:
                from .m365_defender_forensics import looks_like_m365_defender_file, analyze_m365_defender_file
                if looks_like_m365_defender_file(root):
                    rows.extend(analyze_m365_defender_file(root, root.parent))
            except Exception:
                pass
            try:
                from .azure_activity_forensics import looks_like_azure_activity_file, analyze_azure_activity_file
                if looks_like_azure_activity_file(root):
                    rows.extend(analyze_azure_activity_file(root, root.parent))
            except Exception:
                pass
            try:
                from .message_trace_forensics import looks_like_message_trace_file, analyze_message_trace_file
                if looks_like_message_trace_file(root):
                    rows.extend(analyze_message_trace_file(root, root.parent))
            except Exception:
                pass
        except Exception:
            pass
        rows_path = output_dir / "cloud_forensics.jsonl"
        write_jsonl(rows_path, rows)
        cloudtrail_event_count = sum(1 for row in rows if row.get("kind") == "cloudtrail_event")
        cloudtrail_finding_count = sum(1 for row in rows if str(row.get("kind", "")).startswith("cloudtrail_") and row.get("kind") != "cloudtrail_event")
        if cloudtrail_event_count or cloudtrail_finding_count:
            write_jsonl(output_dir / "cloudtrail_events.jsonl", [row for row in rows if str(row.get("kind", "")).startswith("cloudtrail_")])
            try:
                write_cloudtrail_handoff(rows, output_dir, str(root))
            except Exception:
                pass
        handoff = {"evidence_root": str(root), "rows_file": str(rows_path), "cloudtrail_events": cloudtrail_event_count, "cloudtrail_finding_rows": cloudtrail_finding_count, "m365_events": sum(1 for row in rows if str(row.get("kind", "")).startswith("m365_")), "m365_high_risk_events": sum(1 for row in rows if str(row.get("kind", "")).startswith("m365_") and row.get("severity") in {"high", "critical"}), "entra_events": sum(1 for row in rows if str(row.get("kind", "")).startswith("entra_")), "entra_high_risk_events": sum(1 for row in rows if str(row.get("kind", "")).startswith("entra_") and row.get("severity") in {"high", "critical"}), "m365_defender_rows": sum(1 for row in rows if row.get("kind") in {"m365_defender_event", "graph_activity_event", "graph_mail_forward_or_send", "graph_inbox_rule_access", "power_automate_activity", "teams_activity", "cloud_file_download"}),
        "workflow_exfiltration_rows": sum(1 for row in rows if row.get("kind") == "cloud_workflow_mail_exfiltration_chain"),
        "selective_file_exfiltration_rows": sum(1 for row in rows if row.get("kind") == "cloud_selective_file_exfiltration_lead"),
        "azure_activity_events": sum(1 for row in rows if str(row.get("kind", "")).startswith("azure_")), "azure_high_risk_events": sum(1 for row in rows if str(row.get("kind", "")).startswith("azure_") and row.get("severity") in {"high", "critical"}), "azure_privilege_chain_rows": sum(1 for row in rows if row.get("kind") == "azure_privilege_persistence_chain"), "cloud_bec_attack_chain_rows": sum(1 for row in rows if row.get("kind") == "cloud_bec_attack_chain"), "email_header_rows": sum(1 for row in rows if str(row.get("kind", "")).startswith("email_")), "email_strong_spoofing_rows": sum(1 for row in rows if row.get("kind") == "email_strong_spoofing_indicator")}
        write_bec_chain_handoff(rows, output_dir)
        (output_dir / "cloud_analyst_handoff.json").write_text(json.dumps(handoff, ensure_ascii=False, indent=2), encoding="utf-8")
        (output_dir / "cloud_analyst_handoff.md").write_text("# M365 audit analyst handoff\n\nRows preserve operation, user, ClientIP, ObjectId, parameters, source line/index and raw record. Pivot by user/IP/object/time; bursts are leads requiring review.\n", encoding="utf-8")
        return {"status": "completed", "rows": len(rows), "objects_evaluated": 0, "anonymous_readable_objects": 0, "prefix_collision_objects": 0, "exported_objects": 0, "historical_object_versions": 0, "delete_markers": 0, "gcp_high_risk_events": 0, "gcp_iam_bindings": 0, "gcp_impersonation_events": 0, "oci_env_rows": 0, "oci_suspicious_layers": 0, "m365_events": handoff["m365_events"], "m365_high_risk_events": handoff["m365_high_risk_events"], "entra_events": handoff["entra_events"], "entra_high_risk_events": handoff["entra_high_risk_events"], "cloud_bec_attack_chain_rows": handoff["cloud_bec_attack_chain_rows"], "email_header_rows": handoff.get("email_header_rows", 0), "email_strong_spoofing_rows": handoff.get("email_strong_spoofing_rows", 0), "m365_defender_rows": handoff.get("m365_defender_rows", 0), "workflow_exfiltration_rows": handoff.get("workflow_exfiltration_rows", 0), "selective_file_exfiltration_rows": handoff.get("selective_file_exfiltration_rows", 0), "azure_activity_events": handoff.get("azure_activity_events", 0), "azure_high_risk_events": handoff.get("azure_high_risk_events", 0), "azure_privilege_chain_rows": handoff.get("azure_privilege_chain_rows", 0), "exchange_message_trace_rows": handoff.get("exchange_message_trace_rows", 0), "exchange_external_delivery_rows": handoff.get("exchange_external_delivery_rows", 0), "cloudtrail_events": handoff.get("cloudtrail_events", 0), "cloudtrail_finding_rows": handoff.get("cloudtrail_finding_rows", 0)}
    policies = sorted(root.rglob("*bucket*policy*.json")) + sorted(root.rglob("*policy*.json"))
    indexes = sorted(root.rglob("*object*index*.json")) + sorted(root.rglob("*bucket*index*.json"))
    used_pairs = set()
    for policy_path in policies[:20]:
        try:
            policy = json.loads(policy_path.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        if "Statement" not in policy:
            continue
        relative_policy = str(policy_path.relative_to(root)) if str(policy_path).startswith(str(root)) else policy_path.name
        rows.extend(statement_rows(policy, relative_policy))
        for index_path in indexes[:20]:
            pair = (policy_path, index_path)
            if pair in used_pairs:
                continue
            used_pairs.add(pair)
            try:
                index = json.loads(index_path.read_text(encoding="utf-8", errors="replace"))
            except Exception:
                continue
            if not isinstance(index.get("Contents"), list):
                continue
            relative_index = str(index_path.relative_to(root)) if str(index_path).startswith(str(root)) else index_path.name
            rows.extend(analyze_s3_policy_objects(policy, index, relative_policy, relative_index, root, output_dir))
    version_files = sorted(root.rglob("*versions*.json")) + sorted(root.rglob("*object*version*.json"))
    seen_version_files = []
    for version_path in version_files[:30]:
        if version_path in seen_version_files:
            continue
        seen_version_files.append(version_path)
        rows.extend(analyze_s3_object_versions(version_path, root, output_dir))
    for audit_path in sorted(root.rglob("*activity*log*.csv")) + sorted(root.rglob("*audit*log*.csv")) + sorted(root.rglob("*data*access*log*.csv")) + sorted(root.rglob("*cloudaudit*.jsonl")):
        rows.extend(analyze_gcp_audit_file(audit_path, root))
    for iam_path in sorted(root.rglob("*iam*export*.json")):
        rows.extend(analyze_gcp_iam_exports(iam_path, root))
    inventory_paths = []
    for inventory_path in sorted(root.rglob("*artifact*registry*inventory*.json")) + sorted(root.rglob("*registry*inventory*.json")):
        if inventory_path not in inventory_paths:
            inventory_paths.append(inventory_path)
    for inventory_path in inventory_paths:
        rows.extend(analyze_artifact_registry_inventory(inventory_path, root))
    tar_paths = []
    for tar_path in sorted(root.rglob("*.tar")):
        if tar_path not in tar_paths and tar_path.stat().st_size <= 4 * 1024 * 1024 * 1024:
            tar_paths.append(tar_path)
    for tar_path in tar_paths[:20]:
        rows.extend(analyze_oci_image_tar(tar_path, root, output_dir))
    cloudtrail_rows: list[dict[str, Any]] = []
    try:
        from .cloudtrail_forensics import looks_like_cloudtrail_file, analyze_cloudtrail_file, analyze_cloudtrail_behavior
        cloudtrail_paths = []
        for pattern in ("*.json", "*.jsonl", "*.ndjson", "*.json.gz"):
            for candidate in sorted(root.rglob(pattern)):
                if len(cloudtrail_paths) >= 500:
                    break
                if candidate in cloudtrail_paths:
                    continue
                if "cloudtrail" in candidate.name.lower() or "cloudtrail" in str(candidate.parent).lower():
                    if looks_like_cloudtrail_file(candidate):
                        cloudtrail_paths.append(candidate)
        for cloudtrail_path in cloudtrail_paths:
            cloudtrail_rows.extend(analyze_cloudtrail_file(cloudtrail_path, root))
        cloudtrail_rows.extend(analyze_cloudtrail_behavior(cloudtrail_rows))
        rows.extend(cloudtrail_rows)
    except Exception:
        cloudtrail_rows = []

    m365_paths = []
    for pattern in ("*.json", "*.jsonl", "*.ndjson", "*.csv"):
        for candidate in sorted(root.rglob(pattern)):
            if len(m365_paths) >= 100:
                break
            if candidate not in m365_paths and looks_like_m365_audit_file(candidate):
                m365_paths.append(candidate)
    for audit_path in m365_paths:
        rows.extend(analyze_m365_audit_file(audit_path, root))
    entra_paths = []
    try:
        from .entra_forensics import looks_like_entra_signin_file, analyze_entra_signin_file
        for pattern in ("*.json", "*.jsonl", "*.ndjson", "*.csv"):
            for candidate in sorted(root.rglob(pattern)):
                if len(entra_paths) >= 100:
                    break
                if candidate not in entra_paths and looks_like_entra_signin_file(candidate):
                    entra_paths.append(candidate)
        for signin_path in entra_paths:
            rows.extend(analyze_entra_signin_file(signin_path, root))
        from .entra_forensics import looks_like_entra_audit_file, analyze_entra_audit_file
        audit_paths = []
        for pattern in ("*.json", "*.jsonl", "*.ndjson", "*.csv"):
            for candidate in sorted(root.rglob(pattern)):
                if len(audit_paths) >= 100:
                    break
                if candidate not in audit_paths and candidate not in entra_paths and looks_like_entra_audit_file(candidate):
                    audit_paths.append(candidate)
        for audit_path in audit_paths:
            rows.extend(analyze_entra_audit_file(audit_path, root))
        from .m365_defender_forensics import looks_like_m365_defender_file, analyze_m365_defender_file
        defender_paths = []
        for pattern in ("*.json", "*.jsonl", "*.ndjson", "*.csv"):
            for candidate in sorted(root.rglob(pattern)):
                if len(defender_paths) >= 100:
                    break
                if candidate not in defender_paths and candidate not in audit_paths and looks_like_m365_defender_file(candidate):
                    defender_paths.append(candidate)
        for defender_path in defender_paths:
            rows.extend(analyze_m365_defender_file(defender_path, root))
        from .azure_activity_forensics import looks_like_azure_activity_file, analyze_azure_activity_file
        azure_activity_paths = []
        for pattern in ("*.json", "*.jsonl", "*.ndjson"):
            for candidate in sorted(root.rglob(pattern)):
                if len(azure_activity_paths) >= 100:
                    break
                if candidate not in azure_activity_paths and candidate not in audit_paths and looks_like_azure_activity_file(candidate):
                    azure_activity_paths.append(candidate)
        for activity_path in azure_activity_paths:
            rows.extend(analyze_azure_activity_file(activity_path, root))
        from .message_trace_forensics import looks_like_message_trace_file, analyze_message_trace_file
        trace_paths = []
        for pattern in ("*.json", "*.jsonl", "*.ndjson", "*.csv"):
            for candidate in sorted(root.rglob(pattern)):
                if len(trace_paths) >= 50:
                    break
                if candidate not in trace_paths and candidate not in audit_paths and looks_like_message_trace_file(candidate):
                    trace_paths.append(candidate)
        for trace_path in trace_paths:
            rows.extend(analyze_message_trace_file(trace_path, root))
        email_paths = sorted(root.rglob("*.eml"))[:100] if root.is_dir() else []
        if email_paths:
            from .email_forensics import parse_eml_file
            for email_path in email_paths:
                try:
                    email_rows, email_attachments = parse_eml_file(email_path, str(email_path.relative_to(root)), attachment_export_dir=output_dir / "exported_email_attachments")
                except Exception:
                    continue
                for email_index, email_row in enumerate(email_rows):
                    assessment = str(email_row.get("spoofing_assessment") or "")
                    rows.append({
                        "kind": "email_strong_spoofing_indicator" if assessment == "strong-spoofing-indicators" else "email_header_authentication_event",
                        "severity": "critical" if assessment == "strong-spoofing-indicators" else "high" if email_row.get("header_anomalies") else "info",
                        "source_file": str(email_path),
                        "relative_path": str(email_path.relative_to(root)),
                        "record_index": email_index,
                        "timestamp": email_row.get("date"),
                        "user": email_row.get("from_address"),
                        "subject": email_row.get("subject"),
                        "from_address": email_row.get("from_address"),
                        "reply_to": email_row.get("reply_to"),
                        "return_path": email_row.get("return_path"),
                        "message_id": email_row.get("message_id"),
                        "spf_result": email_row.get("spf_result"),
                        "dkim_result": email_row.get("dkim_result"),
                        "dmarc_result": email_row.get("dmarc_result"),
                        "header_anomalies": email_row.get("header_anomalies"),
                        "received_chain": email_row.get("received_chain"),
                        "authentication_results": email_row.get("authentication_results"),
                        "attachment_names": email_row.get("attachment_names"),
                        "attachment_count": email_row.get("attachment_count"),
                        "exported_attachment_paths": [item.get("export_path") for item in email_attachments if item.get("export_path")],
                        "attachment_sha256": [item.get("sha256") for item in email_attachments if item.get("sha256")],
                        "body_preview": email_row.get("body_preview"),
                        "answer_candidate": email_row.get("subject"),
                        "manual_next_step": "Email evidence is correlated here for BEC pivoting, but header authentication outcomes remain server-generated evidence. Use exported attachments/SHA256 and Received chain, then validate against mailbox audit/message trace before declaring spoofing.",
                    })
    except Exception:
        entra_paths = []
    oauth_consents = [row for row in rows if row.get("kind") == "m365_oauth_consent"]
    chain_contexts: dict[str, dict[str, Any]] = {}
    for consent in oauth_consents[:20]:
        user = str(consent.get("user") or "")
        if user:
            chain_contexts.setdefault(user, {"consent": consent, "ip": str(consent.get("client_ip") or "")})
    for row in rows:
        user = str(row.get("user") or row.get("user_principal_name") or "")
        if not user:
            continue
        if row.get("kind") in {"m365_inbox_forwarding_rule", "entra_initial_access_compromise_lead", "entra_success_after_failure_burst", "cloud_workflow_mail_exfiltration_chain", "power_automate_activity"}:
            chain_contexts.setdefault(user, {"consent": {}, "ip": ""})
            if not chain_contexts[user].get("ip"):
                chain_contexts[user]["ip"] = str(row.get("attacker_ip") or row.get("ip_address") or row.get("client_ip") or "")
    for user, context in list(chain_contexts.items())[:30]:
        consent = context.get("consent") or {}
        user_signins = [row for row in rows if str(row.get("kind", "")).startswith("entra_") and row.get("user_principal_name") == user]
        initial_candidates = [row for row in user_signins if row.get("kind") == "entra_initial_access_compromise_lead"]
        burst_candidates = [row for row in user_signins if row.get("kind") == "entra_success_after_failure_burst"]
        ip = str(context.get("ip") or (initial_candidates[0].get("attacker_ip") if initial_candidates else "") or (burst_candidates[0].get("ip_address") if burst_candidates else ""))
        if ip:
            related_signins = [row for row in user_signins if row.get("ip_address") in {"", ip, row.get("attacker_ip")} or row.get("kind") in {"entra_impossible_travel_lead", "entra_success_after_failure_burst", "entra_initial_access_compromise_lead", "entra_session_token_reuse_expansion"}]
            related_signins.extend(row for row in rows if row.get("kind") == "entra_password_spray" and row.get("ip_address") == ip and user in row.get("target_users", []) and row not in related_signins)
        else:
            related_signins = user_signins
        initial_access_rows = [row for row in related_signins if row.get("kind") == "entra_initial_access_compromise_lead"]
        related_rules = [row for row in rows if row.get("kind") == "m365_inbox_forwarding_rule" and row.get("user") == user]
        related_file_events = [row for row in rows if str(row.get("kind", "")).startswith("m365_") and row.get("user") == user and (row.get("source_file_name") or row.get("kind") in {"m365_file_access_event", "m365_sharing_event"})]
        forwarding_targets = {str(rule.get("parameters", {}).get("ForwardTo") or rule.get("parameters", {}).get("ForwardingSmtpAddress") or "") for rule in related_rules if isinstance(rule.get("parameters"), dict)}
        related_external_mail = [row for row in rows if row.get("kind") == "exchange_external_message_trace" and (row.get("sender") == user or row.get("recipient") in forwarding_targets)]
        related_email_headers = [row for row in rows if str(row.get("kind", "")).startswith("email_") and (row.get("from_address") == user or any(target and target in str(row.get("reply_to") or "") for target in forwarding_targets))]
        auth_method_rows = [row for row in rows if row.get("kind") == "m365_authentication_method_change" and row.get("user") == user]
        mail_access_rows = [row for row in rows if row.get("kind") == "m365_mail_access_event" and row.get("user") == user]
        cleanup_rows = [row for row in rows if str(row.get("kind", "")).startswith("m365_") and row.get("user") == user and str(row.get("operation") or "").strip().lower() in {"filedeleted", "movetodeleteditems", "softdelete", "harddelete", "remove-inboxrule", "disable-inboxrule", "revoke signin sessions", "remove oauth consent"}]
        defender_rows = [row for row in rows if row.get("kind") in {"graph_activity_event", "graph_mail_forward_or_send", "graph_inbox_rule_access", "power_automate_activity", "teams_activity", "cloud_file_download"} and (row.get("user") == user or (ip and row.get("ip_address") == ip))]
        workflow_rows = [row for row in rows if row.get("kind") == "cloud_workflow_mail_exfiltration_chain" and (row.get("user") == user or (ip and row.get("ip_address") == ip))]
        selective_exfil_rows = [row for row in rows if row.get("kind") == "cloud_selective_file_exfiltration_lead" and (row.get("user") == user or (ip and row.get("ip_address") == ip))]
        persistence_mechanisms = []
        if auth_method_rows:
            persistence_mechanisms.append("strong-authentication-method modification")
        if consent:
            persistence_mechanisms.append(f"OAuth application consent ({consent.get('oauth_app_display_name') or 'unknown app'})")
        if related_rules:
            persistence_mechanisms.append("inbox forwarding rule")
        if workflow_rows or any(row.get("kind") == "power_automate_activity" for row in defender_rows):
            persistence_mechanisms.append("Power Automate workflow abuse")
        sequence_rows = []
        for label, source_rows in [
            ("credential attack and first success", initial_access_rows),
            ("authentication method modification", auth_method_rows),
            ("inbox forwarding rule", related_rules),
            ("OAuth consent", [consent]),
            ("mailbox item access", mail_access_rows),
            ("file access/download/share", related_file_events),
            ("external message delivery", related_external_mail),
            ("spoofed payment email", [row for row in related_email_headers if row.get("kind") == "email_strong_spoofing_indicator"]),
            ("Power Automate/Graph workflow mail handling", workflow_rows),
            ("selective cloud file download", [row for row in defender_rows if row.get("kind") == "cloud_file_download"]),
            ("Teams operational activity", [row for row in defender_rows if row.get("kind") == "teams_activity"]),
            ("cleanup or anti-forensics", cleanup_rows),
        ]:
            for row in source_rows:
                if row:
                    sequence_rows.append({"phase": label, "timestamp": row.get("timestamp", ""), "operation": row.get("operation") or row.get("kind") or "", "record_index": row.get("record_index", ""), "summary": row.get("answer_candidate") or row.get("subject") or row.get("source_file_name") or ""})
        correlated_sequence = sorted(sequence_rows, key=lambda row: sequence_time_key(row.get("timestamp")))[:200]
        if related_signins or related_rules or workflow_rows:
            rows.append({
                "kind": "cloud_bec_attack_chain",
                "severity": "critical",
                "timestamp": consent.get("timestamp"),
                "user": user,
                "ip_address": ip,
                "oauth_app_display_name": consent.get("oauth_app_display_name") or "",
                "oauth_scopes": consent.get("oauth_scopes") or [],
                "forwarding_addresses": sorted({str(rule.get("parameters", {}).get("ForwardTo") or rule.get("parameters", {}).get("ForwardingSmtpAddress") or "") for rule in related_rules if rule.get("parameters")}),
                "related_entra_record_indexes": [row.get("record_index") for row in related_signins[:50]],
                "initial_access_record_indexes": sorted({idx for row in initial_access_rows[:20] for idx in ([row.get("success_record_index")] + list(row.get("failure_record_indexes") or [])) if idx}),
                "initial_access_failures": sum(int(row.get("failure_count") or 0) for row in initial_access_rows),
                "initial_access_first_time": min((str(row.get("first_failure_time") or "") for row in initial_access_rows), default=""),
                "baseline_signin_ips": sorted({str(row.get("baseline_ip") or "") for row in initial_access_rows if row.get("baseline_ip")}),
                "device_changed_from_baseline": any(bool(row.get("device_changed_from_baseline")) for row in initial_access_rows),
                "persistence_mechanisms": persistence_mechanisms,
                "cleanup_operations": sorted({str(row.get("operation") or "") for row in cleanup_rows if row.get("operation")}),
                "cleanup_record_indexes": [row.get("record_index") for row in cleanup_rows[:50]],
                "mail_access_count": len(mail_access_rows),
                "correlated_sequence": correlated_sequence,
                "power_automate_event_count": sum(1 for row in defender_rows if row.get("kind") == "power_automate_activity"),
                "graph_mail_forward_endpoints": [str(row.get("request_uri") or "") for row in defender_rows if row.get("kind") == "graph_mail_forward_or_send"][:50],
                "teams_activity_count": sum(1 for row in defender_rows if row.get("kind") == "teams_activity"),
                "selective_download_file_names": sorted({str(name) for row in selective_exfil_rows for name in (row.get("file_names") or []) if name}),
                "workflow_exfiltration_row_count": len(workflow_rows),
                "attacker_ip_context": ip_context(ip),
                "attribution_assessment": "IP geolocation identifies the network egress location observed in telemetry, not the attacker's physical location or nationality. VPNs, proxies, Tor, cloud egress, compromised infrastructure and inaccurate geolocation databases prevent stronger attribution without external infrastructure evidence.",
                "payment_safety_lead": "do-not-release-until-independent-verification" if any(row.get("kind") == "email_strong_spoofing_indicator" for row in related_email_headers) else "requires-analyst-review",
                "recommended_containment": [step for step in [
                    "place the payment on hold and verify beneficiary changes through a previously known independent channel",
                    "revoke sign-in sessions and refresh tokens, then reset the account password",
                    "review and remove unauthorized strong-authentication methods" if auth_method_rows else "",
                    "remove malicious inbox rules and audit hidden/deleted messages" if related_rules else "",
                    f"revoke OAuth consent/grants for {consent.get('oauth_app_display_name')}" if consent and consent.get("oauth_app_display_name") else "",
                    "disable anonymous/shared links and confirm accessed files did not leave the tenant" if any(row.get("kind") == "m365_sharing_event" for row in related_file_events) else "",
                    "preserve sign-in, unified audit, message trace, mailbox and original email evidence before remediation",
                    "block or monitor the observed infrastructure only after scoping legitimate use" if ip else "",
                ] if step],
                "related_inbox_rule_record_indexes": [row.get("record_index") for row in related_rules[:20]],
                "related_file_event_record_indexes": [row.get("record_index") for row in related_file_events[:50]],
                "file_names": sorted({str(row.get("source_file_name") or "") for row in related_file_events if row.get("source_file_name")}),
                "sharing_operations": sorted({str(row.get("operation") or "") for row in related_file_events if row.get("kind") == "m365_sharing_event"}),
                "external_message_recipients": sorted({str(row.get("recipient") or "") for row in related_external_mail}),
                "external_message_subjects": [str(row.get("subject") or "") for row in related_external_mail[:20]],
                "email_header_record_indexes": [row.get("record_index") for row in related_email_headers[:20]],
                "spoofed_email_subjects": [str(row.get("subject") or "") for row in related_email_headers if row.get("kind") == "email_strong_spoofing_indicator"][:20],
                "email_reply_to_values": sorted({str(row.get("reply_to") or "") for row in related_email_headers if row.get("reply_to")}),
                "email_attachment_names": sorted({str(name) for row in related_email_headers for name in (row.get("attachment_names") or []) if name}),
                "email_header_anomalies": sorted({str(item) for row in related_email_headers for item in (row.get("header_anomalies") or [])}),
                "consent_record_index": consent.get("record_index"),
                "answer_candidate": " | ".join(part for part in [user, ip, str(consent.get("oauth_app_display_name") or ""), ",".join(sorted({str(rule.get("parameters", {}).get("ForwardTo") or "") for rule in related_rules if rule.get("parameters")})), ",".join(sorted({str(row.get("source_file_name") or "") for row in related_file_events if row.get("source_file_name")}))] if part),
                "manual_next_step": "This is a cross-log correlation, not proof by itself. Verify exact timestamps/IPs in each referenced Entra and Unified Audit row, inspect consent scopes, then pivot to MailItemsAccessed/session ids and message metadata before declaring business-email compromise.",
            })
    rows_path = output_dir / "cloud_forensics.jsonl"
    write_jsonl(rows_path, rows)
    cloudtrail_event_count = sum(1 for row in rows if row.get("kind") == "cloudtrail_event")
    cloudtrail_finding_count = sum(1 for row in rows if str(row.get("kind", "")).startswith("cloudtrail_") and row.get("kind") != "cloudtrail_event")
    if cloudtrail_event_count or cloudtrail_finding_count:
        write_jsonl(output_dir / "cloudtrail_events.jsonl", [row for row in rows if str(row.get("kind", "")).startswith("cloudtrail_")])
        try:
            from .cloudtrail_forensics import write_cloudtrail_handoff
            write_cloudtrail_handoff(rows, output_dir, str(root))
        except Exception:
            pass
    exposed = [row for row in rows if row.get("kind") == "cloud_s3_object_exposure" and row.get("anonymous_read")]
    collisions = [row for row in exposed if row.get("prefix_collision")]
    exported = [row for row in exposed if row.get("exported_object_path")]
    historical_versions = [row for row in rows if row.get("kind") == "cloud_s3_object_version" and not row.get("is_latest")]
    delete_markers = [row for row in rows if row.get("kind") == "cloud_s3_delete_marker"]
    handoff = {
        "evidence_root": str(root),
        "rows_file": str(rows_path),
        "objects_evaluated": sum(1 for row in rows if row.get("kind") == "cloud_s3_object_exposure"),
        "anonymous_readable_objects": len(exposed),
        "prefix_collision_objects": len(collisions),
        "exported_objects": len(exported),
        "historical_object_versions": len(historical_versions),
        "delete_markers": len(delete_markers),
        "gcp_high_risk_events": sum(1 for row in rows if str(row.get("kind", "")).startswith("gcp_") and row.get("severity") in {"high", "critical"}),
        "gcp_iam_bindings": sum(1 for row in rows if row.get("kind") in {"gcp_iam_snapshot_binding", "gcp_iam_policy_binding_written"}),
        "gcp_impersonation_events": sum(1 for row in rows if row.get("kind") == "gcp_service_account_impersonation"),
        "oci_env_rows": sum(1 for row in rows if row.get("kind") == "oci_image_env_variable"),
        "oci_suspicious_layers": sum(1 for row in rows if row.get("kind") == "oci_image_suspicious_layer_command"),
        "m365_events": sum(1 for row in rows if str(row.get("kind", "")).startswith("m365_")),
        "m365_high_risk_events": sum(1 for row in rows if str(row.get("kind", "")).startswith("m365_") and row.get("severity") in {"high", "critical"}),
        "entra_events": sum(1 for row in rows if str(row.get("kind", "")).startswith("entra_")),
        "entra_high_risk_events": sum(1 for row in rows if str(row.get("kind", "")).startswith("entra_") and row.get("severity") in {"high", "critical"}),
        "cloud_bec_attack_chain_rows": sum(1 for row in rows if row.get("kind") == "cloud_bec_attack_chain"),
        "m365_defender_rows": sum(1 for row in rows if row.get("kind") in {"m365_defender_event", "graph_activity_event", "graph_mail_forward_or_send", "graph_inbox_rule_access", "power_automate_activity", "teams_activity", "cloud_file_download"}),
        "workflow_exfiltration_rows": sum(1 for row in rows if row.get("kind") == "cloud_workflow_mail_exfiltration_chain"),
        "selective_file_exfiltration_rows": sum(1 for row in rows if row.get("kind") == "cloud_selective_file_exfiltration_lead"),
        "azure_activity_events": sum(1 for row in rows if str(row.get("kind", "")).startswith("azure_")),
        "azure_high_risk_events": sum(1 for row in rows if str(row.get("kind", "")).startswith("azure_") and row.get("severity") in {"high", "critical"}),
        "azure_privilege_chain_rows": sum(1 for row in rows if row.get("kind") == "azure_privilege_persistence_chain"),
        "exchange_message_trace_rows": sum(1 for row in rows if str(row.get("kind", "")).startswith("exchange_")),
        "exchange_external_delivery_rows": sum(1 for row in rows if row.get("kind") == "exchange_external_message_trace"),
        "cloudtrail_events": cloudtrail_event_count,
        "cloudtrail_finding_rows": cloudtrail_finding_count,
        "manual_next_steps": [
            "Inspect non-latest cloud_s3_object_version rows for redacted secrets or removed notes before relying only on current objects.",
            "Start with cloud_s3_object_exposure rows where prefix_collision or sensitive_tokens is true.",
            "AWS wildcard `public*` is not the same as directory `public/`; compare resource pattern and object key exactly.",
            "Do not treat objects containing flag-shaped text as publicly readable unless policy exposure proves it.",
        ],
    }
    write_bec_chain_handoff(rows, output_dir)
    (output_dir / "cloud_analyst_handoff.json").write_text(json.dumps(handoff, ensure_ascii=False, indent=2), encoding="utf-8")
    md = ["# Cloud/S3 analyst handoff", "", f"- Rows: `{rows_path}`", f"- Anonymous-readable objects: `{len(exposed)}`", f"- Prefix collisions: `{len(collisions)}`", f"- Exported local objects: `{len(exported)}` under `exported_objects/`", f"- Historical object versions: `{len(historical_versions)}`", f"- Delete markers: `{len(delete_markers)}`"]
    if cloudtrail_event_count or cloudtrail_finding_count:
        md.append(f"- CloudTrail events/findings: `{cloudtrail_event_count}`/`{cloudtrail_finding_count}`; handoff `{output_dir / 'cloudtrail_analyst_handoff.md'}`")
    if any(row.get("kind") == "cloud_bec_attack_chain" for row in rows):
        md.append(f"- BEC attack-chain handoff: `{output_dir / 'bec_attack_chain_handoff.md'}`")
    md.extend(["", "Prioritize rows with `prefix_collision`, sensitive path tokens, non-latest versions or delete markers; validate authorization before fetching live cloud objects. When `bec_attack_chain_handoff.md` exists, use it as the primary human continuation document for M365/BEC cases."])
    (output_dir / "cloud_analyst_handoff.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    return {"status": "completed", "rows": len(rows), "objects_evaluated": handoff["objects_evaluated"], "anonymous_readable_objects": len(exposed), "prefix_collision_objects": len(collisions), "exported_objects": len(exported), "historical_object_versions": len(historical_versions), "delete_markers": len(delete_markers), "gcp_high_risk_events": handoff["gcp_high_risk_events"], "gcp_iam_bindings": handoff["gcp_iam_bindings"], "gcp_impersonation_events": handoff["gcp_impersonation_events"], "oci_env_rows": handoff["oci_env_rows"], "oci_suspicious_layers": handoff["oci_suspicious_layers"], "m365_events": handoff["m365_events"], "m365_high_risk_events": handoff["m365_high_risk_events"], "entra_events": handoff["entra_events"], "entra_high_risk_events": handoff["entra_high_risk_events"], "cloud_bec_attack_chain_rows": handoff["cloud_bec_attack_chain_rows"], "email_header_rows": handoff.get("email_header_rows", 0), "email_strong_spoofing_rows": handoff.get("email_strong_spoofing_rows", 0), "m365_defender_rows": handoff.get("m365_defender_rows", 0), "workflow_exfiltration_rows": handoff.get("workflow_exfiltration_rows", 0), "selective_file_exfiltration_rows": handoff.get("selective_file_exfiltration_rows", 0), "azure_activity_events": handoff.get("azure_activity_events", 0), "azure_high_risk_events": handoff.get("azure_high_risk_events", 0), "azure_privilege_chain_rows": handoff.get("azure_privilege_chain_rows", 0), "exchange_message_trace_rows": handoff.get("exchange_message_trace_rows", 0), "exchange_external_delivery_rows": handoff.get("exchange_external_delivery_rows", 0), "cloudtrail_events": handoff.get("cloudtrail_events", 0), "cloudtrail_finding_rows": handoff.get("cloudtrail_finding_rows", 0)}

def looks_like_cloud_dataset(path: Path) -> bool:
    if not path.is_dir():
        return False
    try:
        names = {child.name.lower() for child in path.iterdir() if child.is_file()}
    except OSError:
        return False
    if (any("bucket" in name and "policy" in name and name.endswith(".json") for name in names) and any("object" in name and "index" in name and name.endswith(".json") for name in names)) or any("versions" in name and name.endswith(".json") for name in names) or any("activity" in name and "log" in name and name.endswith(".csv") for name in names) or any("iam" in name and "export" in name and name.endswith(".json") for name in names):
        return True
    try:
        checked = 0
        for child in path.rglob("*"):
            checked += 1
            if checked > 1000:
                break
            lowered = str(child).lower()
            if child.is_file() and "cloudtrail" in lowered and child.name.lower().endswith((".json", ".jsonl", ".ndjson", ".json.gz")):
                return True
    except OSError:
        pass
    try:
        for child in list(path.iterdir())[:100]:
            if child.is_file() and looks_like_m365_audit_file(child):
                return True
            try:
                from .entra_forensics import looks_like_entra_signin_file
                if child.is_file() and looks_like_entra_signin_file(child):
                    return True
                from .entra_forensics import looks_like_entra_audit_file
                if child.is_file() and looks_like_entra_audit_file(child):
                    return True
                try:
                    from .m365_defender_forensics import looks_like_m365_defender_file
                    if child.is_file() and looks_like_m365_defender_file(child):
                        return True
                except Exception:
                    pass
                try:
                    from .azure_activity_forensics import looks_like_azure_activity_file
                    if child.is_file() and looks_like_azure_activity_file(child):
                        return True
                except Exception:
                    pass
                try:
                    from .message_trace_forensics import looks_like_message_trace_file
                    if child.is_file() and looks_like_message_trace_file(child):
                        return True
                except Exception:
                    pass
            except Exception:
                pass
    except OSError:
        pass
    return False


def run_cloud_scan(case_path: str, evidence_id: int) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    path = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "cloud:scan", evidence_id)
    output_dir = Path(case_path).expanduser().resolve() / "artifacts" / f"job_{job_id}"
    update_job(conn, job_id, status="running", progress=20, message="分析云对象存储策略与匿名可读性")
    try:
        if path.is_dir() and not looks_like_cloud_dataset(path):
            for child in [item for item in path.iterdir() if item.is_dir()][:8]:
                if looks_like_cloud_dataset(child):
                    path = child
                    break
        summary = scan_cloud_dataset(path, output_dir)
        rows_path = output_dir / "cloud_forensics.jsonl"
        cur = conn.execute("INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json) VALUES(?,?,?,?,?,?,?,?,?,?)", (case_id, evidence_id, job_id, "cloud_analysis", "cloud-s3-policy", "Cloud Object Exposure Analysis", int(summary["rows"]), str(rows_path), utc_now(), json.dumps(summary, ensure_ascii=False)))
        conn.execute("INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json) VALUES(?,?,?,?,?,?,?,?,?,?)", (case_id, evidence_id, job_id, "analyst_handoff", "cloud-s3-policy", "Cloud Analyst Handoff", 1, str(output_dir / "cloud_analyst_handoff.md"), utc_now(), "{}"))
        bec_handoff_path = output_dir / "bec_attack_chain_handoff.md"
        bec_artifact_id = ""
        if bec_handoff_path.exists():
            bec_cur = conn.execute("INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json) VALUES(?,?,?,?,?,?,?,?,?,?)", (case_id, evidence_id, job_id, "analyst_handoff", "cloud-bec-correlation", "BEC Attack Chain Analyst Handoff", 1, str(bec_handoff_path), utc_now(), json.dumps({"primary_manual_handoff": True}, ensure_ascii=False)))
            bec_artifact_id = int(bec_cur.lastrowid)
        cloudtrail_handoff_path = output_dir / "cloudtrail_analyst_handoff.md"
        if cloudtrail_handoff_path.exists():
            conn.execute("INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json) VALUES(?,?,?,?,?,?,?,?,?,?)", (case_id, evidence_id, job_id, "analyst_handoff", "cloudtrail-forensics", "CloudTrail Analyst Handoff", 1, str(cloudtrail_handoff_path), utc_now(), json.dumps({"primary_manual_handoff": True}, ensure_ascii=False)))
        conn.commit()
        final = {"output_dir": str(output_dir), "artifact_id": int(cur.lastrowid), "bec_handoff_artifact_id": bec_artifact_id, "bec_handoff_path": str(bec_handoff_path) if bec_handoff_path.exists() else "", **summary}
        update_job(conn, job_id, status="completed", progress=100, message=f"完成，{summary['rows']} 行云分析", result=final)
        return {"job_id": job_id, "status": "completed", **final}
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="云取证分析失败", error=str(exc)[-4000:])
        return {"job_id": job_id, "status": "failed", "error": str(exc)[-4000:]}

M365_CRITICAL_OPERATIONS = {
    "new-inboxrule", "set-inboxrule", "consent to application.", "consent to application", "add service principal credentials",
    "add owner to service principal", "add app role assignment", "reset user password.", "change user password.",
}
M365_HIGH_OPERATIONS = {
    "sendas", "sendonbehalf", "mailitemsaccessed", "filesyncdownloadedfull", "anonymouslinkcreated", "update strongauthenticationmethod",
    "securelinkcreated", "sharingset", "addedtogroup", "add member to role.", "set-mailbox", "mailboxlogin",
    "userloggedinfromunfamiliarlocation", "ediscovery", "add external user", "invitelibraryuser",
}
M365_DOWNLOAD_OPERATIONS = {"filedownloaded", "filesyncdownloadedfull", "fileaccessed", "syncdownloadedfile"}
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.I)


def flatten_named_properties(value: Any) -> dict[str, Any]:
    result: dict[str, Any] = {}
    if isinstance(value, list):
        for item in value:
            if isinstance(item, dict) and "Name" in item:
                key = str(item.get("Name"))
                if key in result:
                    existing = result[key]
                    if not isinstance(existing, list):
                        result[key] = [existing]
                    result[key].append(item.get("Value"))
                else:
                    result[key] = item.get("Value")
    elif isinstance(value, dict):
        result.update(value)
    return result


def normalize_m365_record(obj: dict[str, Any], outer: dict[str, Any] | None = None) -> dict[str, Any]:
    record = dict(obj)
    outer = outer or {}
    if "AuditData" in record and isinstance(record.get("AuditData"), str):
        try:
            inner = json.loads(record["AuditData"])
            if isinstance(inner, dict):
                merged = dict(inner)
                if "CreationTime" not in merged and outer.get("CreationDate"):
                    merged["CreationTime"] = outer.get("CreationDate")
                if "UserId" not in merged and outer.get("UserIds"):
                    merged["UserId"] = outer.get("UserIds")
                if "UserId" not in merged and record.get("UserIds"):
                    merged["UserId"] = record.get("UserIds")
                return merged
        except Exception:
            pass
    return record


def parse_m365_records(path: Path, max_bytes: int = 256 * 1024 * 1024) -> tuple[list[tuple[dict[str, Any], int]], str]:
    try:
        if path.stat().st_size > max_bytes:
            return [], "file too large"
        text = path.read_text(encoding="utf-8-sig", errors="replace")
    except Exception as exc:
        return [], str(exc)[:300]
    stripped = text.lstrip()
    parsed: list[tuple[dict[str, Any], int]] = []
    if path.suffix.lower() == ".csv" or re.match(r"(?i)^creationdate\s*,", stripped):
        try:
            for row_index, row in enumerate(csv.DictReader(io.StringIO(text)), 1):
                if not row:
                    continue
                record = normalize_m365_record(dict(row), row)
                if record.get("Operation") or record.get("AuditData"):
                    parsed.append((record, row_index))
            if parsed:
                return parsed, "purview-csv"
        except Exception:
            pass
    try:
        obj = json.loads(text)
        if isinstance(obj, list):
            for index, item in enumerate(obj, 1):
                if isinstance(item, dict):
                    record = normalize_m365_record(item, item)
                    if record.get("Operation"):
                        parsed.append((record, index))
            return parsed, "json-array"
        if isinstance(obj, dict):
            for key in ["value", "records", "auditRecords", "items"]:
                if isinstance(obj.get(key), list):
                    for index, item in enumerate(obj[key], 1):
                        if isinstance(item, dict):
                            record = normalize_m365_record(item, item)
                            if record.get("Operation"):
                                parsed.append((record, index))
                    return parsed, f"json-object-{key}"
            record = normalize_m365_record(obj, obj)
            if record.get("Operation"):
                return [(record, 1)], "json-object"
    except Exception:
        pass
    for line_number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            item = json.loads(line)
        except Exception:
            continue
        if isinstance(item, dict):
            record = normalize_m365_record(item, item)
            if record.get("Operation"):
                parsed.append((record, line_number))
    return parsed, "ndjson" if parsed else "unrecognized"


def m365_operation_severity(operation: str, props: dict[str, Any]) -> str:
    normalized = operation.strip().lower()
    if normalized in M365_CRITICAL_OPERATIONS:
        return "critical"
    if normalized in M365_HIGH_OPERATIONS:
        return "high"
    if normalized in M365_DOWNLOAD_OPERATIONS:
        return "medium"
    if "login" in normalized or "logon" in normalized:
        return "medium" if "fail" in normalized else "info"
    if "download" in normalized or "sharing" in normalized or "anonymous" in normalized or "forward" in json.dumps(props, default=str).lower():
        return "medium"
    return "info"


M365_STANDARD_DETAIL_KEYS = {
    "CreationTime", "CreationDate", "Id", "Operation", "OrganizationId", "RecordType", "ResultStatus", "UserKey",
    "UserType", "Version", "Workload", "ClientIP", "ClientIp", "UserId", "ObjectId", "UserAgent", "Parameters",
    "ExtendedProperties", "AffectedItems", "ModifiedProperties", "Target", "AuditData",
}


def flatten_modified_properties(value: Any) -> dict[str, Any]:
    result: dict[str, Any] = {}
    if not isinstance(value, list):
        return result
    for item in value:
        if not isinstance(item, dict):
            continue
        name = str(item.get("Name") or "")
        if not name:
            continue
        new_value = item.get("NewValue", item.get("Value", ""))
        old_value = item.get("OldValue", "")
        if new_value not in {"", None}:
            result[name] = new_value
        elif old_value not in {"", None}:
            result[name] = {"old": old_value, "new": new_value}
    return result


def target_display_names(value: Any) -> list[str]:
    names: list[str] = []
    if isinstance(value, dict):
        value = [value]
    if isinstance(value, list):
        for item in value:
            if isinstance(item, dict):
                text = str(item.get("ID") or item.get("Id") or item.get("DisplayName") or "")
                if text and not text.startswith("ServicePrincipal_"):
                    names.append(text)
    return list(dict.fromkeys(names))


def extract_oauth_scopes(text: str) -> list[str]:
    match = re.search(r"Scope:\s*([^,\]]+)", text)
    if not match:
        match = re.search(r"Scope:\s*([^\]]+?)(?:,\s*CreatedDateTime|\])", text)
    if match:
        return [part for part in match.group(1).split() if part]
    return []


def analyze_m365_audit_file(path: Path, root: Path) -> list[dict[str, Any]]:
    records, detected_format = parse_m365_records(path)
    if not records:
        return []
    rows: list[dict[str, Any]] = []
    groups: dict[tuple[str, str, str, str], list[dict[str, Any]]] = {}
    relative = str(path.relative_to(root)) if root.is_dir() and str(path).startswith(str(root)) else path.name
    for record_index, (record, source_line) in enumerate(records, 1):
        operation = str(record.get("Operation") or "")
        user = str(record.get("UserId") or record.get("UserKey") or "")
        object_id = str(record.get("ObjectId") or "")
        workload = str(record.get("Workload") or "")
        timestamp = str(record.get("CreationTime") or record.get("CreationDate") or "")
        client_ip = str(record.get("ClientIP") or record.get("ClientIp") or "")
        props = flatten_named_properties(record.get("Parameters"))
        props.update(flatten_named_properties(record.get("ExtendedProperties")))
        props.update(flatten_named_properties(record.get("AffectedItems")))
        props.update(flatten_modified_properties(record.get("ModifiedProperties")))
        audit_details = {key: value for key, value in record.items() if key not in M365_STANDARD_DETAIL_KEYS and isinstance(value, (str, int, float, bool, list, dict))}
        target_names = target_display_names(record.get("Target"))
        serialized = json.dumps({"record": record, "properties": props, "audit_details": audit_details}, ensure_ascii=False, default=str)
        severity = m365_operation_severity(operation, props)
        kind = "m365_audit_event"
        forwarding = str(props.get("ForwardingSmtpAddress") or props.get("ForwardingAddress") or props.get("ForwardTo") or "")
        oauth_scopes: list[str] = []
        permission_text = str(props.get("ConsentAction.Permissions") or "")
        oauth_scopes = extract_oauth_scopes(permission_text)
        oauth_app = (target_names[0] if target_names else "") or str(record.get("ApplicationName") or record.get("AppDisplayName") or audit_details.get("ApplicationName") or audit_details.get("AppDisplayName") or "")
        suspicious_rule_folder = str(props.get("MoveToFolder") or "").strip().lower() in {"conversation history", "rss subscriptions", "deleted items", "junk email", "archive"}
        if forwarding and operation.lower() in {"new-inboxrule", "set-inboxrule", "set-mailbox"}:
            severity = "critical"
            kind = "m365_inbox_forwarding_rule"
        elif operation.strip().lower() in {"new-inboxrule", "set-inboxrule"} and suspicious_rule_folder:
            severity = "high"
            kind = "m365_suspicious_inbox_rule"
        elif operation.strip().lower() in M365_DOWNLOAD_OPERATIONS:
            kind = "m365_file_access_event"
        elif operation.strip().lower() in {"consent to application.", "consent to application"}:
            kind = "m365_oauth_consent"
            dangerous_scopes = {scope.lower() for scope in oauth_scopes} & {"mail.readwrite", "mail.send", "mail.readwrite.shared", "offline_access", "full_access_as_app"}
            if dangerous_scopes:
                severity = "critical"
        elif operation.strip().lower() == "mailitemsaccessed":
            kind = "m365_mail_access_event"
        elif operation.strip().lower() in {"anonymouslinkcreated", "securelinkcreated", "sharinginvitationcreated", "sharingset", "addedtoexternaluser"}:
            kind = "m365_sharing_event"
        elif operation.strip().lower() == "update strongauthenticationmethod":
            kind = "m365_authentication_method_change"
        row = {
            "kind": kind,
            "severity": severity,
            "source_file": str(path),
            "relative_path": relative,
            "source_format": detected_format,
            "record_index": record_index,
            "source_line": source_line,
            "timestamp": timestamp,
            "operation": operation,
            "workload": workload,
            "record_type": record.get("RecordType", ""),
            "user": user,
            "object_id": object_id,
            "client_ip": client_ip,
            "user_agent": str(record.get("UserAgent") or ""),
            "organization_id": str(record.get("OrganizationId") or ""),
            "result_status": str(record.get("ResultStatus") or ""),
            "parameters": props,
            "audit_details": audit_details,
            "target_display_names": target_names,
            "oauth_app_display_name": oauth_app,
            "oauth_scopes": oauth_scopes,
            "mail_access_type": record.get("MailAccessType", ""),
            "source_file_name": record.get("SourceFileName", ""),
            "site_url": record.get("SiteUrl", ""),
            "item_type": record.get("ItemType", ""),
            "sharing_type": record.get("SharingType", ""),
            "target_user_or_group": record.get("TargetUserOrGroupName", record.get("TargetUserOrGroupType", "")),
            "client_info_string": record.get("ClientInfoString", ""),
            "session_id": record.get("SessionId", ""),
            "logon_type": record.get("LogonType", ""),
            "email_indicators": sorted(set(EMAIL_RE.findall(serialized)))[:50],
            "ip_indicators": sorted(set(IP_RE.findall(serialized)))[:50],
            "url_indicators": sorted(set(URL_RE.findall(serialized)))[:50],
            "raw_record": record,
            "answer_candidate": forwarding or oauth_app or str(record.get("SourceFileName") or "") or object_id or operation,
            "manual_next_step": "Unified Audit records are high-value cloud telemetry but must be interpreted by operation semantics. Pivot on user, ClientIP, ObjectId, correlation id and adjacent 5-30 minute events; verify forwarding/consent/sharing records before calling exfiltration.",
        }
        rows.append(row)
        hour = timestamp[:13]
        groups.setdefault((user, client_ip, operation, hour), []).append(row)
    covert_groups: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for row in rows:
        if row.get("operation") not in {"New-InboxRule", "Set-InboxRule"}:
            continue
        props = row.get("parameters") if isinstance(row.get("parameters"), dict) else {}
        name = str(props.get("Name") or "")
        if len(name) != 1:
            continue
        key = (str(row.get("user") or ""), str(props.get("From") or ""), "")
        covert_groups.setdefault(key, []).append(row)
    for (user, sender, folder), group in covert_groups.items():
        if len(group) < 5:
            continue
        ordered = sorted(group, key=lambda row: row.get("timestamp", ""))
        sequence = "".join(str(row.get("parameters", {}).get("Name") or "") for row in ordered)
        if not (sequence.startswith("flag{") or sequence.startswith("CTF{") or len(sequence) >= 12):
            continue
        rows.append({
            "kind": "m365_inbox_rule_covert_sequence",
            "severity": "critical",
            "timestamp": ordered[0].get("timestamp"),
            "user": user,
            "sender_filter": sender,
            "move_to_folder": folder, "move_to_folders": sorted({str(row.get("parameters", {}).get("MoveToFolder") or "") for row in ordered}),
            "rule_count": len(ordered),
            "record_indexes": [row.get("record_index") for row in ordered],
            "reconstructed_text": sequence,
            "source_file": str(path),
            "answer_candidate": sequence,
            "manual_next_step": "Single-character inbox-rule names were concatenated strictly in CreationTime order. Validate ordering/duplicates against the referenced record indexes before treating the reconstructed string as an answer.",
        })
    for (user, client_ip, operation, hour), group in groups.items():
        normalized = operation.strip().lower()
        threshold = 20 if normalized in M365_DOWNLOAD_OPERATIONS else 10
        if len(group) >= threshold:
            rows.append({
                "kind": "m365_audit_burst",
                "severity": "high",
                "timestamp": hour + ":00:00Z" if hour else "",
                "user": user,
                "client_ip": client_ip,
                "operation": operation,
                "event_count": len(group),
                "first_record_index": group[0].get("record_index"),
                "last_record_index": group[-1].get("record_index"),
                "source_file": str(path),
                "answer_candidate": f"{len(group)} x {operation} by {user} from {client_ip}",
                "manual_next_step": "Burst aggregation is a statistical lead. Review individual referenced records for distinct objects, user agents and result status before treating it as automated exfiltration.",
            })
    return rows


def looks_like_m365_audit_file(path: Path) -> bool:
    if not path.is_file() or path.suffix.lower() not in {".json", ".jsonl", ".ndjson", ".csv"}:
        return False
    try:
        sample = path.read_text(encoding="utf-8-sig", errors="replace")[:65536]
    except Exception:
        return False
    return ("AuditData" in sample and ("Operation" in sample or "CreationTime" in sample)) or ("\"Operation\"" in sample and "\"CreationTime\"" in sample and ("\"UserId\"" in sample or "\"UserKey\"" in sample)) or ("\"Operation\"" in sample and "\"Workload\"" in sample and ("\"UserId\"" in sample or "\"ClientIP\"" in sample)) or re.match(r"(?is)\s*CreationDate\s*,\s*UserIds\s*,\s*RecordType\s*,\s*AuditData", sample) is not None
