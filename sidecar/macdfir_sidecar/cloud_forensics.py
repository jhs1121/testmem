from __future__ import annotations

import csv
import hashlib
import io
import json
import tarfile
import re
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
    return rows


def scan_cloud_dataset(root: Path, output_dir: Path) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, Any]] = []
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
    rows_path = output_dir / "cloud_forensics.jsonl"
    write_jsonl(rows_path, rows)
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
        "manual_next_steps": [
            "Inspect non-latest cloud_s3_object_version rows for redacted secrets or removed notes before relying only on current objects.",
            "Start with cloud_s3_object_exposure rows where prefix_collision or sensitive_tokens is true.",
            "AWS wildcard `public*` is not the same as directory `public/`; compare resource pattern and object key exactly.",
            "Do not treat objects containing flag-shaped text as publicly readable unless policy exposure proves it.",
        ],
    }
    (output_dir / "cloud_analyst_handoff.json").write_text(json.dumps(handoff, ensure_ascii=False, indent=2), encoding="utf-8")
    md = ["# Cloud/S3 analyst handoff", "", f"- Rows: `{rows_path}`", f"- Anonymous-readable objects: `{len(exposed)}`", f"- Prefix collisions: `{len(collisions)}`", f"- Exported local objects: `{len(exported)}` under `exported_objects/`", f"- Historical object versions: `{len(historical_versions)}`", f"- Delete markers: `{len(delete_markers)}`", "", "Prioritize rows with `prefix_collision`, sensitive path tokens, non-latest versions or delete markers; validate authorization before fetching live cloud objects."]
    (output_dir / "cloud_analyst_handoff.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    return {"status": "completed", "rows": len(rows), "objects_evaluated": handoff["objects_evaluated"], "anonymous_readable_objects": len(exposed), "prefix_collision_objects": len(collisions), "exported_objects": len(exported), "historical_object_versions": len(historical_versions), "delete_markers": len(delete_markers), "gcp_high_risk_events": handoff["gcp_high_risk_events"], "gcp_iam_bindings": handoff["gcp_iam_bindings"], "gcp_impersonation_events": handoff["gcp_impersonation_events"], "oci_env_rows": handoff["oci_env_rows"], "oci_suspicious_layers": handoff["oci_suspicious_layers"]}


def looks_like_cloud_dataset(path: Path) -> bool:
    if not path.is_dir():
        return False
    try:
        names = {child.name.lower() for child in path.iterdir() if child.is_file()}
    except OSError:
        return False
    return (any("bucket" in name and "policy" in name and name.endswith(".json") for name in names) and any("object" in name and "index" in name and name.endswith(".json") for name in names)) or any("versions" in name and name.endswith(".json") for name in names) or any("activity" in name and "log" in name and name.endswith(".csv") for name in names) or any("iam" in name and "export" in name and name.endswith(".json") for name in names)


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
        conn.commit()
        final = {"output_dir": str(output_dir), "artifact_id": int(cur.lastrowid), **summary}
        update_job(conn, job_id, status="completed", progress=100, message=f"完成，{summary['rows']} 行云分析", result=final)
        return {"job_id": job_id, "status": "completed", **final}
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="云取证分析失败", error=str(exc)[-4000:])
        return {"job_id": job_id, "status": "failed", "error": str(exc)[-4000:]}
