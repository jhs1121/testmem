from __future__ import annotations

import hashlib
import json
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
    return {"status": "completed", "rows": len(rows), "objects_evaluated": handoff["objects_evaluated"], "anonymous_readable_objects": len(exposed), "prefix_collision_objects": len(collisions), "exported_objects": len(exported), "historical_object_versions": len(historical_versions), "delete_markers": len(delete_markers)}


def looks_like_cloud_dataset(path: Path) -> bool:
    if not path.is_dir():
        return False
    try:
        names = {child.name.lower() for child in path.iterdir() if child.is_file()}
    except OSError:
        return False
    return (any("bucket" in name and "policy" in name and name.endswith(".json") for name in names) and any("object" in name and "index" in name and name.endswith(".json") for name in names)) or any("versions" in name and name.endswith(".json") for name in names)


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
