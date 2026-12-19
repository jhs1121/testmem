from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job

DANGEROUS_RIGHTS = {"genericall", "genericwrite", "writeowner", "writedacl", "own", "owns", "allsimplified", "writeproperty", "readgmsapassword", "dcsync", "replicating directory changes all", "replicating directory changes", "administrator", "adminto", "canrdp", "canpsremote", "executedcom", "allowedtoact", "addkeycredentiallink", "writespn", "writeaccountrestrictions", "addmember", "forcechangepassword", "allextendedrights"}
HIGH_VALUE_MARKERS = ("domain admins", "enterprise admins", "administrators", "domain controllers", "krbtgt", "schema admins")


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")


def iter_json_objects(path: Path) -> list[Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return []
    objects: list[Any] = []
    if isinstance(data, dict):
        data_keys = data.get("data")
        if isinstance(data_keys, list):
            objects.extend(data_keys)
        for key in ("users", "groups", "computers", "domains", "gpos", "ous", "containers"):
            value = data.get(key)
            if isinstance(value, list):
                objects.extend(value)
        if not objects and any(key in data for key in ("ObjectIdentifier", "Properties", "Aces", "objectid")):
            objects.append(data)
    elif isinstance(data, list):
        objects.extend(data)
    return objects


def property_value(properties: Any, *names: str) -> str:
    if not isinstance(properties, dict):
        return ""
    lowered = {str(key).lower(): value for key, value in properties.items()}
    for name in names:
        value = lowered.get(name.lower())
        if value not in (None, ""):
            return str(value)
    return ""


def object_identity(item: dict[str, Any]) -> tuple[str, str, str]:
    props = item.get("Properties") or item.get("properties") or {}
    object_id = str(item.get("ObjectIdentifier") or item.get("objectid") or item.get("id") or item.get("ObjectID") or "")
    name = property_value(props, "name", "samaccountname", "distinguishedname") or str(item.get("name") or item.get("label") or object_id)
    object_type = str(item.get("objectType") or item.get("type") or item.get("ObjectType") or item.get("kind") or "")
    return object_id, name, object_type


def looks_like_bloodhound_json(path: Path) -> bool:
    if path.suffix.lower() != ".json" or not path.is_file():
        return False
    try:
        prefix = path.read_text(encoding="utf-8", errors="replace")[:200000]
    except OSError:
        return False
    lowered = prefix.lower()
    return ("bloodhound" in lowered or "sharphound" in lowered or '"aces"' in lowered) and any(token in lowered for token in ('"users"', '"groups"', '"computers"', '"domains"', "objectidentifier", "principal sid"))


def analyze_bloodhound_file(path: Path, source_file: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for item in iter_json_objects(path):
        if not isinstance(item, dict):
            continue
        target_id, target_name, target_type = object_identity(item)
        high_value_target = any(marker in target_name.lower() for marker in HIGH_VALUE_MARKERS)
        props = item.get("Properties") or item.get("properties") or {}
        rows.append({
            "kind": "ad_graph_object",
            "source_file": source_file,
            "object_id": target_id,
            "object_name": target_name,
            "object_type": target_type,
            "enabled": property_value(props, "enabled"),
            "admincount": property_value(props, "admincount"),
            "serviceprincipalnames": property_value(props, "serviceprincipalnames"),
            "highvalue": property_value(props, "highvalue") or high_value_target,
            "certificate_template_name": property_value(props, "certificatetemplatename", "displayname", "cn") or target_name,
            "enrollee_supplies_subject": property_value(props, "enrolleesuppliessubject", "enrolleeSuppliesSubject"),
            "requires_manager_approval": property_value(props, "requiresmanagerapproval", "requiresManagerApproval"),
            "authorized_signatures": property_value(props, "authorizedsignatures", "authorizedSignatures"),
            "extended_key_usage": property_value(props, "extendedkeyusage", "eku", "pkiextendedkeyusage"),
            "schema_version": property_value(props, "schemaversion", "mspkicertificatetemplateversion"),
        })
        enrollee_supplies = str(property_value(props, "enrolleesuppliessubject", "enrolleeSuppliesSubject")).lower() in {"true", "1", "yes"}
        manager_approval = str(property_value(props, "requiresmanagerapproval", "requiresManagerApproval")).lower() in {"true", "1", "yes"}
        eku_text = property_value(props, "extendedkeyusage", "eku", "pkiextendedkeyusage").lower()
        object_type_lower = target_type.lower()
        templateish = "cert" in object_type_lower or "template" in target_name.lower() or bool(enrollee_supplies or eku_text)
        if templateish and enrollee_supplies and not manager_approval and any(token in eku_text for token in ("client authentication", "clientauthentication", "1.3.6.1.5.5.7.3.2", "any purpose", "2.5.29.37.0")):
            rows.append({
                "kind": "adcs_esc1_template_lead",
                "severity": "critical",
                "source_file": source_file,
                "object_id": target_id,
                "template_name": target_name,
                "extended_key_usage": property_value(props, "extendedkeyusage", "eku", "pkiextendedkeyusage"),
                "manual_next_step": "Potential ESC1 pattern: enrollee supplies subject, client-authentication-capable EKU and no manager approval. This static graph lead still requires enrollment rights, CA publication and template security descriptors before exploitation; validate those rows before claiming domain escalation.",
            })
        aces = item.get("Aces") or item.get("aces") or []
        for ace in aces if isinstance(aces, list) else []:
            if not isinstance(ace, dict):
                continue
            right = str(ace.get("RightName") or ace.get("rightname") or ace.get("Right") or ace.get("right") or "")
            principal = str(ace.get("PrincipalSID") or ace.get("principal sid") or ace.get("Principal") or ace.get("principal") or "")
            principal_type = str(ace.get("PrincipalType") or ace.get("principaltype") or "")
            normalized = right.lower().replace("_", "").replace(" ", "")
            dangerous = normalized in {value.replace(" ", "") for value in DANGEROUS_RIGHTS} or "replicatingdirectorychanges" in normalized
            attack_primitive = "resource_based_constrained_delegation" if normalized in {"allowedtoact", "writeaccountrestrictions"} else "shadow_credentials" if normalized == "addkeycredentiallink" else "account_takeover" if normalized in {"forcechangepassword", "addmember"} else "kerberoast_or_spn_abuse" if normalized == "writespn" else "object_control"
            rows.append({
                "kind": "ad_graph_control_relation",
                "attack_primitive": attack_primitive,
                "severity": "critical" if dangerous and high_value_target else "high" if dangerous else "medium",
                "source_file": source_file,
                "principal": principal,
                "principal_type": principal_type,
                "right": right,
                "target_id": target_id,
                "target_name": target_name,
                "target_type": target_type,
                "high_value_target": high_value_target,
                "dangerous_right": dangerous,
                "relation_sha256": hashlib.sha256(f"{principal}|{right}|{target_id}".encode()).hexdigest(),
                "manual_next_step": "Graph edge extracted from BloodHound/SharpHound JSON. Validate object names/SIDs in the same dataset before treating a control path as exploitable; prioritize ReadGMSAPassword, WriteDacl/WriteOwner/GenericAll and replication rights against high-value targets. For AllowedToAct/WriteAccountRestrictions verify msDS-AllowedToActOnBehalfOfOtherIdentity; for AddKeyCredentialLink verify msDS-KeyCredentialLink and DC Kerberos PKINIT support; edges are leads, not proof of successful exploitation.",
            })
        edges = item.get("Edges") or item.get("edges") or []
        for edge in edges if isinstance(edges, list) else []:
            if not isinstance(edge, dict):
                continue
            rows.append({
                "kind": "ad_graph_edge",
                "source_file": source_file,
                "source": edge.get("source") or edge.get("Source") or "",
                "target": edge.get("target") or edge.get("Target") or "",
                "edge_type": edge.get("type") or edge.get("label") or edge.get("kind") or "",
                "manual_next_step": "Explicit graph edge exported without exploitation validation. Pivot through connected identities and high-value targets manually.",
            })
    return rows


def scan_ad_graph_root(root: Path, output_dir: Path) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, Any]] = []
    files = sorted(root.rglob("*.json")) if root.is_dir() else [root]
    for path in files[:200]:
        if not looks_like_bloodhound_json(path):
            continue
        source = str(path.relative_to(root)) if root.is_dir() and str(path).startswith(str(root)) else path.name
        rows.extend(analyze_bloodhound_file(path, source))
    rows_path = output_dir / "ad_graph_forensics.jsonl"
    write_jsonl(rows_path, rows)
    relations = [row for row in rows if row.get("kind") == "ad_graph_control_relation"]
    high_value = [row for row in relations if row.get("high_value_target")]
    dangerous = [row for row in relations if row.get("dangerous_right")]
    adcs_leads = [row for row in rows if row.get("kind") == "adcs_esc1_template_lead"]
    handoff = output_dir / "ad_graph_analyst_handoff.md"
    handoff.write_text(
        "# Active Directory graph analyst handoff\n\n"
        f"- rows: `{rows_path}`\n"
        f"- objects: `{sum(1 for row in rows if row.get('kind') == 'ad_graph_object')}`\n"
        f"- control relations: `{len(relations)}`; dangerous: `{len(dangerous)}`; high-value-target relations: `{len(high_value)}`; ADCS ESC1 leads: `{len(adcs_leads)}`\n"
        "- These are graph leads, not proof of exploitability. Correlate exact SIDs/names in object rows, check whether principals are enabled, then pivot into event logs, credential artifacts and replication traffic.\n",
        encoding="utf-8",
    )
    return {"status": "completed", "rows": len(rows), "objects": sum(1 for row in rows if row.get("kind") == "ad_graph_object"), "control_relations": len(relations), "dangerous_relations": len(dangerous), "high_value_relations": len(high_value), "adcs_esc1_leads": len(adcs_leads), "rows_path": str(rows_path), "handoff_path": str(handoff)}


def looks_like_ad_graph_dataset(path: Path) -> bool:
    if path.is_file():
        return looks_like_bloodhound_json(path)
    if not path.is_dir():
        return False
    try:
        return any(looks_like_bloodhound_json(child) for child in list(path.rglob("*.json"))[:100])
    except OSError:
        return False


def run_ad_graph_scan(case_path: str, evidence_id: int) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    root_path = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "adgraph:scan", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    try:
        result = scan_ad_graph_root(root_path, output_dir)
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="AD graph 解析失败", error=str(exc)[-2000:])
        return {"job_id": job_id, "status": "failed", "error": str(exc)[-2000:]}
    artifact_ids = []
    if result.get("status") == "completed":
        for artifact_type, name, artifact_path, count in [
            ("ad_graph_forensics", "Active Directory Graph Relations", Path(result["rows_path"]), int(result.get("rows") or 0)),
            ("analyst_handoff", "AD Graph Analyst Handoff", Path(result["handoff_path"]), 1),
        ]:
            cur = conn.execute(
                "INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (case_id, evidence_id, job_id, artifact_type, "bloodhound-json", name, count, str(artifact_path), utc_now(), json.dumps({"dangerous_relations": result.get("dangerous_relations")}, ensure_ascii=False)),
            )
            artifact_ids.append(int(cur.lastrowid))
        conn.commit()
    result.update({"job_id": job_id, "artifact_ids": artifact_ids})
    update_job(conn, job_id, status="completed", progress=100, message="AD graph 解析完成", result=result)
    audit(conn, "adgraph.scan", {"job_id": job_id, "rows": result.get("rows", 0)})
    return result
