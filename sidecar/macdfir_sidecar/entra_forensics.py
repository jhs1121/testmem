"""Microsoft Entra ID sign-in log forensic analysis.

Parses Graph signIn exports and Azure diagnostic NDJSON, then builds
manual-review rows for legacy/single-factor authentication, failure bursts,
success-after-failure and impossible-travel leads. Geographic inference is
explicitly heuristic and never represented as proof.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import math
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
LEGACY_CLIENTS = {"exchange activesync", "imap4", "pop3", "smtp", "older office", "office 2010", "office 2013"}


def parse_time(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        text = str(value).replace("Z", "+00:00")
        text = re.sub(r"(\.\d{6})\d+", r"\1", text)
        parsed = datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except Exception:
        return None


def iso(value: Any) -> str:
    parsed = parse_time(value)
    return parsed.isoformat().replace("+00:00", "Z") if parsed else str(value or "")


def normalize_signin(obj: dict[str, Any], outer: dict[str, Any] | None = None) -> dict[str, Any]:
    outer = outer or {}
    if isinstance(obj.get("properties"), dict):
        merged = dict(obj["properties"])
        for key in ["time", "category", "tenantId", "operationName", "resultType"]:
            if key in obj:
                merged["diagnostic_" + key] = obj[key]
        if "createdDateTime" not in merged and obj.get("time"):
            merged["createdDateTime"] = obj["time"]
        return merged
    merged = dict(obj)
    if isinstance(merged.get("AuditData"), str):
        try:
            inner = json.loads(merged["AuditData"])
            if isinstance(inner, dict):
                inner.update({key: value for key, value in merged.items() if key != "AuditData" and key not in inner})
                merged = inner
        except Exception:
            pass
    return merged


def parse_signin_records(path: Path, max_bytes: int = 256 * 1024 * 1024) -> tuple[list[tuple[dict[str, Any], int]], str]:
    try:
        if path.stat().st_size > max_bytes:
            return [], "file too large"
        text = path.read_text(encoding="utf-8-sig", errors="replace")
    except Exception as exc:
        return [], str(exc)[:300]
    stripped = text.lstrip()
    rows: list[tuple[dict[str, Any], int]] = []
    if path.suffix.lower() == ".csv":
        try:
            for index, row in enumerate(csv.DictReader(io.StringIO(text)), 1):
                record = normalize_signin(dict(row), dict(row))
                if not record.get("createdDateTime") and record.get("Date"):
                    record["createdDateTime"] = record.get("Date")
                if not record.get("userPrincipalName") and record.get("UserPrincipalName"):
                    record["userPrincipalName"] = record.get("UserPrincipalName")
                if not record.get("ipAddress") and record.get("IPAddress"):
                    record["ipAddress"] = record.get("IPAddress")
                if not record.get("appDisplayName") and record.get("Application"):
                    record["appDisplayName"] = record.get("Application")
                if record.get("Location") and not isinstance(record.get("location"), dict):
                    location_text = str(record.get("Location"))
                    country = location_text.rsplit(",", 1)[-1].strip() if "," in location_text else location_text.strip()
                    city = location_text.rsplit(",", 1)[0].strip() if "," in location_text else ""
                    record["location"] = {"city": city, "countryOrRegion": country}
                if record.get("Status") and not isinstance(record.get("status"), dict):
                    status_text = str(record.get("Status"))
                    record["status"] = {"errorCode": 0 if status_text.lower() in {"success", "succeeded", "0"} else 1, "failureReason": "" if status_text.lower() in {"success", "succeeded", "0"} else status_text}
                if record.get("DeviceDetail") and not record.get("deviceDetail"):
                    parts = [part.strip() for part in str(record.get("DeviceDetail")).split("/", 1)]
                    record["deviceDetail"] = {"operatingSystem": parts[0], "browser": parts[1] if len(parts) > 1 else ""}
                    record["clientAppUsed"] = "Browser" if len(parts) > 1 and parts[1] else str(record.get("DeviceDetail"))
                if record.get("createdDateTime") or record.get("userPrincipalName"):
                    rows.append((record, index))
            if rows:
                return rows, "csv"
        except Exception:
            pass
    try:
        obj = json.loads(text)
        candidates = obj if isinstance(obj, list) else obj.get("value") if isinstance(obj, dict) and isinstance(obj.get("value"), list) else [obj] if isinstance(obj, dict) else []
        for index, item in enumerate(candidates, 1):
            if isinstance(item, dict):
                record = normalize_signin(item, item)
                if record.get("createdDateTime") or record.get("userPrincipalName"):
                    rows.append((record, index))
        if rows:
            return rows, "json-array" if isinstance(obj, list) else "graph-json"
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
            record = normalize_signin(item, item)
            if record.get("createdDateTime") or record.get("userPrincipalName"):
                rows.append((record, line_number))
    return rows, "ndjson" if rows else "unrecognized"


def looks_like_entra_signin_file(path: Path) -> bool:
    if not path.is_file() or path.suffix.lower() not in {".json", ".jsonl", ".ndjson", ".csv"}:
        return False
    try:
        sample = path.read_text(encoding="utf-8-sig", errors="replace")[:65536]
    except Exception:
        return False
    lowered = sample.lower()
    return ("userprincipalname" in lowered and "createddatetime" in lowered and ("ipaddress" in lowered or "signinlogs" in sample or "signIns" in sample)) or ("userprincipalname" in lowered and "ipaddress" in lowered and re.search(r"(?im)^date\s*,\s*userprincipalname\s*,\s*ipaddress", sample) is not None)


def haversine_km(a: dict[str, Any], b: dict[str, Any]) -> float | None:
    try:
        lat1 = float(a.get("geoCoordinates", {}).get("latitude"))
        lon1 = float(a.get("geoCoordinates", {}).get("longitude"))
        lat2 = float(b.get("geoCoordinates", {}).get("latitude"))
        lon2 = float(b.get("geoCoordinates", {}).get("longitude"))
    except Exception:
        return None
    radius = 6371.0
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    h = math.sin(dphi / 2) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2) ** 2
    return 2 * radius * math.asin(math.sqrt(h))


def signin_row(record: dict[str, Any], path: Path, root: Path, index: int, line: int, detected_format: str) -> dict[str, Any]:
    status = record.get("status") if isinstance(record.get("status"), dict) else {}
    error_code = status.get("errorCode", record.get("resultType", ""))
    try:
        error_number = int(error_code)
    except Exception:
        error_number = 0 if str(error_code) in {"0", "None", ""} else -1
    client = str(record.get("clientAppUsed") or "")
    auth_requirement = str(record.get("authenticationRequirement") or "")
    risk = str(record.get("riskLevelDuringSignIn") or record.get("riskLevelAggregated") or "")
    location = record.get("location") if isinstance(record.get("location"), dict) else {}
    severity = "info"
    kind = "entra_signin_event"
    reasons = []
    if error_number != 0:
        severity = "medium"
        reasons.append("failed sign-in")
    auth_protocol = str(record.get("authenticationProtocol") or record.get("authenticationFlowType") or "")
    if auth_protocol.strip().lower() in {"devicecode", "device code", "device_code"}:
        kind = "entra_device_code_signin"
        severity = "critical" if error_number == 0 else "high"
        reasons.append("device-code authentication flow")
    elif client.strip().lower() in LEGACY_CLIENTS:
        severity = "high"
        kind = "entra_legacy_auth_signin"
        reasons.append("legacy authentication client")
    if error_number == 0 and auth_requirement.lower().startswith("singlefactor"):
        severity = max(severity, "medium") if severity != "high" else severity
        reasons.append("successful single-factor authentication")
    if risk.lower() not in {"", "none", "unknown"}:
        severity = "high"
        reasons.append("risky sign-in marker")
    relative = str(path.relative_to(root)) if root.is_dir() and str(path).startswith(str(root)) else path.name
    return {
        "kind": kind,
        "severity": severity,
        "severity_reasons": reasons,
        "source_file": str(path),
        "relative_path": relative,
        "source_format": detected_format,
        "record_index": index,
        "source_line": line,
        "timestamp": iso(record.get("createdDateTime") or record.get("time")),
        "id": record.get("id", ""),
        "correlation_id": record.get("correlationId", ""),
        "session_id": record.get("sessionId", "") or record.get("uniqueSessionIdentifier", ""),
        "unique_token_identifier": record.get("uniqueTokenIdentifier", ""),
        "incoming_token_type": record.get("incomingTokenType", ""),
        "authentication_requirement_policies": record.get("authenticationRequirementPolicies", []),
        "conditional_access_status": record.get("conditionalAccessStatus", ""),
        "user_principal_name": record.get("userPrincipalName", ""),
        "user_display_name": record.get("userDisplayName", ""),
        "user_id": record.get("userId", ""),
        "app_display_name": record.get("appDisplayName", ""),
        "app_id": record.get("appId", ""),
        "resource_display_name": record.get("resourceDisplayName", ""),
        "resource_id": record.get("resourceId", ""),
        "token_issuer_type": record.get("tokenIssuerType", ""),
        "home_account_id": record.get("homeAccountId", ""),
        "original_request_id": record.get("originalRequestId", ""),
        "ip_address": record.get("ipAddress", ""),
        "client_app_used": client,
        "user_agent": record.get("userAgent", ""),
        "device_detail": record.get("deviceDetail", {}),
        "authentication_requirement": auth_requirement,
        "authentication_protocol": auth_protocol,
        "authentication_details": record.get("authenticationDetails", []),
        "conditional_access_status": record.get("conditionalAccessStatus", ""),
        "is_interactive": record.get("isInteractive", ""),
        "risk_level": risk,
        "status": status,
        "error_code": error_code,
        "location": location,
        "country": location.get("countryOrRegion", ""),
        "city": location.get("city", ""),
        "raw_record": record,
        "answer_candidate": record.get("userPrincipalName") or record.get("ipAddress") or "",
        "manual_next_step": "Pivot on correlationId, userPrincipalName, IP, app, clientAppUsed and authenticationDetails. Sign-in success alone does not prove mailbox/data access; correlate with Unified Audit MailItemsAccessed, inbox-rule, sharing and download events.",
    }


def analyze_entra_signin_file(path: Path, root: Path) -> list[dict[str, Any]]:
    records, detected_format = parse_signin_records(path)
    rows: list[dict[str, Any]] = []
    normalized: list[dict[str, Any]] = []
    for index, (record, line) in enumerate(records, 1):
        row = signin_row(record, path, root, index, line, detected_format)
        rows.append(row)
        normalized.append(row)
    by_user: dict[str, list[dict[str, Any]]] = {}
    for row in normalized:
        by_user.setdefault(str(row.get("user_principal_name") or ""), []).append(row)
    for user, user_rows in by_user.items():
        ordered = sorted((row for row in user_rows if parse_time(row.get("timestamp"))), key=lambda row: parse_time(row.get("timestamp")) or datetime.min.replace(tzinfo=timezone.utc))
        for before, after in zip(ordered, ordered[1:]):
            t1 = parse_time(before.get("timestamp"))
            t2 = parse_time(after.get("timestamp"))
            if not t1 or not t2 or before.get("country") == after.get("country") or not before.get("country") or not after.get("country"):
                continue
            hours = (t2 - t1).total_seconds() / 3600
            if hours < 0 or hours > 6:
                continue
            distance = haversine_km(before.get("location") or {}, after.get("location") or {})
            required_speed = distance / hours if distance and hours > 0 else None
            impossible = bool(distance and required_speed and required_speed > 900) or hours <= 2
            if impossible:
                rows.append({
                    "kind": "entra_impossible_travel_lead",
                    "severity": "critical" if str(before.get("error_code")) in {"0", 0} and str(after.get("error_code")) in {"0", 0} else "high",
                    "timestamp": after.get("timestamp"),
                    "user_principal_name": user,
                    "first_signin": {"timestamp": before.get("timestamp"), "country": before.get("country"), "city": before.get("city"), "ip": before.get("ip_address"), "record_index": before.get("record_index"), "error_code": before.get("error_code")},
                    "second_signin": {"timestamp": after.get("timestamp"), "country": after.get("country"), "city": after.get("city"), "ip": after.get("ip_address"), "record_index": after.get("record_index"), "error_code": after.get("error_code")},
                    "elapsed_hours": round(hours, 3),
                    "distance_km": round(distance, 1) if distance else None,
                    "required_speed_kmh": round(required_speed, 1) if required_speed else None,
                    "source_file": str(path),
                    "answer_candidate": f"{user}: {before.get('country')}→{after.get('country')} in {round(hours,2)}h",
                    "manual_next_step": "Impossible travel is heuristic: VPNs, satellite egress and incomplete location data cause false positives. Review exact error codes, auth methods, device details and whether both events succeeded before attribution.",
                })
    groups: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for row in normalized:
        try:
            error_number = int(row.get("error_code") or 0)
        except Exception:
            error_number = 0
        if error_number == 0:
            continue
        hour = str(row.get("timestamp", ""))[:13]
        groups.setdefault((str(row.get("user_principal_name") or ""), str(row.get("ip_address") or ""), hour), []).append(row)
    for (user, ip, hour), failures in groups.items():
        if len(failures) < 4:
            continue
        success = None
        failure_end = max(parse_time(row.get("timestamp")) for row in failures if parse_time(row.get("timestamp")))
        for candidate in normalized:
            if candidate.get("user_principal_name") != user or candidate.get("ip_address") != ip:
                continue
            try:
                if int(candidate.get("error_code") or 0) != 0:
                    continue
            except Exception:
                continue
            success_time = parse_time(candidate.get("timestamp"))
            if success_time and failure_end and 0 <= (success_time - failure_end).total_seconds() <= 3600:
                success = candidate
                break
        rows.append({
            "kind": "entra_success_after_failure_burst" if success else "entra_failure_burst",
            "severity": "critical" if success else "high",
            "timestamp": success.get("timestamp") if success else failures[-1].get("timestamp"),
            "user_principal_name": user,
            "ip_address": ip,
            "failure_count": len(failures),
            "failure_record_indexes": [row.get("record_index") for row in failures[:50]],
            "success_record_index": success.get("record_index") if success else "",
            "source_file": str(path),
            "answer_candidate": f"{len(failures)} failures then success for {user} from {ip}" if success else f"{len(failures)} failures for {user} from {ip}",
            "manual_next_step": "Failure bursts followed by success are strong investigation leads, but verify whether failures are password errors, MFA denial/interruption, client misconfiguration or conditional access blocks using exact errorCode/failureReason.",
        })
        if success:
            first_failure_time = min(parse_time(row.get("timestamp")) for row in failures if parse_time(row.get("timestamp")))
            prior_successes = []
            for candidate in normalized:
                if candidate.get("user_principal_name") != user:
                    continue
                try:
                    if int(candidate.get("error_code") or 0) != 0:
                        continue
                except Exception:
                    continue
                candidate_time = parse_time(candidate.get("timestamp"))
                if candidate_time and first_failure_time and candidate_time < first_failure_time:
                    prior_successes.append(candidate)
            baseline = sorted(prior_successes, key=lambda row: row.get("timestamp", ""))[-1] if prior_successes else {}
            success_device = success.get("device_detail") if isinstance(success.get("device_detail"), dict) else {}
            baseline_device = baseline.get("device_detail") if isinstance(baseline.get("device_detail"), dict) else {}
            device_changed = bool(success_device and baseline_device and success_device != baseline_device)
            rows.append({
                "kind": "entra_initial_access_compromise_lead",
                "severity": "critical",
                "timestamp": success.get("timestamp"),
                "user_principal_name": user,
                "attacker_ip": ip,
                "attacker_country": success.get("country"),
                "attacker_device": success_device,
                "failure_count": len(failures),
                "first_failure_time": iso(first_failure_time) if first_failure_time else failures[0].get("timestamp"),
                "failure_record_indexes": [row.get("record_index") for row in failures[:50]],
                "success_record_index": success.get("record_index"),
                "baseline_ip": baseline.get("ip_address", ""),
                "baseline_country": baseline.get("country", ""),
                "baseline_device": baseline_device,
                "baseline_record_index": baseline.get("record_index", ""),
                "ip_changed_from_baseline": bool(baseline.get("ip_address") and baseline.get("ip_address") != ip),
                "country_changed_from_baseline": bool(baseline.get("country") and baseline.get("country") != success.get("country")),
                "device_changed_from_baseline": device_changed,
                "source_file": str(path),
                "answer_candidate": f"{user} compromised from {ip} at {success.get('timestamp')}",
                "manual_next_step": "This is the strongest sign-in-only initial-access lead: repeated failures from one IP followed by success that differs from the user's baseline. Logs do not reveal how the password was originally obtained; distinguish password guessing/phishing/reuse only if error codes, auth details or external evidence support it.",
            })
    spray_groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for row in normalized:
        try:
            error_number = int(row.get("error_code") or 0)
        except Exception:
            error_number = 0
        if error_number == 0:
            continue
        hour = str(row.get("timestamp", ""))[:13]
        spray_groups.setdefault((str(row.get("ip_address") or ""), hour), []).append(row)
    for (ip, hour), failures in spray_groups.items():
        users = sorted({str(row.get("user_principal_name") or "") for row in failures if row.get("user_principal_name")})
        if not ip or len(users) < 5:
            continue
        error_codes = sorted({str(row.get("error_code") or "") for row in failures})
        rows.append({
            "kind": "entra_password_spray",
            "severity": "critical" if len(users) >= 8 else "high",
            "timestamp": min(str(row.get("timestamp") or "") for row in failures),
            "ip_address": ip,
            "target_user_count": len(users),
            "target_users": users,
            "failure_count": len(failures),
            "error_codes": error_codes,
            "failure_record_indexes": [row.get("record_index") for row in failures[:100]],
            "source_file": str(path),
            "answer_candidate": f"password spray from {ip} against {len(users)} users",
            "manual_next_step": "Password-spray aggregation is behavioral evidence. Validate errorCode semantics, time spread, user targeting and whether a single password/few attempts pattern is present; do not treat shared corporate egress as proof by itself.",
        })
    session_groups: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for row in normalized:
        try:
            error_number = int(row.get("error_code") or 0)
        except Exception:
            error_number = 0
        if error_number != 0 or not row.get("session_id"):
            continue
        key = (str(row.get("user_principal_name") or ""), str(row.get("ip_address") or ""), str(row.get("session_id") or ""))
        session_groups.setdefault(key, []).append(row)
    for (user, ip, session_id), events in session_groups.items():
        apps = sorted({str(row.get("app_display_name") or row.get("resource_display_name") or "") for row in events if row.get("app_display_name") or row.get("resource_display_name")})
        if len(apps) < 3 or len(events) < 3:
            continue
        single_factor = any("singlefactor" in str(row.get("authentication_requirement") or "").lower() for row in events)
        ca_statuses = sorted({str(row.get("conditional_access_status") or "") for row in events if row.get("conditional_access_status")})
        incoming_tokens = sorted({str(row.get("incoming_token_type") or "") for row in events if row.get("incoming_token_type")})
        severity = "critical" if single_factor and len(apps) >= 5 else "high"
        rows.append({
            "kind": "entra_session_token_reuse_expansion",
            "severity": severity,
            "timestamp": min(str(row.get("timestamp") or "") for row in events),
            "user_principal_name": user,
            "ip_address": ip,
            "session_id": session_id,
            "application_count": len(apps),
            "applications": apps,
            "event_count": len(events),
            "single_factor_authentication": single_factor,
            "conditional_access_statuses": ca_statuses,
            "incoming_token_types": incoming_tokens,
            "record_indexes": [row.get("record_index") for row in sorted(events, key=lambda item: item.get("timestamp", ""))[:100]],
            "source_file": str(path),
            "answer_candidate": f"session {session_id} expanded to {len(apps)} apps from {ip}",
            "manual_next_step": "Same-session cross-application expansion is a token/session-reuse investigative lead, not proof of theft. Validate sessionId semantics, CA policy status, token type, device continuity and whether legitimate single-sign-on can explain the applications before containment.",
        })
        token_text = " ".join(incoming_tokens).lower()
        app_ids = sorted({str(row.get("app_id") or "") for row in events if row.get("app_id")})
        resource_ids = sorted({str(row.get("resource_id") or "") for row in events if row.get("resource_id")})
        foci_token_evidence = any(token in token_text for token in ("refreshtoken", "primaryrefreshtoken", "prt")) or any("refresh" in str(row.get("incoming_token_type") or "").lower() for row in events)
        if foci_token_evidence and (len(app_ids) >= 2 or len(resource_ids) >= 2):
            rows.append({
                "kind": "entra_foci_token_reuse_lead",
                "severity": "critical",
                "timestamp": min(str(row.get("timestamp") or "") for row in events),
                "user_principal_name": user,
                "ip_address": ip,
                "session_id": session_id,
                "application_count": len(apps),
                "applications": apps,
                "app_ids": app_ids,
                "resource_ids": resource_ids,
                "incoming_token_types": incoming_tokens,
                "record_indexes": [row.get("record_index") for row in sorted(events, key=lambda item: item.get("timestamp", ""))[:100]],
                "source_file": str(path),
                "answer_candidate": f"possible FOCI refresh-token reuse across {len(app_ids) or len(resource_ids)} clients/resources",
                "manual_next_step": "FOCI/token-family reuse is a specialized hypothesis. Validate incomingTokenType, appId/resourceId transitions, device/session continuity and Microsoft token semantics; ordinary SSO can also span applications and is not proof of token theft.",
            })
    failure_events = []
    success_events = []
    for row in normalized:
        try:
            error_number = int(row.get("error_code") or 0)
        except Exception:
            error_number = 0
        (failure_events if error_number else success_events).append(row)
    if normalized:
        error_counts = Counter(str(row.get("error_code") or "") for row in failure_events)
        ip_counts = Counter(str(row.get("ip_address") or "") for row in failure_events if row.get("ip_address"))
        ua_counts = Counter(str(row.get("user_agent") or "") for row in failure_events if row.get("user_agent"))
        target_users = sorted({str(row.get("user_principal_name") or "") for row in failure_events if row.get("user_principal_name")})
        spray_rows = [row for row in rows if row.get("kind") == "entra_password_spray"]
        spray_ips = {str(row.get("ip_address") or "") for row in spray_rows}
        burst_success_indexes = {row.get("success_record_index") for row in rows if row.get("kind") == "entra_success_after_failure_burst" and row.get("success_record_index")}
        spray_start_dt = min((parse_time(row.get("timestamp")) for row in spray_rows if parse_time(row.get("timestamp"))), default=None)
        first_failure_dt = min((parse_time(row.get("timestamp")) for row in failure_events if parse_time(row.get("timestamp"))), default=None)
        compromised = []
        for success in success_events:
            ip = str(success.get("ip_address") or "")
            success_time = parse_time(success.get("timestamp"))
            explicit_burst_success = success.get("record_index") in burst_success_indexes
            attacker_ip_success = ip in spray_ips and spray_start_dt and success_time and success_time >= spray_start_dt
            if explicit_burst_success or attacker_ip_success:
                compromised.append(success)
        compromised.sort(key=lambda row: row.get("timestamp", ""))
        first_compromise = compromised[0] if compromised else {}
        rows.append({
            "kind": "entra_signin_attack_summary",
            "severity": "critical" if compromised else "high" if rows else "info",
            "timestamp": iso(first_failure_dt) if first_failure_dt else min(str(row.get("timestamp") or "") for row in normalized),
            "event_count": len(normalized),
            "failure_count": len(failure_events),
            "success_count": len(success_events),
            "most_common_failure_error_code": error_counts.most_common(1)[0][0] if error_counts else "",
            "failure_error_counts": dict(error_counts.most_common(20)),
            "smart_lockout_count": error_counts.get("50053", 0),
            "top_failure_ip": ip_counts.most_common(1)[0][0] if ip_counts else "",
            "top_failure_ip_count": ip_counts.most_common(1)[0][1] if ip_counts else 0,
            "failure_ip_counts": dict(ip_counts.most_common(20)),
            "predominant_failure_user_agent": ua_counts.most_common(1)[0][0] if ua_counts else "",
            "target_user_count": len(target_users),
            "target_users": target_users[:200],
            "first_failure_time": iso(first_failure_dt) if first_failure_dt else "",
            "first_spray_failure_time": iso(spray_start_dt) if spray_start_dt else "",
            "suspected_compromised_users": sorted({str(row.get("user_principal_name") or "") for row in compromised}),
            "first_suspected_compromise": {"timestamp": first_compromise.get("timestamp", ""), "user": first_compromise.get("user_principal_name", ""), "ip": first_compromise.get("ip_address", ""), "app": first_compromise.get("app_display_name", ""), "record_index": first_compromise.get("record_index", "")},
            "source_file": str(path),
            "answer_candidate": f"error={error_counts.most_common(1)[0][0] if error_counts else ''}; ip={ip_counts.most_common(1)[0][0] if ip_counts else ''}; users={len(target_users)}; compromised={','.join(sorted({str(row.get('user_principal_name') or '') for row in compromised}))}",
            "manual_next_step": "This aggregate is designed for analyst pivoting: validate exact ResultType/error semantics, exclude normal corporate egress, and inspect first successful events plus downstream app/resource activity before treating a user as compromised.",
        })
    rows.sort(key=lambda row: row.get("timestamp", ""))
    return rows


def scan_entra_files(root: Path, output_dir: Path, max_files: int = 100) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    output_dir.mkdir(parents=True, exist_ok=True)
    files: list[Path] = []
    if root.is_file() and looks_like_entra_signin_file(root):
        files = [root]
    elif root.is_dir():
        for pattern in ("*.json", "*.jsonl", "*.ndjson", "*.csv"):
            for candidate in sorted(root.rglob(pattern)):
                if len(files) >= max_files:
                    break
                if looks_like_entra_signin_file(candidate):
                    files.append(candidate)
    rows: list[dict[str, Any]] = []
    for path in files:
        rows.extend(analyze_entra_signin_file(path, root if root.is_dir() else path.parent))
    rows.sort(key=lambda row: row.get("timestamp", ""))
    rows_path = output_dir / "entra_signin_forensics.jsonl"
    with rows_path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
    handoff = output_dir / "entra_signin_analyst_handoff.md"
    impossible = [row for row in rows if row.get("kind") == "entra_impossible_travel_lead"]
    bursts = [row for row in rows if row.get("kind") in {"entra_failure_burst", "entra_success_after_failure_burst"}]
    lines = [
        "# Entra sign-in analyst handoff",
        "",
        f"- JSONL rows: `{rows_path}`",
        f"- sign-in files: `{len(files)}`; events `{sum(1 for row in rows if row.get('kind') in {'entra_signin_event','entra_legacy_auth_signin','entra_device_code_signin'})}`; impossible-travel leads `{len(impossible)}`; failure/success bursts `{len(bursts)}`",
        "",
        "Rows preserve source file, record index/line, correlationId, raw record, authentication details and exact error codes. Impossible travel and bursts are heuristic leads; validate VPN/egress, error semantics and downstream Unified Audit activity before attribution.",
        "",
        "## Impossible travel leads",
    ]
    for row in impossible[:50]:
        lines.append(f"- `{row.get('user_principal_name')}` {row.get('first_signin', {}).get('country')}→{row.get('second_signin', {}).get('country')} in `{row.get('elapsed_hours')}h`, speed `{row.get('required_speed_kmh')}` km/h")
    lines.append("\n## Failure/success bursts")
    for row in bursts[:50]:
        lines.append(f"- `{row.get('timestamp')}` `{row.get('user_principal_name')}` `{row.get('ip_address')}` failures `{row.get('failure_count')}` kind `{row.get('kind')}`")
    handoff.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return rows, {"rows": len(rows), "files": len(files), "impossible_travel_rows": len(impossible), "failure_burst_rows": len(bursts), "initial_access_rows": sum(1 for row in rows if row.get("kind") == "entra_initial_access_compromise_lead"), "password_spray_rows": sum(1 for row in rows if row.get("kind") == "entra_password_spray"), "session_reuse_rows": sum(1 for row in rows if row.get("kind") == "entra_session_token_reuse_expansion"), "foci_token_reuse_rows": sum(1 for row in rows if row.get("kind") == "entra_foci_token_reuse_lead"), "attack_summary_rows": sum(1 for row in rows if row.get("kind") == "entra_signin_attack_summary"), "rows_path": str(rows_path), "handoff_md": str(handoff)}

DIRECTORY_CRITICAL_OPERATIONS = {
    "add service principal credentials", "add owner to service principal", "add owner to application",
    "add app role assignment", "set federation settings on domain", "add federation domain",
}
DIRECTORY_HIGH_OPERATIONS = {
    "add application", "add service principal", "reset user password", "change user password", "invite external user",
    "add authentication method", "user registered security info", "update dynamic group", "delete conditional access policy",
}


def unwrap_audit_record(obj: dict[str, Any]) -> dict[str, Any]:
    if isinstance(obj.get("properties"), dict):
        merged = dict(obj["properties"])
        for key in ["time", "tenantId", "operationName", "resultType", "category"]:
            if key in obj:
                merged["diagnostic_" + key] = obj[key]
        if "activityDateTime" not in merged and obj.get("time"):
            merged["activityDateTime"] = obj["time"]
        if "activityDisplayName" not in merged and obj.get("operationName"):
            merged["activityDisplayName"] = obj["operationName"]
        return merged
    return dict(obj)


def parse_directory_audit_records(path: Path, max_bytes: int = 256 * 1024 * 1024) -> tuple[list[tuple[dict[str, Any], int]], str]:
    try:
        if path.stat().st_size > max_bytes:
            return [], "file too large"
        text = path.read_text(encoding="utf-8-sig", errors="replace")
    except Exception as exc:
        return [], str(exc)[:300]
    rows: list[tuple[dict[str, Any], int]] = []
    try:
        obj = json.loads(text)
        candidates = obj if isinstance(obj, list) else obj.get("value") if isinstance(obj, dict) and isinstance(obj.get("value"), list) else [obj] if isinstance(obj, dict) else []
        for index, item in enumerate(candidates, 1):
            if isinstance(item, dict):
                record = unwrap_audit_record(item)
                if record.get("activityDisplayName") or record.get("activityDateTime"):
                    rows.append((record, index))
        if rows:
            return rows, "json-array" if isinstance(obj, list) else "graph-json"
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
            record = unwrap_audit_record(item)
            if record.get("activityDisplayName") or record.get("activityDateTime"):
                rows.append((record, line_number))
    return rows, "ndjson" if rows else "unrecognized"


def looks_like_entra_audit_file(path: Path) -> bool:
    if not path.is_file() or path.suffix.lower() not in {".json", ".jsonl", ".ndjson", ".csv"}:
        return False
    try:
        sample = path.read_text(encoding="utf-8-sig", errors="replace")[:65536]
    except Exception:
        return False
    return "activityDisplayName" in sample and "activityDateTime" in sample and "initiatedBy" in sample and "targetResources" in sample


def modified_property_map(targets: list[dict[str, Any]]) -> dict[str, Any]:
    props: dict[str, Any] = {}
    for target in targets:
        if not isinstance(target, dict):
            continue
        for item in target.get("modifiedProperties") or []:
            if not isinstance(item, dict):
                continue
            name = str(item.get("displayName") or item.get("name") or "")
            if not name:
                continue
            new = item.get("newValue", item.get("newvalue", ""))
            old = item.get("oldValue", item.get("oldvalue", ""))
            if name in props:
                existing = props[name]
                if not isinstance(existing, list):
                    props[name] = [existing]
                props[name].append({"old": old, "new": new})
            else:
                props[name] = {"old": old, "new": new}
    return props


def target_summary(targets: list[dict[str, Any]]) -> dict[str, Any]:
    users = [str(item.get("userPrincipalName") or item.get("displayName") or "") for item in targets if isinstance(item, dict) and str(item.get("type") or "").lower() == "user"]
    names = [str(item.get("displayName") or item.get("userPrincipalName") or item.get("id") or "") for item in targets if isinstance(item, dict)]
    types = sorted({str(item.get("type") or "") for item in targets if isinstance(item, dict)})
    return {"target_users": [item for item in users if item], "target_names": [item for item in names if item], "target_types": types}


def analyze_entra_audit_file(path: Path, root: Path) -> list[dict[str, Any]]:
    records, detected_format = parse_directory_audit_records(path)
    rows: list[dict[str, Any]] = []
    relative = str(path.relative_to(root)) if root.is_dir() and str(path).startswith(str(root)) else path.name
    for index, (record, line) in enumerate(records, 1):
        activity = str(record.get("activityDisplayName") or record.get("operationName") or "")
        normalized = activity.strip().lower()
        initiated = record.get("initiatedBy") if isinstance(record.get("initiatedBy"), dict) else {}
        actor_obj = initiated.get("user") if isinstance(initiated.get("user"), dict) else initiated.get("app") if isinstance(initiated.get("app"), dict) else {}
        targets = record.get("targetResources") if isinstance(record.get("targetResources"), list) else []
        props = modified_property_map(targets)
        summary = target_summary(targets)
        kind = "entra_directory_audit_event"
        severity = "info"
        reasons = []
        role_value = json.dumps(props.get("Role.DisplayName", ""), ensure_ascii=False).lower()
        if normalized in DIRECTORY_CRITICAL_OPERATIONS:
            severity = "critical"
            reasons.append("credential/federation persistence operation")
            if normalized == "add service principal credentials":
                kind = "entra_service_principal_credential_addition"
            elif normalized == "set federation settings on domain":
                kind = "entra_federation_change"
        elif normalized in DIRECTORY_HIGH_OPERATIONS:
            severity = "high"
            reasons.append("identity persistence or authentication material operation")
        if normalized == "add member to role" and any(token in role_value for token in ["global administrator", "company administrator", "privileged role administrator"]):
            severity = "critical"
            kind = "entra_privileged_role_assignment"
            reasons.append("privileged role assignment")
        elif normalized == "add member to role":
            severity = max(severity, "high") if severity != "critical" else severity
            kind = "entra_role_assignment"
        if "conditional access" in normalized:
            serialized_new = json.dumps(props, ensure_ascii=False).lower()
            if "disabled" in serialized_new or "deleted" in normalized:
                severity = "critical"
                kind = "entra_conditional_access_weakening"
                reasons.append("conditional access disabled/deleted")
        if normalized == "invite external user":
            kind = "entra_external_guest_invite"
        if "dynamic" in normalized or any("membershiprule" in str(key).lower() for key in props):
            kind = "entra_dynamic_group_manipulation"
            severity = max(severity, "high") if severity != "critical" else severity
            reasons.append("dynamic group rule/membership manipulation")
        row = {
            "kind": kind,
            "severity": severity,
            "severity_reasons": reasons,
            "source_file": str(path),
            "relative_path": relative,
            "source_format": detected_format,
            "record_index": index,
            "source_line": line,
            "timestamp": iso(record.get("activityDateTime") or record.get("time")),
            "activity": activity,
            "category": record.get("category", ""),
            "result": record.get("result", record.get("resultType", "")),
            "correlation_id": record.get("correlationId", ""),
            "operation_type": record.get("operationType", ""),
            "logged_by_service": record.get("loggedByService", ""),
            "actor_user_principal_name": actor_obj.get("userPrincipalName", ""),
            "actor_display_name": actor_obj.get("displayName", actor_obj.get("servicePrincipalName", "")),
            "actor_ip_address": actor_obj.get("ipAddress", ""),
            "actor_id": actor_obj.get("id", ""),
            "modified_properties": props,
            **summary,
            "raw_record": record,
            "answer_candidate": (summary["target_users"] or summary["target_names"] or [activity])[0] if (summary["target_users"] or summary["target_names"]) else activity,
            "manual_next_step": "Directory audit entries show administrative mutation, not intent. Validate actor IP/session/correlationId, exact old/new values and surrounding sign-ins before deciding whether a benign admin action or attacker persistence occurred.",
        }
        rows.append(row)
    if records:
        high_rows = [row for row in rows if row.get("severity") in {"high", "critical"}]
        rows.append({
            "kind": "entra_directory_audit_summary",
            "severity": "critical" if any(row.get("severity") == "critical" for row in high_rows) else "high" if high_rows else "info",
            "timestamp": min(str(row.get("timestamp") or "") for row in rows),
            "event_count": len(records),
            "high_risk_event_count": len(high_rows),
            "activities": dict(__import__("collections").Counter(str(row.get("activity") or "") for row in rows).most_common(30)),
            "actors": sorted({str(row.get("actor_user_principal_name") or row.get("actor_display_name") or "") for row in rows if row.get("actor_user_principal_name") or row.get("actor_display_name")}),
            "target_users": sorted({user for row in rows for user in row.get("target_users", [])}),
            "source_file": str(path),
            "answer_candidate": f"{len(records)} directory audit events, {len(high_rows)} high-risk",
            "manual_next_step": "Use this summary only as a pivot index. Investigate individual rows by correlationId and actor; high severity means investigation priority, not proof of compromise.",
        })
    rows.sort(key=lambda row: row.get("timestamp", ""))
    return rows
