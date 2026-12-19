from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable

from .analysis import artifacts, iter_json_rows
from .db import audit, connect, get_case_id, utc_now
from .jobs import create_job, update_job

SEVERITY_SCORE = {"critical": 100, "high": 80, "medium": 55, "low": 30, "info": 10}
DANGEROUS_DOWNLOAD_EXTENSIONS = {".exe", ".dll", ".scr", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jar", ".hta"}
SUSPICIOUS_PROCESS_PATTERNS = [
    (re.compile(r"powershell(?:\.exe)?[^\n]*(?:-enc\b|-encodedcommand\b|downloadstring|invoke-expression|iex\b|bypass)", re.I), "WIN-POWERSHELL-001", "可疑 PowerShell 执行", "high", "T1059.001"),
    (re.compile(r"certutil(?:\.exe)?[^\n]*(?:-decode\b|-urlcache\b)", re.I), "WIN-CERTUTIL-001", "Certutil 下载或解码", "high", "T1140"),
    (re.compile(r"(?:mshta|rundll32|regsvr32|wscript|cscript)(?:\.exe)?\s+[^\n]*(?:https?://|javascript:|\.hta\b)", re.I), "WIN-LOLBIN-001", "Living-off-the-land 可疑执行", "high", "T1218"),
    (re.compile(r"(?:curl|wget)(?:\.exe)?\s+[^\n]*https?://[^\n]*(?:\.exe|\.dll|\.ps1|\.bat|\.hta)\b", re.I), "WIN-DOWNLOAD-001", "命令行下载可执行载荷", "medium", "T1105"),
    (re.compile(r"Set-MpPreference\b", re.I), "WIN-DEFENDER-TAMPER", "Windows Defender 配置篡改", "high", "T1562.001"),
    (re.compile(r"(?:AmsiScanBuffer|amsi\.dll[^\n]*(?:patch|virtualprotect|writeprocessmemory)|patch[^\n]*amsi)", re.I), "WIN-AMSI-BYPASS", "AMSI 补丁或绕过", "high", "T1562.001"),
    (re.compile(r"bcdedit(?:\.exe)?[^\n]*safeboot", re.I), "WIN-SAFEBOOT-TAMPER", "Safe Mode 启动配置篡改", "high", "T1562.009"),
    (re.compile(r"Set-PSReadlineOption[^\n]*HistorySaveStyle\s+SaveNothing", re.I), "WIN-PSHISTORY-DISABLE", "PowerShell 历史记录被禁用", "medium", "T1070.003"),
    (re.compile(r"(?:Win32_ComputerSystem|MSAcpi_ThermalZoneTemperature|Check-VM|vboxservice\.exe|vboxtray\.exe)", re.I), "WIN-VM-DISCOVERY", "虚拟化环境探测", "medium", "T1497"),
]
COMMAND_KEYS = ["data_CommandLine", "CommandLine", "command_line", "data_ProcessCommandLine"]
PROCESS_KEYS = ["data_Image", "Image", "process_name", "data_NewProcessName"]
ACCOUNT_KEYS = ["data_TargetUserName", "TargetUserName", "data_SubjectUserName", "user"]
IP_KEYS = ["data_IpAddress", "IpAddress", "data_SourceAddress", "SourceAddress", "data_SourceNetworkAddress"]


def first_value(row: dict[str, Any], keys: Iterable[str]) -> str:
    for key in keys:
        value = row.get(key)
        if value not in {None, "", "-"}:
            return str(value)
    return ""


def event_id(row: dict[str, Any]) -> int | None:
    try:
        return int(str(row.get("event_id") or row.get("EventID") or "").strip())
    except (TypeError, ValueError):
        return None


def registry_values(row: dict[str, Any]) -> list[dict[str, Any]]:
    values = row.get("values")
    return values if isinstance(values, list) else []


def registry_value(row: dict[str, Any], names: set[str]) -> str:
    lowered = {name.lower() for name in names}
    for item in registry_values(row):
        if str(item.get("name") or "").lower() in lowered:
            return str(item.get("value") or "")
    return ""


def registry_all_text(row: dict[str, Any]) -> str:
    parts = [str(row.get("key_path") or ""), str(row.get("key_name") or "")]
    for item in registry_values(row):
        parts.extend([str(item.get("name") or ""), str(item.get("value") or "")])
    return " ".join(parts)


def detection_row(
    *,
    rule_id: str,
    title: str,
    severity: str,
    description: str,
    artifact: dict[str, Any],
    row: dict[str, Any],
    row_index: int,
    evidence: dict[str, Any] | None = None,
    mitre: str = "",
    confidence: str = "medium",
) -> dict[str, Any]:
    return {
        "timestamp": row.get("timestamp") or row.get("time") or "",
        "severity": severity,
        "severity_score": SEVERITY_SCORE.get(severity, 0),
        "rule_id": rule_id,
        "title": title,
        "description": description,
        "mitre": mitre,
        "confidence": confidence,
        "artifact_id": artifact.get("id"),
        "artifact_name": artifact.get("name"),
        "artifact_type": artifact.get("artifact_type"),
        "parser": artifact.get("parser"),
        "evidence_id": artifact.get("evidence_id"),
        "row_index": row_index,
        "source_file": row.get("source_file") or "",
        "evidence": evidence or {},
    }


def scan_evtx_rows(artifact: dict[str, Any], rows: Iterable[tuple[int, dict[str, Any]]]) -> list[dict[str, Any]]:
    detections: list[dict[str, Any]] = []
    failed_logons: dict[tuple[str, str], list[tuple[int, dict[str, Any]]]] = defaultdict(list)
    for row_index, row in rows:
        eid = event_id(row)
        if eid == 1102:
            detections.append(detection_row(
                rule_id="WIN-EVTX-1102",
                title="Windows 审计日志被清除",
                severity="high",
                description="检测到 Security 审计日志清除事件，可能用于掩盖入侵痕迹。",
                artifact=artifact,
                row=row,
                row_index=row_index,
                mitre="T1070.001",
                confidence="high",
            ))
        if eid == 4625:
            account = first_value(row, ACCOUNT_KEYS) or "unknown-account"
            source_ip = first_value(row, IP_KEYS) or "unknown-source"
            failed_logons[(source_ip, account)].append((row_index, row))
        if eid in {4697, 7045}:
            service = first_value(row, ["data_ServiceName", "ServiceName", "service_name"])
            image = first_value(row, ["data_ImagePath", "ImagePath", "data_ServiceFileName", "ServiceFileName"])
            detections.append(detection_row(
                rule_id="WIN-SERVICE-INSTALL",
                title="检测到新服务安装",
                severity="high",
                description=f"服务安装事件 {eid}，服务：{service or '未知'}，路径：{image or '未知'}。攻击者常通过服务实现持久化。",
                artifact=artifact,
                row=row,
                row_index=row_index,
                mitre="T1543.003",
                confidence="medium",
                evidence={"service_name": service, "image_path": image, "event_id": eid},
            ))
        command = first_value(row, COMMAND_KEYS)
        process = first_value(row, PROCESS_KEYS)
        combined = " ".join(part for part in [process, command] if part)
        if eid in {1, 4688} and combined:
            for pattern, rule_id, title, severity, mitre in SUSPICIOUS_PROCESS_PATTERNS:
                if pattern.search(combined):
                    detections.append(detection_row(
                        rule_id=rule_id,
                        title=title,
                        severity=severity,
                        description=f"进程创建命令匹配可疑模式：{combined[:900]}",
                        artifact=artifact,
                        row=row,
                        row_index=row_index,
                        mitre=mitre,
                        confidence="medium",
                        evidence={"process": process, "command_line": command},
                    ))
                    break
    for (source_ip, account), hits in failed_logons.items():
        if len(hits) < 5:
            continue
        first_index, first_row = hits[0]
        severity = "high" if len(hits) >= 20 else "medium"
        detections.append(detection_row(
            rule_id="WIN-LOGON-BRUTEFORCE",
            title="可能的登录爆破或密码喷洒",
            severity=severity,
            description=f"来源 {source_ip} 对账号 {account} 产生 {len(hits)} 次登录失败。",
            artifact=artifact,
            row=first_row,
            row_index=first_index,
            mitre="T1110",
            confidence="medium",
            evidence={"source": source_ip, "account": account, "failure_count": len(hits), "row_indexes": [index for index, _ in hits[:50]]},
        ))
    return detections


def scan_registry_rows(artifact: dict[str, Any], rows: Iterable[tuple[int, dict[str, Any]]]) -> list[dict[str, Any]]:
    detections: list[dict[str, Any]] = []
    for row_index, row in rows:
        path = str(row.get("key_path") or "")
        lowered_path = path.lower()
        values = registry_values(row)
        if "\\currentversion\\run" in lowered_path and values:
            entries = [{"name": str(item.get("name") or ""), "value": str(item.get("value") or "")[:500]} for item in values[:20]]
            detections.append(detection_row(
                rule_id="WIN-REG-RUNKEY",
                title="注册表 Run 键持久化项",
                severity="medium",
                description=f"Run/RunOnce 启动项包含 {len(values)} 个值：{'; '.join(item['name'] or '(default)' for item in entries[:6])}",
                artifact=artifact,
                row=row,
                row_index=row_index,
                mitre="T1547.001",
                confidence="low",
                evidence={"key_path": path, "entries": entries},
            ))
        if "image file execution options" in lowered_path:
            debugger = registry_value(row, {"debugger"})
            if debugger:
                detections.append(detection_row(
                    rule_id="WIN-REG-IFEO-DEBUGGER",
                    title="IFEO Debugger 持久化/劫持",
                    severity="high",
                    description=f"Image File Execution Options 键 {path} 设置 Debugger：{debugger[:500]}",
                    artifact=artifact,
                    row=row,
                    row_index=row_index,
                    mitre="T1546.012",
                    confidence="high",
                    evidence={"key_path": path, "debugger": debugger},
                ))
        if lowered_path.endswith("\\control\\lsa") or "\\control\\lsa" in lowered_path:
            run_as_ppl = registry_value(row, {"runasppl", "run_as_ppl"})
            zero_match = bool(re.fullmatch(r"(?:0|0x0+|0\s*\(0x0+\))", str(run_as_ppl).strip(), re.I))
            if zero_match:
                detections.append(detection_row(
                    rule_id="WIN-REG-LSA-PROTECTION-DISABLED",
                    title="LSA Protection 被禁用或弱化",
                    severity="high",
                    description=f"LSA 键 {path} 的 RunAsPPL 值为 {run_as_ppl!r}；攻击者常在凭据转储前关闭 LSA Protection。",
                    artifact=artifact,
                    row=row,
                    row_index=row_index,
                    mitre="T1562.001",
                    confidence="high",
                    evidence={"key_path": path, "RunAsPPL": run_as_ppl},
                ))
        if "\\services\\" in lowered_path and values:
            image_path = registry_value(row, {"imagepath", "image path"})
            service_name = str(row.get("key_name") or path.rsplit("\\", 1)[-1])
            suspicious_location = bool(re.search(r"(\\users\\|\\appdata\\|\\temp\\|\\tmp\\|\\public\\|\\programdata\\)", image_path, re.I))
            encoded_or_script = bool(re.search(r"(powershell|wscript|cscript|mshta|rundll32|regsvr32)", image_path, re.I))
            if image_path and (suspicious_location or encoded_or_script):
                detections.append(detection_row(
                    rule_id="WIN-REG-SUSPICIOUS-SERVICE",
                    title="可疑服务 ImagePath",
                    severity="high" if suspicious_location and encoded_or_script else "medium",
                    description=f"服务 {service_name} 的 ImagePath 指向可疑位置或脚本宿主：{image_path[:600]}",
                    artifact=artifact,
                    row=row,
                    row_index=row_index,
                    mitre="T1543.003",
                    confidence="medium",
                    evidence={"service_name": service_name, "image_path": image_path, "key_path": path},
                ))
    return detections


def scan_browser_rows(artifact: dict[str, Any], rows: Iterable[tuple[int, dict[str, Any]]]) -> list[dict[str, Any]]:
    detections: list[dict[str, Any]] = []
    for row_index, row in rows:
        target = str(row.get("target_path") or row.get("current_path") or "")
        url = str(row.get("url") or row.get("tab_url") or "")
        if target and Path(target.replace("\\", "/")).suffix.lower() in DANGEROUS_DOWNLOAD_EXTENSIONS:
            detections.append(detection_row(
                rule_id="WIN-BROWSER-EXEC-DOWNLOAD",
                title="浏览器下载可执行或脚本文件",
                severity="medium",
                description=f"浏览器下载了高风险文件 {target}，来源 URL：{url or '未知'}。",
                artifact=artifact,
                row=row,
                row_index=row_index,
                mitre="T1204.002",
                confidence="medium",
                evidence={"target_path": target, "url": url, "browser": row.get("browser")},
            ))
        if re.match(r"https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?/", url):
            detections.append(detection_row(
                rule_id="WIN-BROWSER-DIRECT-IP",
                title="浏览器直接访问 IP 地址",
                severity="low",
                description=f"访问 URL 直接使用 IP 地址而非域名：{url[:500]}",
                artifact=artifact,
                row=row,
                row_index=row_index,
                mitre="T1071.001",
                confidence="low",
                evidence={"url": url, "browser": row.get("browser")},
            ))
    return detections


def indexed_rows(path: Path) -> Iterable[tuple[int, dict[str, Any]]]:
    for row_index, row in enumerate(iter_json_rows(path)):
        yield row_index, row


def write_jsonl(path: Path, rows: Iterable[dict[str, Any]]) -> int:
    count = 0
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
            count += 1
    return count


def scan_detections(case_path: str, max_detections: int = 5000) -> dict[str, Any]:
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "detections:scan", None)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    output_path = output_dir / "security_detections.jsonl"
    update_job(conn, job_id, status="running", progress=20, message="扫描安全检测规则")
    detections: list[dict[str, Any]] = []
    scanned_artifacts = 0
    scanned_rows = 0
    try:
        for artifact in artifacts(case_path):
            artifact_type = str(artifact.get("artifact_type") or "")
            if artifact_type not in {"windows_evtx", "windows_registry", "browser_history"}:
                continue
            scanned_artifacts += 1
            artifact_rows = list(indexed_rows(Path(artifact["storage_path"])))
            scanned_rows += len(artifact_rows)
            if artifact_type == "windows_evtx":
                detections.extend(scan_evtx_rows(artifact, artifact_rows))
            elif artifact_type == "windows_registry":
                detections.extend(scan_registry_rows(artifact, artifact_rows))
            elif artifact_type == "browser_history":
                detections.extend(scan_browser_rows(artifact, artifact_rows))
        deduped: dict[tuple[Any, ...], dict[str, Any]] = {}
        for row in detections:
            key = (
                row.get("rule_id"),
                row.get("source_file"),
                row.get("title"),
                json.dumps(row.get("evidence") or {}, sort_keys=True, default=str)[:300],
            )
            deduped[key] = row
        detections = sorted(deduped.values(), key=lambda row: (int(row.get("severity_score") or 0), str(row.get("timestamp") or "")), reverse=True)
        truncated = max(0, len(detections) - max(1, min(int(max_detections), 20000)))
        detections = detections[: max(1, min(int(max_detections), 20000))]
        row_count = write_jsonl(output_path, detections)
        cur = conn.execute(
            """
            INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (
                case_id,
                None,
                job_id,
                "security_detection",
                "detection-engine",
                "Security Detections",
                row_count,
                str(output_path),
                utc_now(),
                json.dumps({"scanned_artifacts": scanned_artifacts, "scanned_rows": scanned_rows, "truncated": truncated}, ensure_ascii=False),
            ),
        )
        artifact_id = int(cur.lastrowid)
        severity_counts: dict[str, int] = {}
        for row in detections:
            severity_counts[str(row.get("severity"))] = severity_counts.get(str(row.get("severity")), 0) + 1
        result = {
            "artifact_id": artifact_id,
            "row_count": row_count,
            "scanned_artifacts": scanned_artifacts,
            "scanned_rows": scanned_rows,
            "severity_counts": severity_counts,
            "truncated": truncated,
            "output_path": str(output_path),
        }
        update_job(conn, job_id, status="completed", progress=100, message=f"完成，{row_count} 条安全检测", result=result)
        audit(conn, "detections.scan", {"job_id": job_id, "row_count": row_count, "severity_counts": severity_counts})
        return {"job_id": job_id, "status": "completed", **result}
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="安全检测失败", error=str(exc)[-4000:])
        raise
