from __future__ import annotations

import json
from collections import Counter
import re
from pathlib import Path
from typing import Any, Iterable

from .analysis import artifacts, iter_json_rows
from .db import audit, connect, get_case_id, utc_now
from .jobs import create_job, update_job

EVENT_ACTIONS = {
    4624: ("authentication", "登录成功", "medium"),
    4625: ("authentication", "登录失败", "medium"),
    4634: ("authentication", "注销", "low"),
    4688: ("process", "进程创建", "medium"),
    4697: ("service", "服务安装", "high"),
    7045: ("service", "服务安装", "high"),
    104: ("defense_evasion", "事件日志清除", "critical"),
    1102: ("defense_evasion", "审计日志清除", "critical"),
    2004: ("network", "Windows Firewall 规则新增", "high"),
    2005: ("network", "Windows Firewall 规则修改", "medium"),
    2006: ("network", "Windows Firewall 规则删除", "high"),
    4103: ("process", "PowerShell 模块/命令执行", "medium"),
    4104: ("process", "PowerShell ScriptBlock 执行", "high"),
    4698: ("persistence", "计划任务创建", "high"),
    4699: ("persistence", "计划任务删除", "high"),
    4700: ("persistence", "计划任务启用", "medium"),
    4701: ("persistence", "计划任务禁用", "medium"),
    4719: ("defense_evasion", "审计策略修改", "high"),
    1116: ("malware", "Windows Defender 恶意软件检测", "critical"),
    1117: ("malware", "Windows Defender 处置动作", "high"),
    5152: ("network", "Windows Filtering Platform 网络连接", "low"),
    5156: ("network", "网络连接允许", "low"),
    1644: ("active_directory", "高成本 LDAP 查询", "medium"),
    4662: ("active_directory", "目录服务对象操作", "high"),
    4672: ("authentication", "特殊权限登录", "medium"),
    4720: ("active_directory", "用户账号创建", "high"),
    4726: ("active_directory", "用户账号删除", "high"),
    4728: ("active_directory", "全局安全组成员添加", "high"),
    4732: ("active_directory", "本地安全组成员添加", "high"),
    4738: ("active_directory", "用户账号属性修改", "medium"),
    4741: ("active_directory", "计算机账号创建", "medium"),
    4742: ("active_directory", "计算机账号修改", "medium"),
    4756: ("active_directory", "通用安全组成员添加", "high"),
    4765: ("active_directory", "SIDHistory 添加", "critical"),
    4766: ("active_directory", "SIDHistory 添加失败", "high"),
    4768: ("authentication", "Kerberos TGT 请求", "medium"),
    4769: ("authentication", "Kerberos 服务票据请求", "medium"),
    4770: ("authentication", "Kerberos 服务票据续订", "low"),
    4771: ("authentication", "Kerberos 预认证失败", "medium"),
    4776: ("authentication", "NTLM 凭据验证", "medium"),
    4780: ("active_directory", "高权限账号 ACL 修改", "critical"),
    5136: ("active_directory", "目录服务对象属性修改", "high"),
    5141: ("active_directory", "目录服务对象删除", "high"),
    5857: ("persistence", "WMI Provider 活动", "medium"),
    5858: ("persistence", "WMI 操作失败", "medium"),
    5859: ("persistence", "WMI EventFilter 活动", "high"),
    5860: ("persistence", "WMI EventConsumer 活动", "high"),
    5861: ("persistence", "WMI 永久事件订阅", "critical"),
}


def first_value(row: dict[str, Any], *keys: str) -> str:
    for key in keys:
        value = row.get(key)
        if value not in (None, "", "-"):
            return str(value)
    return ""


def behavior_row(artifact: dict[str, Any], row_index: int, row: dict[str, Any], timestamp: str, category: str, action: str, subject: str, details: dict[str, Any], severity: str = "info") -> dict[str, Any]:
    return {
        "timestamp": timestamp,
        "category": category,
        "severity": severity,
        "action": action,
        "subject": subject,
        "details": details,
        "artifact_id": artifact["id"],
        "artifact": artifact["name"],
        "parser": artifact["parser"],
        "row_index": row_index,
        "source_file": row.get("source_file", ""),
    }


def evtx_behavior(artifact: dict[str, Any], rows: Iterable[tuple[int, dict[str, Any]]]) -> list[dict[str, Any]]:
    output = []
    for row_index, row in rows:
        try:
            event_id = int(row.get("event_id") or row.get("EventID") or 0)
        except (TypeError, ValueError):
            continue
        if event_id not in EVENT_ACTIONS and event_id != 1:
            continue
        if event_id == 1:
            category, action, severity = "process", "Sysmon 进程创建", "medium"
        else:
            category, action, severity = EVENT_ACTIONS[event_id]
        subject = first_value(row, "data_TargetUserName", "data_SubjectUserName", "data_Image", "data_NewProcessName", "data_ServiceName", "data_RuleName", "data_TaskName", "data_Name", "data_ThreatName", "data_Path", "computer")
        details = {
            "event_id": event_id,
            "channel": row.get("channel"),
            "computer": row.get("computer"),
            "ip": first_value(row, "data_IpAddress", "data_SourceAddress"),
            "destination": first_value(row, "data_DestAddress", "data_DestinationIp"),
            "destination_port": first_value(row, "data_DestPort", "data_DestinationPort"),
            "logon_type": first_value(row, "data_LogonType"),
            "image": first_value(row, "data_Image", "data_NewProcessName"),
            "command_line": first_value(row, "data_CommandLine"),
            "parent_image": first_value(row, "data_ParentImage", "data_ParentProcessName"),
            "service": first_value(row, "data_ServiceName", "data_ServiceFileName"),
            "firewall_rule": first_value(row, "data_RuleName", "data_Name"),
            "firewall_direction": first_value(row, "data_Direction"),
            "audit_subcategory": first_value(row, "data_SubcategoryName", "data_SubcategoryGuid"),
            "task_name": first_value(row, "data_TaskName", "data_Name"),
            "task_xml": first_value(row, "data_TaskContent", "data_TaskXml"),
            "powershell_payload": first_value(row, "data_ScriptBlockText", "data_Payload", "data_ContextInfo"),
            "target_user": first_value(row, "data_TargetUserName", "data_AccountName", "data_TargetAccount"),
            "target_domain": first_value(row, "data_TargetDomainName", "data_AccountDomain"),
            "source_user": first_value(row, "data_SubjectUserName", "data_CallerUserName"),
            "service_principal_name": first_value(row, "data_ServiceName", "data_ServicePrincipalName"),
            "ticket_encryption_type": first_value(row, "data_TicketEncryptionType"),
            "kerberos_status": first_value(row, "data_Status", "data_FailureCode"),
            "object_dn": first_value(row, "data_ObjectDN", "data_ObjectName", "data_ObjectServer"),
            "object_class": first_value(row, "data_ObjectClass"),
            "operation_type": first_value(row, "data_OperationType", "data_AccessMask"),
            "attribute": first_value(row, "data_AttributeLDAPDisplayName", "data_Property", "data_Attribute"),
            "wmi_namespace": first_value(row, "data_NamespaceName", "data_Namespace"),
            "wmi_query": first_value(row, "data_Query", "data_EventFilter", "data_Consumer"),
            "wmi_consumer": first_value(row, "data_Consumer", "data_CommandLine", "data_ScriptingEngine"),
            "defender_threat": first_value(row, "data_ThreatName", "data_Name"),
            "defender_path": first_value(row, "data_Path", "data_ResourcePath"),
            "defender_action": first_value(row, "data_ActionName", "data_Action"),
            "cleared_channel": first_value(row, "data_Channel", "channel") if event_id in {104, 1102} else "",
        }
        if event_id in {104, 1116, 1117, 1644, 2004, 2005, 2006, 4103, 4104, 4662, 4672, 4698, 4699, 4700, 4701, 4719, 4720, 4726, 4728, 4732, 4738, 4741, 4742, 4756, 4765, 4766, 4768, 4769, 4770, 4771, 4776, 4780, 5136, 5141, 5857, 5858, 5859, 5860, 5861}:
            details["event_data"] = {key[5:]: value for key, value in list(row.items()) if key.startswith("data_") and value not in (None, "")}
        if event_id in {4698, 4699, 4700, 4701} and details.get("task_xml"):
            xml = str(details["task_xml"])
            command = re.search(r"<Command>(.*?)</Command>", xml, re.I | re.S)
            arguments = re.search(r"<Arguments>(.*?)</Arguments>", xml, re.I | re.S)
            if command:
                details["task_command"] = re.sub(r"\s+", " ", command.group(1)).strip()
            if arguments:
                details["task_arguments"] = re.sub(r"\s+", " ", arguments.group(1)).strip()
        details = {key: value for key, value in details.items() if value not in (None, "")}
        output.append(behavior_row(artifact, row_index, row, str(row.get("timestamp") or ""), category, action, subject, details, severity))
    return output


def registry_behavior(artifact: dict[str, Any], rows: Iterable[tuple[int, dict[str, Any]]]) -> list[dict[str, Any]]:
    output = []
    for row_index, row in rows:
        key_path = str(row.get("key_path") or "")
        lowered = key_path.lower()
        values = row.get("values") if isinstance(row.get("values"), list) else []
        timestamp = str(row.get("timestamp") or "")
        if "\\currentversion\\run" in lowered or "\\currentversion\\runonce" in lowered:
            for value in values:
                output.append(behavior_row(
                    artifact, row_index, row, timestamp, "persistence", "注册表启动项", str(value.get("name") or key_path),
                    {"key_path": key_path, "value": value.get("value"), "hive_type": row.get("hive_type")}, "high",
                ))
        if "\\services\\" in lowered:
            image_path = ""
            service_name = key_path.rsplit("\\", 1)[-1]
            for value in values:
                if str(value.get("name") or "").lower() == "imagepath":
                    image_path = str(value.get("value") or "")
            if image_path:
                output.append(behavior_row(
                    artifact, row_index, row, timestamp, "service", "服务配置", service_name,
                    {"key_path": key_path, "image_path": image_path}, "medium",
                ))
        if "image file execution options" in lowered:
            debugger = ""
            for value in values:
                if str(value.get("name") or "").lower() == "debugger":
                    debugger = str(value.get("value") or "")
            if debugger:
                output.append(behavior_row(
                    artifact, row_index, row, timestamp, "persistence", "IFEO Debugger 劫持", key_path.rsplit("\\", 1)[-1],
                    {"key_path": key_path, "debugger": debugger}, "critical",
                ))
    return output


def browser_behavior(artifact: dict[str, Any], rows: Iterable[tuple[int, dict[str, Any]]]) -> list[dict[str, Any]]:
    output = []
    is_download = "download" in str(artifact.get("name") or "").lower()
    for row_index, row in rows:
        if is_download or row.get("target_path"):
            action = "浏览器下载"
            timestamp = first_value(row, "start_time", "timestamp", "end_time")
            subject = first_value(row, "target_path", "tab_url", "url")
            category = "download"
            severity = "medium"
        else:
            action = "浏览器访问"
            timestamp = first_value(row, "timestamp", "last_visit_time", "visit_time")
            subject = first_value(row, "url", "title")
            category = "browser"
            severity = "info"
        details = {
            "browser": row.get("browser"),
            "url": first_value(row, "url", "tab_url"),
            "title": row.get("title"),
            "target_path": row.get("target_path"),
            "visit_count": row.get("visit_count"),
            "typed_count": row.get("typed_count"),
        }
        details = {key: value for key, value in details.items() if value not in (None, "")}
        output.append(behavior_row(artifact, row_index, row, timestamp, category, action, subject, details, severity))
    return output


def build_windows_behavior(case_path: str, max_rows: int = 50000) -> dict[str, Any]:
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "builtin:windows-behavior", None)
    update_job(conn, job_id, status="running", progress=10, message="读取 Windows artifacts")
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    rows_path = output_dir / "rows.jsonl"
    rows: list[dict[str, Any]] = []
    source_counts: Counter[str] = Counter()
    category_counts: Counter[str] = Counter()
    for artifact in artifacts(case_path):
        artifact_type = str(artifact.get("artifact_type") or "")
        indexed_rows = enumerate(iter_json_rows(Path(artifact["storage_path"])))
        if artifact_type == "windows_evtx":
            produced = evtx_behavior(artifact, indexed_rows)
        elif artifact_type == "windows_registry":
            produced = registry_behavior(artifact, indexed_rows)
        elif artifact_type == "browser_history":
            produced = browser_behavior(artifact, indexed_rows)
        else:
            continue
        source_counts[str(artifact.get("name") or artifact_type)] += len(produced)
        rows.extend(produced)
        if len(rows) >= max_rows:
            rows = rows[:max_rows]
            break
    rows.sort(key=lambda row: str(row.get("timestamp") or ""))
    with rows_path.open("w", encoding="utf-8") as handle:
        for row in rows:
            category_counts[str(row.get("category") or "unknown")] += 1
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    metadata = {"category_counts": dict(category_counts), "source_counts": dict(source_counts), "max_rows": max_rows}
    cur = conn.execute(
        """
        INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
        VALUES(?,?,?,?,?,?,?,?,?,?)
        """,
        (case_id, None, job_id, "windows_behavior", "windows-behavior", "Windows Behavior Summary", len(rows), str(rows_path), utc_now(), json.dumps(metadata, ensure_ascii=False)),
    )
    conn.commit()
    result = {"artifact_id": int(cur.lastrowid), "row_count": len(rows), **metadata}
    update_job(conn, job_id, status="completed", progress=100, message=f"完成，{len(rows)} 条行为摘要", result=result)
    audit(conn, "windows.behavior", {"job_id": job_id, "rows": len(rows), "categories": dict(category_counts)})
    return {"job_id": job_id, "status": "completed", **result}
