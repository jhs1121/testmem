from __future__ import annotations

import json
import sys
import traceback
from typing import Any, Callable

from .ai_agent import ask_ai
from .android_backup import extract_android_backup
from .android_live import run_android_live_scan
from .archive_extract import extract_archive
from .background import cancel_background_task, start_background_task
from .analysis import build_search_index, build_timeline, export_artifact, generate_report, process_tree, reset_analysis, search_case, summarize_iocs, timeline_summary
from .casepack import export_case, import_case
from .competition import bind_question, export_answer_sheet, grade_questions, import_question_manifest, list_questions
from .cloud_forensics import run_cloud_scan
from .grafana_forensics import run_grafana_scan
from .helm_forensics import run_helm_scan
from .etcd_forensics import run_etcd_scan
from .ad_graph_forensics import run_ad_graph_scan
from .db import connect, create_case, row_to_dict
from .detections import scan_detections
from .disk import extract_disk_file, extract_disk_tree, scan_disk_image
from .encrypted_containers import decrypt_container
from .ethereum_forensics import run_ethereum_scan
from .evidence import import_evidence, list_evidence, remove_evidence, verify_evidence
from .filetools import carve_evidence, extract_strings, file_entropy, read_hex, sqlite_query, sqlite_tables
from .findings import add_finding, delete_finding, list_findings
from .git_forensics import run_git_forensics
from .harmonyos import run_harmonyos_scan
from .ioc import competition_highlights, entity_correlations, extract_iocs
from .jobs import list_jobs, update_job
from .leapp import run_leapp_parser
from .linux_artifacts import run_linux_artifact_scan
from .macapt import run_macapt
from .media_analysis import run_media_analysis
from .memnixfs import run_memnixfs_export
from .memory_carve import run_memory_carve
from .memory_secret_leads import run_memory_secret_leads
from .midi_forensics import run_midi_scan
from .pdf_forensics import run_pdf_scan
from .polyglot import run_polyglot_scan
from .memprocfs import run_forensic as run_memprocfs_forensic
from .memprocfs import vfs_extract as memprocfs_vfs_extract
from .memprocfs import vfs_list as memprocfs_vfs_list
from .mobile import acquire_android_pull, acquire_ios_backup, list_devices
from .mobile_apps import run_mobile_app_scan
from .mvtscan import run_mvt_decrypt_backup, run_mvt_download_iocs, run_mvt_scan
from .mysql_forensics import run_mysql_forensics
from .network import run_network_analysis
from .ransomware import run_ransomware_analysis
from .office import run_office_scan
from .firmware import run_firmware_scan
from .binary_forensics import run_binary_scan
from .blockchain_forensics import run_blockchain_scan
from .offlinepack import export_toolchain_package, import_toolchain_package
from .password_crack import crack_password, crack_sam_nt_hashes
from .plist_scan import run_plist_scan
from .reverse_analysis import run_reverse_analysis
from .sqlite_extract import extract_sqlite_database
from .sqldump import run_sqldump_parse
from .tabular import run_tabular_scan
from .sqlcipher import run_sqlcipher_decrypt
from .toolchain import doctor as toolchain_doctor
from .toolchain import install_all, install_tool, list_tools
from .triage import triage_and_report, triage_evidence
from .unifiedlogs import run_unifiedlogs
from .vehicle import run_vehicle_scan
from .vmware_forensics import run_vmware_scan
from .volatility import artifact_rows, detect_memory_profile, discover_plugins, plugin_help, run_plugin, run_profile
from .volatility2 import detect_profile as detect_vol2_profile
from .volatility2 import discover as discover_vol2_plugins
from .volatility2 import run_plugin as run_vol2_plugin
from .volatility2 import run_quick as run_vol2_quick
from .windows_artifacts import run_windows_artifact_scan
from .windows_behavior import build_windows_behavior
from .zeek import run_zeek_scan
from .xor_recovery import recover_xor_pair, scan_xor_pairs
from .yara_scan import run_yara_scan

Handler = Callable[..., Any]


def case_stats(case_path: str) -> dict[str, Any]:
    conn = connect(case_path)
    evidence_row = conn.execute("SELECT COUNT(*) AS count, COALESCE(SUM(size_bytes),0) AS bytes FROM evidence").fetchone()
    artifact_row = conn.execute("SELECT COUNT(*) AS count, COALESCE(SUM(row_count),0) AS rows FROM artifacts").fetchone()
    job_rows = conn.execute("SELECT status, COUNT(*) AS count FROM jobs GROUP BY status").fetchall()
    findings_count = conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
    job_counts = {row["status"]: int(row["count"]) for row in job_rows}
    flag_count = 0
    for row in conn.execute("SELECT metadata_json FROM artifacts WHERE artifact_type='ioc_extraction'").fetchall():
        try:
            metadata = json.loads(row["metadata_json"] or "{}")
            type_counts = metadata.get("type_counts") or {}
            if type_counts:
                flag_count += int(type_counts.get("flag") or 0)
            else:
                flag_count = max(flag_count, int(competition_highlights(case_path, limit=1).get("flag_count") or 0))
                break
        except (TypeError, ValueError):
            continue
    return {
        "evidence_count": int(evidence_row["count"]),
        "evidence_bytes": int(evidence_row["bytes"]),
        "artifact_count": int(artifact_row["count"]),
        "artifact_rows": int(artifact_row["rows"]),
        "job_count": sum(job_counts.values()),
        "running_jobs": job_counts.get("running", 0) + job_counts.get("queued", 0),
        "failed_jobs": job_counts.get("failed", 0),
        "completed_jobs": job_counts.get("completed", 0),
        "finding_count": int(findings_count),
        "flag_count": int(flag_count),
    }


def list_artifacts(case_path: str, evidence_id: int | None = None) -> list[dict[str, Any]]:
    conn = connect(case_path)
    if evidence_id is None:
        rows = conn.execute("SELECT * FROM artifacts ORDER BY id DESC LIMIT 200").fetchall()
    else:
        rows = conn.execute("SELECT * FROM artifacts WHERE evidence_id=? ORDER BY id DESC LIMIT 200", (evidence_id,)).fetchall()
    return [row_to_dict(row) for row in rows]


def job_detail(case_path: str, job_id: int) -> dict[str, Any]:
    conn = connect(case_path)
    row = conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
    if not row:
        raise ValueError(f"任务 #{job_id} 不存在")
    result = row_to_dict(row)
    try:
        result["result"] = json.loads(result.pop("result_json") or "{}")
    except (TypeError, ValueError):
        result["result"] = {}
    return result


def list_audit(case_path: str, limit: int = 100) -> list[dict[str, Any]]:
    conn = connect(case_path)
    rows = conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (min(limit, 500),)).fetchall()
    output = []
    for row in rows:
        item = row_to_dict(row)
        try:
            item["details"] = json.loads(item.pop("details_json") or "{}")
        except (TypeError, ValueError):
            item["details"] = {}
        output.append(item)
    return output


def health() -> dict[str, Any]:
    return {"ok": True, "service": "macdfir-sidecar", "version": "0.1.0"}


METHODS: dict[str, Handler] = {
    "health": health,
    "case.create": create_case,
    "case.stats": case_stats,
    "case.export": export_case,
    "case.import": import_case,
    "case.reset_analysis": reset_analysis,
    "evidence.import": import_evidence,
    "evidence.list": list_evidence,
    "evidence.verify": verify_evidence,
    "evidence.remove": remove_evidence,
    "jobs.list": list_jobs,
    "jobs.detail": job_detail,
    "audit.list": list_audit,
    "tasks.start": start_background_task,
    "tasks.cancel": cancel_background_task,
    "artifacts.rows": artifact_rows,
    "artifacts.list": list_artifacts,
    "artifacts.export": export_artifact,
    "search.case": search_case,
    "search.rebuild": build_search_index,
    "timeline.build": build_timeline,
    "timeline.summary": timeline_summary,
    "report.generate": generate_report,
    "finding.add": add_finding,
    "finding.list": list_findings,
    "finding.delete": delete_finding,
    "file.hex": read_hex,
    "file.strings": extract_strings,
    "file.entropy": file_entropy,
    "file.carve": carve_evidence,
    "archive.extract": extract_archive,
    "media.analyze": run_media_analysis,
    "sqlite.tables": sqlite_tables,
    "sqlite.query": sqlite_query,
    "sqlite.extract": extract_sqlite_database,
    "windows.scan_artifacts": run_windows_artifact_scan,
    "linux.scan_artifacts": run_linux_artifact_scan,
    "plist.scan": run_plist_scan,
    "git.scan": run_git_forensics,
    "reverse.scan": run_reverse_analysis,
    "mobile.scan_apps": run_mobile_app_scan,
    "android.extract_backup": extract_android_backup,
    "android.live_scan": run_android_live_scan,
    "password.crack": crack_password,
    "password.crack_sam": crack_sam_nt_hashes,
    "encrypted.decrypt": decrypt_container,
    "ethereum.scan": run_ethereum_scan,
    "sqlcipher.decrypt": run_sqlcipher_decrypt,
    "sqldump.parse": run_sqldump_parse,
    "tabular.scan": run_tabular_scan,
    "cloud.scan": run_cloud_scan,
    "grafana.scan": run_grafana_scan,
    "helm.scan": run_helm_scan,
    "etcd.scan": run_etcd_scan,
    "adgraph.scan": run_ad_graph_scan,
    "competition.import": import_question_manifest,
    "competition.list": list_questions,
    "competition.bind": bind_question,
    "competition.grade": grade_questions,
    "competition.export_answers": export_answer_sheet,
    "harmonyos.scan": run_harmonyos_scan,
    "vehicle.scan": run_vehicle_scan,
    "vmware.scan": run_vmware_scan,
    "office.scan": run_office_scan,
    "firmware.scan": run_firmware_scan,
    "binary.scan": run_binary_scan,
    "blockchain.scan": run_blockchain_scan,
    "ransomware.analyze": run_ransomware_analysis,
    "zeek.scan": run_zeek_scan,
    "mysql.scan": run_mysql_forensics,
    "detections.scan": scan_detections,
    "disk.scan": scan_disk_image,
    "disk.extract_file": extract_disk_file,
    "disk.extract_tree": extract_disk_tree,
    "disk.xor_scan": scan_xor_pairs,
    "disk.xor_recover": recover_xor_pair,
    "windows.behavior": build_windows_behavior,
    "toolchain.list": list_tools,
    "toolchain.doctor": toolchain_doctor,
    "toolchain.install": install_tool,
    "toolchain.install_all": install_all,
    "toolchain.export_offline": export_toolchain_package,
    "toolchain.import_offline": import_toolchain_package,
    "vol3.discover_plugins": discover_plugins,
    "vol3.plugin_help": plugin_help,
    "vol3.detect_memory_profile": detect_memory_profile,
    "vol3.run_plugin": run_plugin,
    "vol3.run_profile": run_profile,
    "vol2.discover_plugins": discover_vol2_plugins,
    "vol2.detect_profile": detect_vol2_profile,
    "vol2.run_plugin": run_vol2_plugin,
    "vol2.run_quick": run_vol2_quick,
    "leapp.run": run_leapp_parser,
    "mvt.scan": run_mvt_scan,
    "mvt.download_iocs": run_mvt_download_iocs,
    "mvt.decrypt_backup": run_mvt_decrypt_backup,
    "mobile.devices": list_devices,
    "mobile.ios_backup": acquire_ios_backup,
    "mobile.android_pull": acquire_android_pull,
    "macapt.run": run_macapt,
    "unifiedlogs.run": run_unifiedlogs,
    "memprocfs.forensic": run_memprocfs_forensic,
    "memnixfs.export": run_memnixfs_export,
    "memory.carve": run_memory_carve,
    "memory.secret_leads": run_memory_secret_leads,
    "midi.scan": run_midi_scan,
    "pdf.scan": run_pdf_scan,
    "polyglot.scan": run_polyglot_scan,
    "memprocfs.vfs_list": memprocfs_vfs_list,
    "memprocfs.vfs_extract": memprocfs_vfs_extract,
    "yara.scan": run_yara_scan,
    "ioc.extract": extract_iocs,
    "ioc.summary": summarize_iocs,
    "ioc.correlations": entity_correlations,
    "ioc.highlights": competition_highlights,
    "analysis.process_tree": process_tree,
    "network.analyze": run_network_analysis,
    "triage.evidence": triage_evidence,
    "triage.run_report": triage_and_report,
    "ai.ask": ask_ai,
}


def handle(request: dict[str, Any]) -> dict[str, Any]:
    request_id = request.get("id")
    method = request.get("method")
    params = request.get("params") or {}
    if method not in METHODS:
        return {"id": request_id, "ok": False, "error": f"未知方法：{method}"}
    try:
        result = METHODS[method](**params)
        return {"id": request_id, "ok": True, "result": result}
    except TypeError as exc:
        return {"id": request_id, "ok": False, "error": f"参数错误：{exc}"}
    except Exception as exc:
        traceback.print_exc(file=sys.stderr)
        return {"id": request_id, "ok": False, "error": str(exc)}


def execute_job(job_id: int, method: str, payload: str) -> int:
    params = json.loads(payload)
    case_path = params.get("case_path")
    if not case_path:
        print("后台任务缺少 case_path", file=sys.stderr)
        return 2
    conn = connect(case_path)
    try:
        update_job(conn, job_id, status="running", progress=20, message=f"正在执行 {method}")
        if method not in METHODS:
            raise ValueError(f"未知方法：{method}")
        result = METHODS[method](**params)
        serialized = json.dumps(result, ensure_ascii=False, default=str)
        print(serialized)
        stored: dict[str, Any]
        if len(serialized) > 12000:
            stored = {"result_chars": len(serialized), "summary": serialized[:12000] + "…"}
        else:
            stored = result if isinstance(result, dict) else {"result": result}
        update_job(conn, job_id, status="completed", progress=100, message="后台任务完成", result=stored)
        return 0
    except Exception as exc:
        traceback.print_exc(file=sys.stderr)
        try:
            update_job(conn, job_id, status="failed", progress=100, message="后台任务失败", error=str(exc)[-4000:])
        except Exception:
            pass
        return 1


def serve() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except json.JSONDecodeError:
            response = {"id": None, "ok": False, "error": "请求不是合法 JSON"}
        else:
            response = handle(request)
        sys.stdout.write(json.dumps(response, ensure_ascii=False) + "\n")
        sys.stdout.flush()
