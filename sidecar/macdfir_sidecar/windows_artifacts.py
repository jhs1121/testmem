from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job
from .toolchain import tool_python

OUTPUT_TABLES = {
    "windows_evtx_events.jsonl": ("windows_evtx", "Windows EVTX Events"),
    "windows_attack_correlation.jsonl": ("windows_attack_correlation", "Windows Attack Correlation"),
    "windows_registry_keys.jsonl": ("windows_registry", "Windows Registry Keys"),
    "browser_history.jsonl": ("browser_history", "Browser History"),
    "browser_downloads.jsonl": ("browser_history", "Browser Downloads"),
    "browser_cookies.jsonl": ("browser_cookies", "Browser Cookies"),
    "browser_credentials.jsonl": ("browser_credentials", "Browser Credential Metadata"),
    "browser_autofill.jsonl": ("browser_autofill", "Browser Autofill"),
    "browser_transform_decodings.jsonl": ("browser_transform_decodings", "Browser Transform Decodings"),
    "browser_behavior_analysis.jsonl": ("browser_behavior_analysis", "Browser Behavior Analysis"),
    "browser_bookmarks.jsonl": ("browser_bookmarks", "Browser Bookmarks"),
    "browser_cache.jsonl": ("browser_cache", "Browser Cache Entries"),
    "browser_extensions.jsonl": ("browser_extensions", "Browser Extensions"),
    "windows_mft_entries.jsonl": ("windows_mft", "Windows MFT Entries"),
    "windows_mft_timestomp.jsonl": ("windows_mft_timestomp", "Windows MFT Timestamp Discrepancies"),
    "windows_mft_slack.jsonl": ("windows_mft_slack", "Windows MFT Slack Hidden Data"),
    "windows_mft_slack_handoff.jsonl": ("analyst_handoff", "Windows MFT Slack Analyst Handoff"),
    "windows_usn_journal.jsonl": ("windows_usn", "Windows USN Journal"),
    "windows_registry_transaction_logs.jsonl": ("windows_registry_transaction_log", "Registry Transaction Log Strings"),
    "windows_lnk_files.jsonl": ("windows_lnk", "Windows Shortcut Files"),
    "windows_userassist.jsonl": ("windows_userassist", "Windows UserAssist"),
    "windows_prefetch.jsonl": ("windows_prefetch", "Windows Prefetch"),
    "windows_recycle_bin.jsonl": ("windows_recycle_bin", "Windows Recycle Bin Metadata"),
    "windows_typed_urls.jsonl": ("windows_typed_urls", "Windows Typed URLs"),
    "windows_amcache_programs.jsonl": ("windows_amcache_programs", "Amcache Program Execution Inventory"),
    "windows_shimcache_entries.jsonl": ("windows_shimcache_entries", "ShimCache Execution Recency"),
    "windows_shellbags.jsonl": ("windows_shellbags", "Explorer ShellBag Folder Views"),
    "windows_jumplist_entries.jsonl": ("windows_jumplist_entries", "Windows Jump List File Access"),
    "windows_registry_activity.jsonl": ("windows_registry_activity", "Windows Registry User Activity"),
    "windows_sam_accounts.jsonl": ("windows_sam_accounts", "Windows SAM Account Hashes"),
    "windows_lsa_secrets.jsonl": ("windows_lsa_secrets", "Windows LSA Secrets/Domain Cached Credentials"),
    "windows_gpp_cpasswords.jsonl": ("windows_gpp_cpasswords", "Windows GPP cpassword Credentials"),
    "windows_ntds_accounts.jsonl": ("windows_ntds_accounts", "NTDS.dit Offline Account Hashes"),
    "windows_sysmon_analysis.jsonl": ("windows_sysmon_analysis", "Sysmon Behavioral Analysis"),
    "windows_iis_analysis.jsonl": ("windows_iis_analysis", "IIS Web Server Forensics"),
    "windows_com_analysis.jsonl": ("windows_com_analysis", "Windows COM Registration Analysis"),
    "windows_dpapi_chromium_handoff.jsonl": ("windows_dpapi_chromium_handoff", "DPAPI Chromium Decryption Handoff"),
    "windows_service_analysis.jsonl": ("windows_service_analysis", "Windows Service Persistence Analysis"),
    "windows_scheduled_tasks.jsonl": ("windows_scheduled_tasks", "Windows Scheduled Task Analysis"),
    "windows_autostart_persistence.jsonl": ("windows_autostart_persistence", "Windows Autostart Persistence Analysis"),
    "windows_dedup_reconstruction.jsonl": ("windows_dedup_reconstruction", "Windows Data Deduplication Reconstruction"),
    "windows_npm_supply_chain.jsonl": ("windows_npm_supply_chain", "npm Supply Chain Analysis"),
    "windows_onedrive_sync.jsonl": ("windows_onedrive_sync", "OneDrive Sync Events"),
    "windows_recall.jsonl": ("windows_recall", "Windows Recall Analysis"),
    "windows_teams.jsonl": ("windows_teams", "Microsoft Teams Forensics"),
    "windows_hello_pin.jsonl": ("windows_hello_pin", "Windows Hello PIN Analysis"),
    "windows_ese_records.jsonl": ("windows_ese_records", "ESE/SRUM Database Records"),
    "windows_ese_tables.jsonl": ("windows_ese_tables", "ESE Database Schema"),
    "windows_browser_sessions.jsonl": ("windows_browser_sessions", "Browser Session Restore URLs"),
    "windows_remote_access.jsonl": ("windows_remote_access", "Windows Remote Access Software Logs"),
    "windows_notifications.jsonl": ("windows_notifications", "Windows System Notifications"),
    "windows_timeline.jsonl": ("windows_timeline", "Windows Timeline Activities"),
    "windows_wifi_profiles.jsonl": ("windows_wifi_profiles", "Windows WLAN Profiles"),
    "windows_everything_history.jsonl": ("windows_everything_history", "Everything Search/Run History"),
    "windows_generic_sqlite.jsonl": ("windows_generic_sqlite", "Windows Application SQLite Records"),
    "windows_rdp_connections.jsonl": ("windows_rdp_connections", "Windows RDP Connection Configs"),
    "windows_rdp_events.jsonl": ("windows_rdp_events", "Windows RDP/Terminal Services Events"),
    "windows_dpapi.jsonl": ("windows_dpapi", "Windows DPAPI MasterKey/Blob Metadata"),
    "windows_rdp_cache.jsonl": ("windows_rdp_cache", "Windows RDP Bitmap Cache Tiles"),
    "windows_thumbcache.jsonl": ("windows_thumbcache", "Windows Explorer Thumbnail Cache"),
    "windows_thumbs_db.jsonl": ("windows_thumbs_db", "Windows XP/Share Thumbs.db"),
    "windows_leveldb_records.jsonl": ("windows_leveldb_records", "Browser/Application LevelDB Records"),
    "windows_wechat_media.jsonl": ("windows_wechat_media", "Decoded WeChat DAT Media"),
    "windows_artifact_sources.jsonl": ("windows_artifact_sources", "Windows Artifact Sources"),
}


def windows_python() -> Path:
    python = tool_python("windows-artifacts")
    if not python:
        raise RuntimeError("Windows Artifact Parsers 未安装，请先在环境中心安装 windows-artifacts")
    return python


def ingest_windows_outputs(conn, case_id: int, evidence_id: int, job_id: int, output_dir: Path) -> dict[str, Any]:
    artifacts = []
    total_rows = 0
    for filename, (artifact_type, name) in OUTPUT_TABLES.items():
        table_path = output_dir / filename
        if not table_path.exists():
            continue
        with table_path.open("r", encoding="utf-8", errors="replace") as table_file:
            row_count = sum(1 for line in table_file if line.strip())
        if not row_count and filename != "windows_artifact_sources.jsonl":
            continue
        cur = conn.execute(
            """
            INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (
                case_id,
                evidence_id,
                job_id,
                artifact_type,
                "windows-artifacts",
                name,
                row_count,
                str(table_path),
                utc_now(),
                json.dumps({"source_table": str(table_path)}, ensure_ascii=False),
            ),
        )
        artifacts.append({"artifact_id": int(cur.lastrowid), "name": name, "row_count": row_count})
        total_rows += row_count
    conn.commit()
    return {"artifact_count": len(artifacts), "total_rows": total_rows, "artifacts": artifacts}


def write_windows_analyst_handoff(output_dir: Path, summary: dict[str, Any]) -> dict[str, int]:
    rows = []
    sources_path = output_dir / "windows_artifact_sources.jsonl"
    if sources_path.exists():
        with sources_path.open("r", encoding="utf-8", errors="replace") as handle:
            rows = [json.loads(line) for line in handle if line.strip()]
    enriched = []
    for row in rows[:300]:
        item = dict(row)
        path = Path(str(row.get("path") or ""))
        try:
            if path.is_file() and path.stat().st_size <= 200 * 1024 * 1024:
                item["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError:
            pass
        enriched.append(item)
    payload = {
        "sources": enriched,
        "summary": summary,
        "primary_tables": sorted(OUTPUT_TABLES),
        "manual_next_steps": [
            "Open Security.evtx rows and filter event_id 4624/4625/4634/4688/4697/7045 for logon, process, service and persistence reconstruction.",
            "Open registry hives directly for keys not represented in flattened rows; transaction-log handoff may contain uncommitted strings absent from committed hives.",
            "Open browser History/places.sqlite files directly when URL rows need visit counts, typed counts, transitions or timestamps beyond the flattened export.",
            "Correlate windows_mft_entries.jsonl with windows_usn_journal.jsonl by record_number/path to reconstruct creation, rename and deletion order.",
            "Use windows_lnk_files.jsonl for shortcut target paths, arguments, timestamps and volume serials; browser credential rows preserve encrypted DPAPI/NSS blobs for manual offline decryption.",
        ],
    }
    (output_dir / "windows_analyst_handoff.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = [
        "# Windows artifact analyst handoff",
        "",
        f"- Candidate files: `{summary.get('candidate_files', 0)}`; parsed: `{summary.get('parsed_files', 0)}`; errors: `{summary.get('errors', 0)}`",
        f"- EVTX `{summary.get('evtx_events', 0)}` rows; registry `{summary.get('registry_keys', 0)}`; browser `{summary.get('browser_history_rows', 0)}` + cookies/creds/autofill `{summary.get('browser_cookie_rows', 0)}/{summary.get('browser_credential_rows', 0)}/{summary.get('browser_autofill_rows', 0)}`; LNK `{summary.get('lnk_files', 0)}`; Prefetch `{summary.get('prefetch_rows', 0)}`; RecycleBin `{summary.get('recycle_bin_rows', 0)}`; Amcache `{summary.get('amcache_program_rows', 0)}`; ShimCache `{summary.get('shimcache_entry_rows', 0)}`; ShellBags `{summary.get('shellbag_rows', 0)}`; JumpLists `{summary.get('jumplist_entry_rows', 0)}`; registry activity `{summary.get('registry_activity_rows', 0)}`; ESE `{summary.get('ese_record_rows', 0)}`; browser sessions `{summary.get('browser_session_rows', 0)}`; remote access `{summary.get('remote_access_rows', 0)}`; notifications `{summary.get('notification_rows', 0)}`; WLAN `{summary.get('wifi_profile_rows', 0)}`; Everything `{summary.get('everything_history_rows', 0)}`; SQLite `{summary.get('generic_sqlite_rows', 0)}`; RDP `{summary.get('rdp_connection_rows', 0)}`; MFT `{summary.get('mft_entries', 0)}`/timestomp `{summary.get('mft_timestomp_rows', 0)}`; USN `{summary.get('usn_records', 0)}`",
        "",
        "Primary intermediate tables are the JSONL files beside this handoff. They preserve flattened rows; original artifact paths below remain the authoritative evidence for manual deep dives.",
        "",
        "## Source artifacts",
    ]
    for row in enriched[:120]:
        sha = str(row.get("sha256") or "")[:16]
        lines.append(f"- `{row.get('kind')}` `{row.get('path')}` rows `{row.get('rows', row.get('history_rows', ''))}` size `{row.get('size_bytes', '')}`" + (f" sha256 `{sha}`" if sha else ""))
    lines.extend([
        "",
        "## Manual next steps",
        "- Filter Security EVTX for event IDs 4624/4625/4634/4688/4697/7045 to reconstruct logons, processes, services and persistence.",
        "- Inspect registry transaction-log handoff before committed hive keys; deleted/uncommitted UTF-16LE strings often only survive in `.LOG1/.LOG2`.",
        "- Correlate MFT `record_number` and USN events by path/record number for create-rename-delete ordering; review windows_mft_timestomp.jsonl first for high-confidence created-time attribute discrepancies, then inspect the cited raw 1024-byte record offset.",
        "- Open browser SQLite files directly when flattened rows omit transition/typed-count details needed by the question; browser credential rows preserve DPAPI/NSS encrypted blobs for offline key recovery rather than plaintext.",
        "- Inspect browser_transform_decodings.jsonl for CyberChef/recipe-to-form correlations; even unresolved rows preserve recipe URLs, encoded-input hashes, and manual reverse steps.",
        "- Correlate `.lnk` relative paths, arguments, timestamps and volume serials with MFT/USN/USB evidence for execution and removable-media reconstruction.",
    ])
    (output_dir / "windows_analyst_handoff.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {"sources": len(enriched)}


def run_windows_artifact_scan(case_path: str, evidence_id: int, timeout: int = 1800, max_rows_per_source: int = 100000) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    evidence_path = Path(evidence["path"]).expanduser().resolve()
    if not evidence_path.exists():
        raise ValueError("证据路径不存在")
    python = windows_python()
    worker = Path(__file__).with_name("windows_worker.py")
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "windows:artifact_scan", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    command = [str(python), str(worker), str(evidence_path), str(output_dir), str(max(100, min(int(max_rows_per_source), 500000)))]
    (output_dir / "command.json").write_text(json.dumps(command, ensure_ascii=False, indent=2), encoding="utf-8")
    update_job(conn, job_id, status="running", progress=10, message="扫描 Windows EVTX/注册表/浏览器/$MFT artifact")
    try:
        completed = subprocess.run(command, text=True, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        update_job(conn, job_id, status="failed", progress=100, message="执行超时", error=f"超过 {timeout} 秒")
        return {"job_id": job_id, "status": "failed", "error": f"超过 {timeout} 秒"}
    (output_dir / "stdout.txt").write_text(completed.stdout, encoding="utf-8", errors="replace")
    (output_dir / "stderr.txt").write_text(completed.stderr, encoding="utf-8", errors="replace")
    if completed.returncode != 0:
        error = completed.stderr.strip() or completed.stdout.strip() or f"退出码 {completed.returncode}"
        update_job(conn, job_id, status="failed", progress=100, message="Windows artifact 解析失败", error=error[-4000:])
        return {"job_id": job_id, "status": "failed", "error": error[-4000:]}
    ingestion = ingest_windows_outputs(conn, case_id, evidence_id, job_id, output_dir)
    summary = json.loads((output_dir / "summary.json").read_text(encoding="utf-8")) if (output_dir / "summary.json").exists() else {}
    handoff = write_windows_analyst_handoff(output_dir, summary)
    summary["analyst_handoff"] = handoff
    result = {"output_dir": str(output_dir), "summary": summary, **ingestion}
    if not summary.get("candidate_files"):
        message = "完成，但未发现 EVTX/注册表/浏览器 History/places.sqlite 文件"
    else:
        message = (
            f"完成，{summary.get('candidate_files', 0)} 个候选文件，"
            f"EVTX {summary.get('evtx_events', 0)} 行，注册表 {summary.get('registry_keys', 0)} 行，事务日志线索 {summary.get('registry_transaction_log_rows', 0)} 行，浏览器 {summary.get('browser_history_rows', 0)} 行，MFT {summary.get('mft_entries', 0)} 行/USN {summary.get('usn_records', 0)} 行"
        )
    update_job(conn, job_id, status="completed", progress=100, message=message, result=result)
    audit(conn, "windows.scan_artifacts", {"job_id": job_id, "candidate_files": summary.get("candidate_files", 0), "rows": ingestion["total_rows"]})
    return {"job_id": job_id, "status": "completed", **result}
