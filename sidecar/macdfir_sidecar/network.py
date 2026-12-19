from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any

from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .archive_extract import artifact_password_candidates
from .jobs import create_job, update_job
from .toolchain import tool_python

OUTPUT_TABLES = {
    "network_capture_metadata.jsonl": "network_capture_metadata",
    "network_dhcp.jsonl": "network_dhcp",
    "network_packets.jsonl": "network_packets",
    "network_conversations.jsonl": "network_conversations",
    "network_dns_http.jsonl": "network_dns_http",
    "network_http_transactions.jsonl": "network_http_transactions",
    "network_http_objects.jsonl": "network_http_objects",
    "network_http2_streams.jsonl": "network_http2_streams",
    "network_websocket_messages.jsonl": "network_websocket_messages",
    "network_tls13_decrypted_records.jsonl": "network_tls13_decrypted_records",
    "network_tls12_decrypted_records.jsonl": "network_tls12_decrypted_records",
    "network_cobaltstrike_configs.jsonl": "network_cobaltstrike_configs",
    "network_cobaltstrike_traffic.jsonl": "network_cobaltstrike_traffic",
    "network_decoded_payloads.jsonl": "network_decoded_payloads",
    "network_webshell_command_chains.jsonl": "network_webshell_command_chains",
    "network_custom_control_channel.jsonl": "network_custom_control_channel",
    "network_attack_indicators.jsonl": "network_attack_indicators",
    "network_service_inference.jsonl": "network_service_inference",
    "network_portscan_behavior.jsonl": "network_portscan_behavior",
    "network_ddos_attack_patterns.jsonl": "network_ddos_attack_patterns",
    "network_record_blob_transfers.jsonl": "network_record_blob_transfers",
    "network_cross_protocol_chains.jsonl": "network_cross_protocol_chains",
    "network_dns_label_exfiltration.jsonl": "network_dns_label_exfiltration",
    "network_udp_channel_chunks.jsonl": "network_udp_channel_chunks",
    "network_dns_udp_chains.jsonl": "network_dns_udp_chains",
    "network_ray_jobs.jsonl": "network_ray_jobs",
    "network_encrypted_beacon_infrastructure.jsonl": "network_encrypted_beacon_infrastructure",
    "network_tls_infrastructure_sequences.jsonl": "network_tls_infrastructure_sequences",
    "network_xworm_c2.jsonl": "network_xworm_c2",
    "network_clickfix_panel_chains.jsonl": "network_clickfix_panel_chains",
    "network_xor_stream_candidates.jsonl": "network_xor_stream_candidates",
    "network_blockchain_rpc_resolver.jsonl": "network_blockchain_rpc_resolver",
    "network_rmm_infrastructure.jsonl": "network_rmm_infrastructure",
    "network_stealer_smtp_exfil.jsonl": "network_stealer_smtp_exfil",
    "network_stealer_recon_ipcheck.jsonl": "network_stealer_recon_ipcheck",
    "network_distributed_posts.jsonl": "network_distributed_posts",
    "network_meterpreter_packets.jsonl": "network_meterpreter_packets",
    "network_email_messages.jsonl": "network_email_messages",
    "network_identity_records.jsonl": "network_identity_records",
    "network_ntlm_credentials.jsonl": "network_ntlm_credentials",
    "network_mssntp_timeroasting.jsonl": "network_mssntp_timeroasting",
    "network_mssntp_timeroast_cracked.jsonl": "network_mssntp_timeroast_cracked",
    "network_tls_sessions.jsonl": "network_tls_sessions",
    "network_encrypted_tcp_streams.jsonl": "network_encrypted_tcp_streams",
    "network_encrypted_udp_streams.jsonl": "network_encrypted_udp_streams",
    "network_ics_protocols.jsonl": "network_ics_protocols",
    "network_ics_covert.jsonl": "network_ics_covert",
    "network_usb_hid.jsonl": "network_usb_hid",
    "network_arp.jsonl": "network_arp",
    "network_beacon_periodicity.jsonl": "network_beacon_periodicity",
    "network_bluetooth_hci.jsonl": "network_bluetooth_hci",
    "network_bluetooth_acl_payloads.jsonl": "network_bluetooth_acl_payloads",
    "network_cctv_iot.jsonl": "network_cctv_iot",
    "network_dcerpc.jsonl": "network_dcerpc",
    "network_ftp_sessions.jsonl": "network_ftp_sessions",
    "network_gtp.jsonl": "network_gtp",
    "network_heartbleed_tls_recovery.jsonl": "network_heartbleed_tls_recovery",
    "network_http_post_reassembly.jsonl": "network_http_post_reassembly",
    "network_http_query_xor_exfil.jsonl": "network_http_query_xor_exfil",
    "network_ipid_covert_channels.jsonl": "network_ipid_covert_channels",
    "network_kerberos.jsonl": "network_kerberos",
    "network_krp_protocol.jsonl": "network_krp_protocol",
    "network_ldap_protocol.jsonl": "network_ldap_protocol",
    "network_mongodb_protocol.jsonl": "network_mongodb_protocol",
    "network_mqtt_protocol.jsonl": "network_mqtt_protocol",
    "network_mysql_protocol.jsonl": "network_mysql_protocol",
    "network_pcapng_metadata.jsonl": "network_pcapng_metadata",
    "network_postgres_protocol.jsonl": "network_postgres_protocol",
    "network_quic_long_headers.jsonl": "network_quic_long_headers",
    "network_quic_initial_decryption.jsonl": "network_quic_initial_decryption",
    "network_raw_tcp_files.jsonl": "network_raw_tcp_files",
    "network_rdp_protocol.jsonl": "network_rdp_protocol",
    "network_rtp_media.jsonl": "network_rtp_media",
    "network_sip_signaling.jsonl": "network_sip_signaling",
    "network_sip_tcp.jsonl": "network_sip_tcp",
    "network_smb2_protocol.jsonl": "network_smb2_protocol",
    "network_smb3_encrypted_sessions.jsonl": "network_smb3_encrypted_sessions",
    "network_smb3_decrypted_messages.jsonl": "network_smb3_decrypted_messages",
    "network_smb3_reconstructed_files.jsonl": "network_smb3_reconstructed_files",
    "network_winrm_encrypted_sessions.jsonl": "network_winrm_encrypted_sessions",
    "network_winrm_decrypted_messages.jsonl": "network_winrm_decrypted_messages",
    "network_winrm_powershell_fragments.jsonl": "network_winrm_powershell_fragments",
    "network_socks_tunnels.jsonl": "network_socks_tunnels",
    "network_numbered_frame_reassembly.jsonl": "network_numbered_frame_reassembly",
    "network_binary_chunk_reassembly.jsonl": "network_binary_chunk_reassembly",
    "network_sqli_comparisons.jsonl": "network_sqli_comparisons",
    "network_ssh_sessions.jsonl": "network_ssh_sessions",
    "network_syn_burst_covert.jsonl": "network_syn_burst_covert",
    "network_tds_mssql.jsonl": "network_tds_mssql",
    "network_reverse_shell_sessions.jsonl": "network_reverse_shell_sessions",
    "network_sliver_c2.jsonl": "network_sliver_c2",
    "network_havoc_c2.jsonl": "network_havoc_c2",
    "network_malware_family_traffic.jsonl": "network_malware_family_traffic",
    "network_webmail_investigation.jsonl": "network_webmail_investigation",
    "network_netsupport_rat.jsonl": "network_netsupport_rat",
    "network_nbns.jsonl": "network_nbns",
    "network_browser_protocol.jsonl": "network_browser_protocol",
    "network_cldap_netlogon.jsonl": "network_cldap_netlogon",
    "network_vault_sync.jsonl": "network_vault_sync",
    "network_wireguard.jsonl": "network_wireguard",
    "network_wpa_eapol_messages.jsonl": "network_wpa_eapol_messages",
    "network_wpa_handshakes.jsonl": "network_wpa_handshakes",
}


def network_python() -> Path:
    python = tool_python("network-tools")
    if not python:
        raise RuntimeError("Network Forensics Tools 未安装，请先在环境中心安装 network-tools")
    return python


def ingest_network_outputs(conn, case_id: int, evidence_id: int, job_id: int, output_dir: Path) -> dict[str, Any]:
    artifacts = []
    total_rows = 0
    for filename, name in OUTPUT_TABLES.items():
        table_path = output_dir / filename
        if not table_path.exists():
            continue
        with table_path.open("r", encoding="utf-8", errors="replace") as table_file:
            row_count = sum(1 for line in table_file if line.strip())
        cur = conn.execute(
            """
            INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (
                case_id,
                evidence_id,
                job_id,
                "network_analysis",
                "scapy",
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


def run_network_analysis(case_path: str, evidence_id: int, timeout: int = 1800) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    evidence_path = Path(evidence["path"])
    if not evidence_path.is_file():
        raise ValueError("网络流量分析需要 pcap/pcapng 文件证据")
    python = network_python()
    worker = Path(__file__).with_name("network_worker.py")
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "network:pcap", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    command = [str(python), str(worker), str(evidence_path), str(output_dir)]
    (output_dir / "command.json").write_text(json.dumps(command, ensure_ascii=False, indent=2), encoding="utf-8")
    env = os.environ.copy()
    candidates = artifact_password_candidates(case_path, limit=120)
    if candidates:
        env["MACDFIR_NETWORK_PASSWORD_CANDIDATES"] = "\n".join(candidates)
    try:
        sliver_key_files = sorted((root / "artifacts").glob("job_*/sliver_controlled_session_keys.json"), key=lambda item: item.stat().st_mtime, reverse=True)[:20]
        if sliver_key_files:
            env["MACDFIR_SLIVER_KEY_FILE"] = "\n".join(str(path) for path in sliver_key_files)
    except Exception:
        pass
    try:
        implant_rows = conn.execute("SELECT path, evidence_type, size_bytes FROM evidence WHERE evidence_type='program_binary' AND size_bytes<=67108864 ORDER BY id DESC LIMIT 10").fetchall()
        implant_paths = [str(row[0]) for row in implant_rows if row[0] and Path(str(row[0])).is_file()]
        if implant_paths:
            env["MACDFIR_SLIVER_IMPLANT_BINARY"] = "\n".join(implant_paths)
    except Exception:
        pass
    nt_hashes: list[str] = []
    try:
        artifact_rows = conn.execute("SELECT storage_path FROM artifacts ORDER BY id DESC LIMIT 80").fetchall()
        for artifact_row in artifact_rows:
            if len(nt_hashes) >= 240:
                break
            try:
                artifact_path = Path(artifact_row[0])
                if not artifact_path.is_file() or artifact_path.stat().st_size > 64 * 1024 * 1024:
                    continue
                text = artifact_path.read_text(encoding="utf-8", errors="replace")[:12 * 1024 * 1024]
            except Exception:
                continue
            for match in re.finditer(r"(?<![0-9a-fA-F])[0-9a-fA-F]{32}(?![0-9a-fA-F])", text):
                value = match.group(0).lower()
                if value not in nt_hashes:
                    nt_hashes.append(value)
                if len(nt_hashes) >= 240:
                    break
    except Exception:
        pass
    if nt_hashes:
        env["MACDFIR_SMB3_NT_HASHES"] = ",".join(nt_hashes)
    update_job(conn, job_id, status="running", progress=10, message="解析 PCAP/PCAPNG 数据包")
    try:
        completed = subprocess.run(command, text=True, capture_output=True, timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        update_job(conn, job_id, status="failed", progress=100, message="执行超时", error=f"超过 {timeout} 秒")
        return {"job_id": job_id, "status": "failed", "error": f"超过 {timeout} 秒"}
    (output_dir / "stdout.txt").write_text(completed.stdout, encoding="utf-8", errors="replace")
    (output_dir / "stderr.txt").write_text(completed.stderr, encoding="utf-8", errors="replace")
    if completed.returncode != 0:
        error = completed.stderr.strip() or completed.stdout.strip() or f"退出码 {completed.returncode}"
        update_job(conn, job_id, status="failed", progress=100, message="网络流量解析失败", error=error[-4000:])
        return {"job_id": job_id, "status": "failed", "error": error[-4000:]}
    ingestion = ingest_network_outputs(conn, case_id, evidence_id, job_id, output_dir)
    summary = json.loads((output_dir / "summary.json").read_text(encoding="utf-8")) if (output_dir / "summary.json").exists() else {}
    result = {"output_dir": str(output_dir), "summary": summary, **ingestion}
    update_job(
        conn,
        job_id,
        status="completed",
        progress=100,
        message=f"完成，{summary.get('packets', 0)} 个数据包，{summary.get('conversations', 0)} 个会话",
        result=result,
    )
    audit(conn, "network.analyze", {"job_id": job_id, "packets": summary.get("packets", 0)})
    return {"job_id": job_id, "status": "completed", **result}
