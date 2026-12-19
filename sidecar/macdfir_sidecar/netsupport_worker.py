"""NetSupport Manager/RAT HTTP gateway traffic analysis.

The public protocol is newline-form HTTP with key=value bodies. CMD=ENCD is a
bespoke encrypted envelope; current public research does not provide a reliable
offline decryptor, so this module deliberately exports exact encrypted blobs and
plaintext registration/cadence evidence instead of guessing plaintext.
"""
from __future__ import annotations

import hashlib
import json
import re
import statistics
from pathlib import Path
from typing import Any, Callable


def parse_netsupport_kv(body: bytes) -> dict[str, bytes]:
    fields: dict[str, bytes] = {}
    data_match = re.search(rb"(?m)^DATA=", body)
    parse_end = data_match.start() if data_match else len(body)
    for line in body[:parse_end].split(b"\n")[:80]:
        line = line.rstrip(b"\r")
        if b"=" not in line:
            continue
        key, value = line.split(b"=", 1)
        if re_key(key):
            fields[key.decode("ascii", "replace").upper()] = value
    if data_match:
        # DATA is arbitrary binary in the real captures. Newline is the field
        # separator for ordinary keys, but ciphertext itself may contain LF;
        # because DATA is emitted as the final key, preserve everything after
        # the marker and remove only the protocol's one trailing LF.
        encrypted = body[data_match.end():]
        if encrypted.endswith(b"\n"):
            encrypted = encrypted[:-1]
        fields["DATA"] = encrypted
    return fields


def re_key(key: bytes) -> bool:
    return bool(key) and len(key) <= 32 and all(65 <= c <= 90 or 48 <= c <= 57 or c == 95 for c in key)


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    import math
    return -sum((count / len(data)) * math.log2(count / len(data)) for count in counts if count)


def write_netsupport_handoff(rows: list[dict[str, Any]], output_dir: Path) -> dict[str, str]:
    if not rows:
        return {}
    md = ["# NetSupport Manager/RAT analyst handoff", "", "`CMD=ENCD` uses NetSupport's bespoke encrypted envelope. Public reverse-engineering has not produced a reliable offline decryptor; exported DATA blobs are exact evidence for live-client oracle or future static-key analysis. Do not mistake TCP/443 for TLS: this gateway is cleartext HTTP with LF-only line endings.", ""]
    manifest = []
    for index, row in enumerate(rows, 1):
        manifest.append(row)
        md.append(f"## {index}. {row.get('kind')}")
        for key in ("timestamp", "first_seen", "last_seen", "src", "sport", "dst", "dport", "client", "client_port", "gateway", "gateway_port", "host", "url", "cmd", "user_agent", "server", "client_version", "protocol_ver", "client_name", "hostname", "macaddress", "port", "server_version", "result", "poll_count", "activity_count", "message_count", "encrypted_envelope_count", "client_encrypted_envelope_count", "server_encrypted_envelope_count", "unique_encrypted_hashes", "median_poll_interval_seconds", "repeated_fixed_ciphertext_clusters", "repeated_encrypted_envelopes", "victim_ip", "victim_hostname", "victim_mac", "user_account", "user_full_name", "attribution_confidence", "answer_candidate", "repeated_ciphertext_count", "inference", "pre_c2_http_object_count", "pre_c2_dns_query_count", "pre_c2_tls_session_count", "pre_c2_hosts", "encrypted_data_sha256", "encrypted_data_bytes", "encrypted_data_entropy", "exported_path"):
            if row.get(key) not in (None, "", []):
                md.append(f"- {key}: `{row[key]}`")
        for dns_row in row.get("pre_c2_dns_queries") or []:
            md.append(f"- pre_c2_dns: `{dns_row.get('timestamp', '')}` `{dns_row.get('query', '')}` answer=`{dns_row.get('answer_text', '')}` packet=`{dns_row.get('packet_index', '')}`")
        for tls_row in row.get("pre_c2_tls_sessions") or []:
            md.append(f"- pre_c2_tls: `{tls_row.get('timestamp', '')}` sni=`{tls_row.get('server_name', '')}` dst=`{tls_row.get('dst', '')}` ja3=`{tls_row.get('ja3_md5', '')}`")
        for obj in row.get("http_objects") or []:
            md.append(f"- http_object: `{obj.get('timestamp', '')}` `{obj.get('host', '')}{obj.get('url', '')}` size={obj.get('size_bytes', 0)} type={obj.get('content_type', '')} sha256={obj.get('sha256', '')} path=`{obj.get('path', '')}`")
        for evidence in row.get("attribution_evidence") or []:
            detail = ", ".join(f"{key}={value}" for key, value in evidence.items() if value not in (None, "", []))
            md.append(f"- evidence: {detail}")
        if row.get("manual_next_step"):
            md.append(f"- next: {row['manual_next_step']}")
        md.append("")
    md_path = output_dir / "netsupport_analyst_handoff.md"
    json_path = output_dir / "netsupport_analyst_handoff.json"
    md_path.write_text("\n".join(md), encoding="utf-8")
    json_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    return {"markdown": str(md_path), "json": str(json_path)}


def analyze_netsupport_http_streams(
    tcp_streams: dict[Any, Any],
    output_dir: Path,
    assemble_segments: Callable[[Any], tuple[bytes, bool]],
    http_messages: Callable[[bytes], list[dict[str, Any]]],
    request_parts: Callable[[str], tuple[str, str, str]],
    http_methods: tuple[bytes, ...],
    http_start: Any,
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    encrypted_dir = output_dir / "netsupport_encrypted_envelopes"
    controlled_entries: list[dict[str, Any]] = []
    encrypted_count = 0

    def message_timestamps(segments: list[dict[str, Any]], messages: list[dict[str, Any]]) -> dict[int, str]:
        # NetSupport's small gateway requests are normally one packet each. Map
        # message order to packet order only when counts are compatible; this is
        # sufficient for poll cadence but intentionally labelled approximate.
        starts = []
        for segment in sorted(segments, key=lambda item: (item.get("timestamp", ""), int(item.get("index") or 0))):
            payload = bytes(segment.get("payload") or b"")
            if payload.startswith(http_methods) or payload.startswith(b"HTTP/"):
                starts.append(segment.get("timestamp", ""))
        if len(starts) >= len(messages) and starts:
            return {id(message): starts[index] for index, message in enumerate(messages)}
        first = next((item.get("timestamp", "") for item in segments if item.get("timestamp")), "")
        return {id(message): first for message in messages}

    for stream_key, directions in tcp_streams.items():
        stream_rows_before = len(rows)
        poll_times: list[str] = []
        stream_meta: dict[str, Any] = {}
        encrypted_hashes: set[str] = set()
        for direction, segments in directions.items():
            data, truncated = assemble_segments(segments)
            if not data or (not data[:2048].startswith(http_methods) and not http_start.match(data[:2048])):
                continue
            messages = http_messages(data)
            if not messages:
                continue
            timestamps = message_timestamps(segments, messages)
            src, sport, dst, dport = direction
            first_seen = min((item.get("timestamp", "") for item in segments), default="")
            for message in messages:
                first_line = message.get("first_line", "")
                headers = message.get("headers", {})
                body = bytes(message.get("body") or b"")
                fields = parse_netsupport_kv(body)
                cmd = fields.get("CMD", b"").decode("ascii", "replace")
                user_agent = headers.get("user-agent", "")
                server = headers.get("server", "")
                is_client = user_agent.startswith("NetSupport Manager")
                is_gateway = server.startswith("NetSupport Gateway")
                if not (is_client or is_gateway or cmd in {"OPEN", "OPEN_REPLY", "POLL", "ENCD"}):
                    continue
                method, target, path = request_parts(first_line) if not first_line.startswith("HTTP/") else ("", "", "")
                timestamp = timestamps.get(id(message), first_seen)
                base = {"timestamp": timestamp, "src": src, "sport": sport, "dst": dst, "dport": dport, "host": headers.get("host", ""), "url": target, "method": method, "stream_truncated": truncated, "cmd": cmd, "user_agent": user_agent, "server": server, "body_bytes": len(body)}
                stream_meta.update({"client": src if is_client else stream_meta.get("client", ""), "client_port": sport if is_client else stream_meta.get("client_port", ""), "gateway": dst if is_client else src if is_gateway else stream_meta.get("gateway", ""), "gateway_port": dport if is_client else sport if is_gateway else stream_meta.get("gateway_port", ""), "user_agent": user_agent or stream_meta.get("user_agent", ""), "server": server or stream_meta.get("server", ""), "host": headers.get("host", "") or stream_meta.get("host", "")})
                if cmd == "POLL":
                    poll_times.append(timestamp)
                    rows.append({**base, "kind": "netsupport_poll", "severity": "high", "info": fields.get("INFO", b"").decode("ascii", "replace"), "ack": fields.get("ACK", b"").decode("ascii", "replace"), "manual_next_step": "NetSupport plaintext poll. Treat TCP/443 as HTTP only because the bytes are HTTP; correlate this client with NBNS/DHCP/Kerberos/SAMR identity evidence and inspect surrounding ENCD exports."})
                elif cmd == "OPEN":
                    safe_fields = {}
                    for key, value in fields.items():
                        if key == "GSK":
                            safe_fields["gsk_sha256"] = hashlib.sha256(value).hexdigest()
                            safe_fields["gsk_bytes"] = len(value)
                        else:
                            safe_fields[key.lower()] = value.decode("utf-8", "replace")
                    controlled_entries.append({"type": "registration", "src": src, "sport": sport, "dst": dst, "dport": dport, "timestamp": timestamp, "gsk": fields.get("GSK", b"").decode("utf-8", "replace"), "warning": "controlled forensic credential; do not copy into reports or command lines"})
                    rows.append({**base, "kind": "netsupport_registration", "severity": "critical", **safe_fields, "manual_next_step": "NetSupport OPEN registration is plaintext. GSK is a reusable derived credential and is redacted from ordinary rows; use the chmod-600 controlled registration export only when active validation/replay is explicitly authorized."})
                elif cmd == "OPEN_REPLY":
                    reply_fields = {key.lower(): value.decode("utf-8", "replace") for key, value in fields.items() if key != "DATA"}
                    rows.append({**base, "kind": "netsupport_open_reply", "severity": "high", **reply_fields, "manual_next_step": "NetSupport gateway registration reply. SERVER_VERSION/CMPI explain gateway version and poll interval; correlate with following poll cadence."})
                elif cmd == "ENCD":
                    encrypted = fields.get("DATA", b"")
                    encrypted_hash = hashlib.sha256(encrypted).hexdigest()
                    encrypted_hashes.add(encrypted_hash)
                    exported_path = ""
                    if encrypted and encrypted_count < 500:
                        try:
                            encrypted_dir.mkdir(parents=True, exist_ok=True)
                            target = encrypted_dir / f"netsupport_encd_{encrypted_count + 1:04d}.bin"
                            target.write_bytes(encrypted)
                            exported_path = str(target)
                            encrypted_count += 1
                        except OSError:
                            exported_path = ""
                    rows.append({**base, "kind": "netsupport_encrypted_envelope", "severity": "high", "es": fields.get("ES", b"").decode("ascii", "replace"), "encrypted_data_sha256": encrypted_hash, "encrypted_data_bytes": len(encrypted), "encrypted_data_entropy": round(entropy(encrypted), 3), "distinct_byte_values": len(set(encrypted)), "exported_path": exported_path, "manual_next_step": "Exact NetSupport CMD=ENCD encrypted DATA blob. Current public research indicates a bespoke stream-like scheme in HTCTL32.DLL/PCICL32.DLL with no reliable offline key recovery; do not claim plaintext. Use a controlled live-client decryption oracle or malware/config analysis, then preserve transformed output with this blob hash."})
                elif is_client or is_gateway:
                    rows.append({**base, "kind": "netsupport_http_message", "severity": "medium", "plaintext_preview": body[:300].decode("utf-8", "replace"), "manual_next_step": "NetSupport-shaped HTTP message without a recognized CMD. Review exact exported stream/body before inferring protocol semantics."})
        stream_rows = rows[stream_rows_before:]
        if stream_rows:
            numeric_times = []
            activity_values = sorted(str(row.get("timestamp") or "") for row in stream_rows if row.get("src") == stream_meta.get("client"))
            for value in activity_values:
                try:
                    from datetime import datetime
                    numeric_times.append(datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp())
                except Exception:
                    pass
            intervals = [b - a for a, b in zip(numeric_times, numeric_times[1:]) if 0 < b - a < 600]
            time_values = sorted(str(row.get("timestamp") or "") for row in stream_rows if row.get("timestamp"))
            client_envelopes = sum(1 for row in stream_rows if row.get("kind") == "netsupport_encrypted_envelope" and row.get("src") == stream_meta.get("client"))
            server_envelopes = sum(1 for row in stream_rows if row.get("kind") == "netsupport_encrypted_envelope" and row.get("src") == stream_meta.get("gateway"))
            summary = {"kind": "netsupport_gateway_session_summary", "severity": "critical", "timestamp": time_values[0] if time_values else "", "first_seen": time_values[0] if time_values else "", "last_seen": time_values[-1] if time_values else "", **stream_meta, "poll_count": len(poll_times), "activity_count": len(activity_values), "message_count": len(stream_rows), "encrypted_envelope_count": sum(1 for row in stream_rows if row.get("kind") == "netsupport_encrypted_envelope"), "client_encrypted_envelope_count": client_envelopes, "server_encrypted_envelope_count": server_envelopes, "unique_encrypted_hashes": len(encrypted_hashes), "registration_present": any(row.get("kind") == "netsupport_registration" for row in stream_rows), "median_poll_interval_seconds": round(statistics.median(intervals), 3) if intervals else 0, "activity_intervals_seconds": [round(value, 3) for value in intervals[:40]], "manual_next_step": "Correlate the client endpoint with NBNS/DHCP hostnames and Kerberos/SAMR account evidence. Encrypted ENCD blobs are exported; do not present cadence or User-Agent alone as proof of executed commands."}
            rows.insert(stream_rows_before, summary)
    encrypted_groups: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        if row.get("kind") == "netsupport_encrypted_envelope" and row.get("encrypted_data_sha256"):
            encrypted_groups.setdefault(str(row["encrypted_data_sha256"]), []).append(row)
    cluster_rows = []
    for encrypted_hash, group in encrypted_groups.items():
        if len(group) < 2:
            continue
        first_time = min(str(row.get("timestamp") or "") for row in group)
        last_time = max(str(row.get("timestamp") or "") for row in group)
        for row in group:
            row["repeated_ciphertext_count"] = len(group)
            row["repeated_ciphertext_first_seen"] = first_time
            row["repeated_ciphertext_last_seen"] = last_time
            row["ciphertext_repetition_meaning"] = "identical fixed plaintext or deterministic encryption inference; not decrypted content"
        if len(group) >= 3:
            cluster_rows.append({"kind": "netsupport_fixed_ciphertext_cluster", "severity": "medium", "timestamp": first_time, "src": group[0].get("src", ""), "sport": group[0].get("sport", ""), "dst": group[0].get("dst", ""), "dport": group[0].get("dport", ""), "encrypted_data_sha256": encrypted_hash, "encrypted_data_bytes": group[0].get("encrypted_data_bytes", 0), "repeated_ciphertext_count": len(group), "first_seen": first_time, "last_seen": last_time, "exported_paths": [row.get("exported_path", "") for row in group[:50] if row.get("exported_path")], "inference": "fixed-message/keepalive candidate" if int(group[0].get("encrypted_data_bytes") or 0) <= 32 else "repeated fixed encrypted message candidate", "answer_candidate": f"{len(group)}x/{group[0].get('encrypted_data_bytes', 0)}bytes/{encrypted_hash[:16]}", "manual_next_step": "This is ciphertext-pattern evidence only. Exact repetition is consistent with a fixed plaintext message under deterministic/static encryption, but plaintext must not be asserted without a key or oracle. Use timestamps and cadence as behavioral evidence and retain one exported blob hash as representative."})
    if cluster_rows:
        insert_at = next((index for index, row in enumerate(rows) if row.get("kind") == "netsupport_encrypted_envelope"), len(rows))
        rows[insert_at:insert_at] = cluster_rows
    for row in rows:
        if row.get("kind") == "netsupport_gateway_session_summary":
            row["repeated_fixed_ciphertext_clusters"] = len(cluster_rows)
            row["repeated_encrypted_envelopes"] = sum(max(0, len(group) - 1) for group in encrypted_groups.values())
    if controlled_entries:
        controlled = output_dir / "netsupport_controlled_registration.json"
        controlled.write_text(json.dumps(controlled_entries, ensure_ascii=False, indent=2), encoding="utf-8")
        controlled.chmod(0o600)
        for row in rows:
            if row.get("kind") == "netsupport_registration":
                row["controlled_registration_path"] = str(controlled)
    return rows
