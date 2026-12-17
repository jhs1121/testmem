from __future__ import annotations

import json
import re
import sys
import gzip
import zlib
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from scapy.all import DNS, IP, IPv6, Raw, TCP, UDP, PcapReader, conf

conf.verb = 0

HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH ")
HTTP_START = re.compile(rb"(?m)^((GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\s+[^\s]+\s+HTTP/|HTTP/\d(?:\.\d)?\s+\d{3})")
MAX_STREAM_BYTES = 5 * 1024 * 1024
BODY_PREVIEW = 2000


def utc_iso(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat()


def clean_text(data: bytes, limit: int = 180) -> str:
    text = data[:limit].decode("utf-8", "replace")
    return "".join(char if char.isprintable() or char in "\r\n\t" else "." for char in text)


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")


def assemble_segments(segments: list[dict[str, Any]], max_bytes: int = MAX_STREAM_BYTES) -> tuple[bytes, bool]:
    output = bytearray()
    end_seq: int | None = None
    truncated = False
    for segment in sorted(segments, key=lambda item: (item["seq"], item["index"])):
        seq = int(segment["seq"])
        payload = bytes(segment["payload"])
        if not payload:
            continue
        if end_seq is None:
            end_seq = seq
        if seq < end_seq:
            overlap = end_seq - seq
            if overlap >= len(payload):
                continue
            payload = payload[overlap:]
            seq = end_seq
        elif seq > end_seq:
            output.extend(b"\x00" * min(seq - end_seq, 4096))
            end_seq = seq
        remaining = max_bytes - len(output)
        if remaining <= 0:
            truncated = True
            break
        if len(payload) > remaining:
            output.extend(payload[:remaining])
            end_seq += remaining
            truncated = True
            break
        output.extend(payload)
        end_seq += len(payload)
    return bytes(output), truncated


def parse_headers(block: bytes) -> tuple[str, dict[str, str]]:
    text = block.decode("iso-8859-1", "replace")
    lines = text.split("\r\n")
    first_line = lines[0] if lines else ""
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        headers[key.strip().lower()] = value.strip()
    return first_line, headers


def http_messages(data: bytes) -> list[dict[str, Any]]:
    messages = []
    for match in HTTP_START.finditer(data):
        start = match.start()
        header_end = data.find(b"\r\n\r\n", start)
        if header_end < 0:
            continue
        first_line, headers = parse_headers(data[start:header_end])
        body_start = header_end + 4
        content_length = 0
        try:
            content_length = int(headers.get("content-length", "0"))
        except ValueError:
            content_length = 0
        body_end = min(len(data), body_start + content_length) if content_length else body_start
        if not content_length:
            next_match = HTTP_START.search(data, body_start)
            if next_match:
                body_end = next_match.start()
            else:
                body_end = min(len(data), body_start + 65536)
        body = data[body_start:body_end]
        messages.append({"offset": start, "first_line": first_line, "headers": headers, "body": body})
    messages.sort(key=lambda item: item["offset"])
    return messages


def parse_form_fields(headers: dict[str, str], body: bytes) -> dict[str, str]:
    content_type = headers.get("content-type", "")
    sample = body[:500]
    printable = sum(1 for byte in sample if byte in b"\r\n\t" or 32 <= byte < 127)
    mostly_text = bool(sample) and printable / len(sample) > 0.85
    if "application/x-www-form-urlencoded" not in content_type and (b"=" not in sample or not mostly_text):
        return {}
    try:
        parsed = parse_qs(body[:20000].decode("utf-8", "replace"), keep_blank_values=True)
    except Exception:
        return {}
    return {key: values[-1] if values else "" for key, values in parsed.items() if key.lower() in {"user", "username", "login", "name", "pass", "password", "passwd", "pwd", "cmd", "command", "exec", "shell"} or len(key) < 80}


def request_parts(first_line: str) -> tuple[str, str, str]:
    parts = first_line.split()
    if len(parts) < 2:
        return "", "", ""
    method = parts[0]
    target = parts[1]
    try:
        path = urlsplit(target).path or target
        query = urlsplit(target).query
        if query:
            path = f"{path}?{query}"
    except ValueError:
        path = target
    return method, target, path



def decode_chunked(body: bytes, max_bytes: int = 20 * 1024 * 1024) -> bytes:
    output = bytearray()
    offset = 0
    for _ in range(20000):
        line_end = body.find(b"\r\n", offset)
        if line_end < 0:
            return body
        try:
            size_text = body[offset:line_end].split(b";", 1)[0].strip()
            size = int(size_text, 16)
        except ValueError:
            return body
        offset = line_end + 2
        if size == 0:
            return bytes(output)
        if offset + size > len(body) or len(output) + size > max_bytes:
            return bytes(output)
        output.extend(body[offset:offset + size])
        offset += size
        if body[offset:offset + 2] != b"\r\n":
            return bytes(output)
        offset += 2
    return bytes(output)


def decode_http_body(headers: dict[str, str], body: bytes) -> tuple[bytes, list[str]]:
    transforms = []
    decoded = body
    if "chunked" in headers.get("transfer-encoding", "").lower():
        new_value = decode_chunked(decoded)
        if new_value != decoded:
            transforms.append("chunked")
            decoded = new_value
    encoding = headers.get("content-encoding", "").lower()
    try:
        if "gzip" in encoding:
            decoded = gzip.decompress(decoded)
            transforms.append("gzip")
        elif "deflate" in encoding:
            try:
                decoded = zlib.decompress(decoded)
            except zlib.error:
                decoded = zlib.decompress(decoded, -15)
            transforms.append("deflate")
        elif "br" in encoding:
            try:
                import brotli  # type: ignore
                decoded = brotli.decompress(decoded)
                transforms.append("brotli")
            except Exception:
                pass
    except Exception:
        pass
    return decoded, transforms


def object_extension(content_type: str, body: bytes) -> str:
    if body.startswith(b"MZ"):
        return ".exe"
    if body.startswith(b"PK\x03\x04"):
        return ".zip"
    if body.startswith(b"%PDF"):
        return ".pdf"
    if body.startswith(b"\x89PNG"):
        return ".png"
    if body.startswith(b"\xff\xd8\xff"):
        return ".jpg"
    if body.startswith(b"GIF8"):
        return ".gif"
    if "html" in content_type:
        return ".html"
    if "json" in content_type:
        return ".json"
    if content_type.startswith("text/"):
        return ".txt"
    return ".bin"

def analyze_http_streams(streams: dict[tuple[Any, ...], dict[tuple[Any, ...], list[dict[str, Any]]]], object_dir: Path | None = None) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, int]]:
    transactions: list[dict[str, Any]] = []
    indicators: list[dict[str, Any]] = []
    stats = defaultdict(int)
    object_rows: list[dict[str, Any]] = []
    object_bytes = 0
    if object_dir is not None:
        object_dir.mkdir(parents=True, exist_ok=True)
    for key, directions in streams.items():
        assembled: dict[tuple[Any, ...], tuple[bytes, bool, str]] = {}
        for direction, segments in directions.items():
            data, truncated = assemble_segments(segments)
            first_seen = min((item["timestamp"] for item in segments), default="")
            assembled[direction] = (data, truncated, first_seen)
        for direction, (data, truncated, first_seen) in assembled.items():
            if not data[:2048].startswith(HTTP_METHODS) and not HTTP_START.match(data[:2048]):
                continue
            src, sport, dst, dport = direction
            requests = [message for message in http_messages(data) if not message["first_line"].startswith("HTTP/")]
            if not requests:
                continue
            reverse = (dst, dport, src, sport)
            response_data = assembled.get(reverse, (b"", False, ""))[0]
            responses = [message for message in http_messages(response_data) if message["first_line"].startswith("HTTP/")]
            for index, request in enumerate(requests):
                method, target, path = request_parts(request["first_line"])
                response = responses[index] if index < len(responses) else (responses[-1] if responses and len(requests) == 1 else None)
                response_first = response["first_line"] if response else ""
                response_headers = response["headers"] if response else {}
                response_body_raw = response["body"] if response else b""
                response_headers_for_decode = response_headers if response else {}
                response_body, response_transforms = decode_http_body(response_headers_for_decode, response_body_raw)
                request_body, request_transforms = decode_http_body(request["headers"], request["body"])
                status = ""
                if response_first:
                    parts = response_first.split()
                    if len(parts) > 1 and parts[1].isdigit():
                        status = parts[1]
                form = parse_form_fields(request["headers"], request_body)
                host = request["headers"].get("host", "")
                combined_text = (target + "\n" + clean_text(request_body, 4000) + "\n" + clean_text(response_body, 4000)).lower()
                row = {
                    "timestamp": first_seen,
                    "src": src,
                    "sport": sport,
                    "dst": dst,
                    "dport": dport,
                    "method": method,
                    "host": host,
                    "url": target,
                    "path": path,
                    "request_headers": request["headers"],
                    "request_body_preview": clean_text(request_body, BODY_PREVIEW),
                    "form_fields": form,
                    "status": status,
                    "response_first_line": response_first,
                    "location": response_headers.get("location", ""),
                    "content_type": response_headers.get("content-type", ""),
                    "response_body_preview": clean_text(response_body, BODY_PREVIEW),
                    "request_content_decoding": request_transforms,
                    "response_content_decoding": response_transforms,
                    "stream_truncated": truncated,
                }
                if object_dir is not None and response_body and len(response_body) >= 32 and len(object_rows) < 300 and object_bytes + len(response_body) <= 100 * 1024 * 1024:
                    safe_base = re.sub(r"[^A-Za-z0-9_.-]+", "_", (host + "_" + path).strip("_"))[:90] or "object"
                    extension = object_extension(response_headers.get("content-type", ""), response_body)
                    object_name = f"{len(object_rows)+1:04d}_{safe_base}{extension}"
                    object_path = object_dir / object_name
                    try:
                        object_path.write_bytes(response_body)
                        object_row = {"path": str(object_path), "file_name": object_name, "size_bytes": len(response_body), "content_type": response_headers.get("content-type", ""), "host": host, "url": target, "status": status, "src": src, "dst": dst, "timestamp": first_seen, "decoding": response_transforms}
                        object_rows.append(object_row)
                        object_bytes += len(response_body)
                        row["exported_object"] = object_row
                        stats["http_objects"] = len(object_rows)
                    except OSError:
                        pass
                transactions.append(row)
                stats["http_transactions"] += 1
                decoded_target = unquote(target).lower()
                if "../" in decoded_target or "..\\" in decoded_target:
                    indicators.append({"timestamp": first_seen, "type": "path_traversal", "severity": "high", "src": src, "dst": dst, "host": host, "path": path, "evidence": target[:500]})
                if any(token in combined_text for token in ["redis_port", "redis_host", "db_name", "db_user", "db_pass", "database", "wp-config", ".env"]):
                    indicators.append({"timestamp": first_seen, "type": "sensitive_config_disclosure", "severity": "high", "src": src, "dst": dst, "host": host, "path": path, "evidence": clean_text(response_body or request_body, 500)})
                if ".onion" in host.lower() or decoded_target.startswith("/tor/") or dport in {9001, 9030, 9050, 9051} or sport in {9001, 9030, 9050, 9051}:
                    indicators.append({"timestamp": first_seen, "type": "tor_or_darkweb_traffic", "severity": "high", "src": src, "dst": dst, "host": host, "path": path, "evidence": target[:500]})
                if any(key in form for key in ["cmd", "command", "exec", "shell"]) or any(token in decoded_target for token in ["cmd=", "command=", "shell=", "eval("]):
                    indicators.append({"timestamp": first_seen, "type": "webshell_command", "severity": "critical", "src": src, "dst": dst, "host": host, "path": path, "evidence": json.dumps(form, ensure_ascii=False)[:500] or target[:500]})
                credential_keys = {key for key in form if any(token in key.lower() for token in ["pass", "pwd"])}
                user_keys = {key for key in form if any(token in key.lower() for token in ["user", "login", "name"])}
                if method == "POST" and credential_keys:
                    row_indicator = {"timestamp": first_seen, "type": "login_attempt", "severity": "medium", "src": src, "dst": dst, "host": host, "path": path, "username": next((form[key] for key in user_keys if form.get(key)), ""), "password_present": True, "status": status, "location": response_headers.get("location", "")}
                    if status in {"200", "301", "302", "303"} and response_headers.get("location") and "login" not in response_headers.get("location", "").lower():
                        row_indicator["type"] = "login_success_candidate"
                        row_indicator["severity"] = "high"
                    indicators.append(row_indicator)
        for direction, (data, truncated, first_seen) in assembled.items():
            src, sport, dst, dport = direction
            if sport == 6379 or dport == 6379:
                indicators.append({"timestamp": first_seen, "type": "redis_traffic", "severity": "high", "src": src, "dst": dst, "sport": sport, "dport": dport, "evidence": clean_text(data, 500)})
    login_groups: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for indicator in indicators:
        if indicator.get("type") in {"login_attempt", "login_success_candidate"}:
            login_groups[(str(indicator.get("host")), str(indicator.get("path")), str(indicator.get("src")))].append(indicator)
    for (host, path, src), rows in login_groups.items():
        if len(rows) >= 5:
            indicators.append({"timestamp": rows[0].get("timestamp", ""), "type": "password_bruteforce", "severity": "high", "src": src, "host": host, "path": path, "attempt_count": len(rows), "success_candidates": sum(1 for row in rows if row.get("type") == "login_success_candidate")})
    stats["attack_indicators"] = len(indicators)
    if object_dir is not None:
        write_jsonl(object_dir.parent / "network_http_objects.jsonl", object_rows)
    return transactions, indicators, dict(stats)


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: network_worker.py input.pcap output_dir", file=sys.stderr)
        return 2
    input_path = Path(sys.argv[1])
    output_dir = Path(sys.argv[2])
    output_dir.mkdir(parents=True, exist_ok=True)

    packets: list[dict[str, Any]] = []
    dns_http: list[dict[str, Any]] = []
    conversations: dict[tuple[Any, ...], dict[str, Any]] = {}
    tcp_streams: dict[tuple[Any, ...], dict[tuple[Any, ...], list[dict[str, Any]]]] = defaultdict(lambda: defaultdict(list))
    counts = defaultdict(int)

    with PcapReader(str(input_path)) as reader:
        for index, packet in enumerate(reader):
            counts["packets"] += 1
            ip = packet.getlayer(IP) or packet.getlayer(IPv6)
            if not ip:
                counts["non_ip"] += 1
                continue
            src = str(ip.src)
            dst = str(ip.dst)
            proto = "IP"
            sport = ""
            dport = ""
            info = ""
            payload = b""
            tcp_seq = 0
            if TCP in packet:
                proto = "TCP"
                sport = int(packet[TCP].sport)
                dport = int(packet[TCP].dport)
                tcp_seq = int(packet[TCP].seq)
                info = f"flags={packet[TCP].flags}"
            elif UDP in packet:
                proto = "UDP"
                sport = int(packet[UDP].sport)
                dport = int(packet[UDP].dport)
            if Raw in packet:
                payload = bytes(packet[Raw].load)
            preview = clean_text(payload) if payload else ""
            row = {
                "index": index,
                "timestamp": utc_iso(float(packet.time)),
                "src": src,
                "dst": dst,
                "protocol": proto,
                "sport": sport,
                "dport": dport,
                "length": len(packet),
                "info": info,
                "payload_preview": preview,
            }
            packets.append(row)

            first = tuple(sorted([(src, sport), (dst, dport)]))
            key = (first[0][0], first[0][1], first[1][0], first[1][1], proto)
            convo = conversations.setdefault(
                key,
                {
                    "endpoint_a": f"{first[0][0]}:{first[0][1]}",
                    "endpoint_b": f"{first[1][0]}:{first[1][1]}",
                    "protocol": proto,
                    "packets": 0,
                    "bytes": 0,
                    "first_seen": row["timestamp"],
                    "last_seen": row["timestamp"],
                },
            )
            convo["packets"] += 1
            convo["bytes"] += len(packet)
            convo["last_seen"] = row["timestamp"]
            if proto == "TCP" and payload:
                direction = (src, sport, dst, dport)
                tcp_streams[key][direction].append({"seq": tcp_seq, "payload": payload, "timestamp": row["timestamp"], "index": index})

            if DNS in packet and packet[DNS].qd:
                try:
                    query = packet[DNS].qd.qname.decode("utf-8", "replace").rstrip(".")
                except Exception:
                    query = repr(packet[DNS].qd.qname)
                dns_row = {
                    "timestamp": row["timestamp"],
                    "type": "dns_query",
                    "src": src,
                    "dst": dst,
                    "query": query,
                    "response_code": getattr(packet[DNS], "rcode", ""),
                    "qtype": getattr(packet[DNS].qd, "qtype", ""),
                    "is_response": int(getattr(packet[DNS], "qr", 0)),
                }
                dns_http.append(dns_row)
                counts["dns"] += 1

            if payload:
                upper_preview = preview.upper()
                if upper_preview.startswith(("GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ")):
                    first_line = preview.splitlines()[0] if preview.splitlines() else ""
                    host = ""
                    for line in preview.splitlines()[1:20]:
                        if line.lower().startswith("host:"):
                            host = line.split(":", 1)[1].strip()
                            break
                    dns_http.append(
                        {
                            "timestamp": row["timestamp"],
                            "type": "http_request",
                            "src": src,
                            "dst": dst,
                            "method": first_line.split(" ", 1)[0],
                            "request": first_line[:300],
                            "host": host,
                        }
                    )
                    counts["http"] += 1

    transactions, indicators, stream_stats = analyze_http_streams(tcp_streams, output_dir / "http_objects")
    dns_by_src: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in dns_http:
        if row.get("type") == "dns_query":
            dns_by_src[str(row.get("src", ""))].append(row)
    for src, rows in dns_by_src.items():
        query_rows = [row for row in rows if not row.get("is_response")]
        lengths = [len(str(row.get("query", ""))) for row in query_rows]
        txt_rows = [row for row in query_rows if str(row.get("qtype")) == "16"]
        repeated: dict[str, int] = defaultdict(int)
        for row in txt_rows:
            labels = str(row.get("query", "")).strip(".").split(".")
            repeated[".".join(labels[-2:]) if len(labels) >= 2 else str(row.get("query", ""))] += 1
        repeated_domain, repeated_count = max(repeated.items(), key=lambda item: item[1]) if repeated else ("", 0)
        if len(query_rows) >= 50 and (sum(lengths) / max(len(lengths), 1) > 28 or max(lengths, default=0) > 60):
            sample = max((str(row.get("query", "")) for row in query_rows), key=len)
            indicators.append({"timestamp": rows[0].get("timestamp", ""), "type": "dns_tunneling_or_exfiltration", "severity": "high", "src": src, "query_count": len(query_rows), "average_query_length": round(sum(lengths) / len(lengths), 2), "max_query_length": max(lengths), "evidence": sample[:300]})
            stream_stats["dns_tunneling_indicators"] = stream_stats.get("dns_tunneling_indicators", 0) + 1
        elif len(txt_rows) >= 20 and len(query_rows) and len(txt_rows) / len(query_rows) > 0.03:
            sample = str(txt_rows[0].get("query", ""))
            indicators.append({"timestamp": txt_rows[0].get("timestamp", ""), "type": "suspicious_dns_txt_channel", "severity": "high", "src": src, "query_count": len(query_rows), "txt_query_count": len(txt_rows), "repeated_domain": repeated_domain, "repeated_count": repeated_count, "evidence": sample[:300]})
            stream_stats["dns_tunneling_indicators"] = stream_stats.get("dns_tunneling_indicators", 0) + 1
    stream_stats["attack_indicators"] = len(indicators)
    packet_path = output_dir / "network_packets.jsonl"
    conversation_path = output_dir / "network_conversations.jsonl"
    dns_http_path = output_dir / "network_dns_http.jsonl"
    transactions_path = output_dir / "network_http_transactions.jsonl"
    indicators_path = output_dir / "network_attack_indicators.jsonl"
    write_jsonl(packet_path, packets)
    conversation_rows = sorted(conversations.values(), key=lambda item: item["bytes"], reverse=True)
    write_jsonl(conversation_path, conversation_rows)
    write_jsonl(dns_http_path, dns_http)
    write_jsonl(transactions_path, transactions)
    write_jsonl(indicators_path, indicators)
    summary = {
        "status": "completed",
        "packets": len(packets),
        "ip_packets": len(packets),
        "non_ip_packets": int(counts["non_ip"]),
        "conversations": len(conversation_rows),
        "dns_events": int(counts["dns"]),
        "http_requests": int(counts["http"]),
        "tcp_streams": len(tcp_streams),
        **stream_stats,
    }
    (output_dir / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
