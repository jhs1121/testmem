from __future__ import annotations

import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from scapy.all import DNS, DNSQR, IP, IPv6, Raw, TCP, UDP, PcapReader, conf

conf.verb = 0


def utc_iso(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat()


def clean_text(data: bytes, limit: int = 180) -> str:
    text = data[:limit].decode("utf-8", "replace")
    return "".join(char if char.isprintable() or char in "\r\n\t" else "." for char in text)


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")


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
            if TCP in packet:
                proto = "TCP"
                sport = int(packet[TCP].sport)
                dport = int(packet[TCP].dport)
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

    packet_path = output_dir / "network_packets.jsonl"
    conversation_path = output_dir / "network_conversations.jsonl"
    dns_http_path = output_dir / "network_dns_http.jsonl"
    write_jsonl(packet_path, packets)
    conversation_rows = sorted(conversations.values(), key=lambda item: item["bytes"], reverse=True)
    write_jsonl(conversation_path, conversation_rows)
    write_jsonl(dns_http_path, dns_http)
    summary = {
        "status": "completed",
        "packets": len(packets),
        "ip_packets": len(packets),
        "non_ip_packets": int(counts["non_ip"]),
        "conversations": len(conversation_rows),
        "dns_events": int(counts["dns"]),
        "http_requests": int(counts["http"]),
    }
    (output_dir / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
