import hashlib
import json
import re
from pathlib import Path
from typing import Any


ATT_OPCODES = {
    0x01: "Error Response",
    0x02: "Exchange MTU Request",
    0x03: "Exchange MTU Response",
    0x04: "Find Information Request",
    0x05: "Find Information Response",
    0x08: "Read By Type Request",
    0x09: "Read By Type Response",
    0x0A: "Read Request",
    0x0B: "Read Response",
    0x10: "Read By Group Type Request",
    0x11: "Read By Group Type Response",
    0x12: "Write Request",
    0x13: "Write Response",
    0x1B: "Handle Value Notification",
    0x1D: "Handle Value Indication",
    0x1E: "Handle Value Confirmation",
    0x52: "Write Command",
    0xD2: "Signed Write Command",
}
VALUE_OPCODES = {0x0B, 0x1B, 0x1D, 0x12, 0x52, 0xD2}


def printable_strings(data: bytes, minimum: int = 3) -> list[str]:
    return [m.group(0).decode("ascii", "replace") for m in re.finditer(rb"[ -~]{%d,}" % minimum, data)]


def preview_ascii(data: bytes, limit: int = 160) -> str:
    text = "".join(chr(byte) if 32 <= byte < 127 else "." for byte in data[:limit])
    return text


def parse_acl_payload(payload: bytes) -> dict[str, Any]:
    row: dict[str, Any] = {"raw_length": len(payload)}
    if len(payload) < 4:
        row["parse_error"] = "short_acl_payload"
        return row
    l2cap_length = int.from_bytes(payload[:2], "little")
    cid = int.from_bytes(payload[2:4], "little")
    row["l2cap_length"] = l2cap_length
    row["l2cap_cid"] = cid
    row["l2cap_cid_name"] = {1: "signaling", 2: "connectionless", 4: "attribute_protocol", 5: "le_signaling", 6: "security_manager"}.get(cid, "dynamic_or_other")
    sdu = payload[4:4 + l2cap_length] if 4 + l2cap_length <= len(payload) else payload[4:]
    row["sdu_length_captured"] = len(sdu)
    row["l2cap_truncated"] = len(sdu) < l2cap_length
    if cid == 4 and len(sdu) >= 1:
        opcode = sdu[0]
        row["att_opcode"] = opcode
        row["att_opcode_name"] = ATT_OPCODES.get(opcode, f"opcode_0x{opcode:02x}")
        if opcode == 0x0B and len(sdu) >= 2:
            value = sdu[1:]
            row["att_value_sha256"] = hashlib.sha256(value).hexdigest()
            row["att_value_length"] = len(value)
            row["att_value_preview"] = preview_ascii(value, 120)
        elif opcode in {0x1B, 0x1D, 0x12, 0x52, 0xD2} and len(sdu) >= 3:
            handle = int.from_bytes(sdu[1:3], "little")
            value = sdu[3:]
            row["att_handle"] = handle
            row["att_value_sha256"] = hashlib.sha256(value).hexdigest()
            row["att_value_length"] = len(value)
            row["att_value_preview"] = preview_ascii(value, 120)
    return row


def analyze_bluetooth_acl_payloads(events: list[dict[str, Any]], output_dir: Path) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Create manually continuable BLE ACL/L2CAP/ATT payload exports.

    events are small dicts collected while scanning packets; each includes timestamp,
    packet_index, HCI metadata, direction and the ACL payload after the 5-byte HCI ACL header.
    This deliberately exports transport bytes rather than claiming decrypted BLE link-layer
    contents; HCI captures are normally already host-visible plaintext but pairing/LL encryption
    state still matters for interpretation.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, Any]] = []
    groups: dict[tuple[Any, ...], dict[str, Any]] = {}
    stats = {"acl_payload_events": len(events), "att_values": 0, "acl_payload_groups": 0}

    for event in events:
        payload = event.get("payload", b"")
        parsed = parse_acl_payload(payload)
        key = (event.get("connection_handle"), parsed.get("l2cap_cid"), event.get("hci_direction"))
        group = groups.setdefault(key, {
            "connection_handle": event.get("connection_handle"),
            "l2cap_cid": parsed.get("l2cap_cid"),
            "l2cap_cid_name": parsed.get("l2cap_cid_name"),
            "hci_direction": event.get("hci_direction"),
            "payloads": [],
            "packet_indexes": [],
            "timestamps": [],
            "pb_flags": set(),
            "att_operations": [],
        })
        group["payloads"].append(payload)
        group["packet_indexes"].append(event.get("packet_index"))
        group["timestamps"].append(event.get("timestamp"))
        if event.get("pb_flag") is not None:
            group["pb_flags"].add(event.get("pb_flag"))

        row = {
            "type": "bluetooth_acl_payload",
            "kind": "bluetooth_acl_payload",
            "severity": "info",
            "timestamp": event.get("timestamp"),
            "packet_index": event.get("packet_index"),
            "connection_handle": event.get("connection_handle"),
            "hci_direction": event.get("hci_direction"),
            "pb_flag": event.get("pb_flag"),
            "payload_length": len(payload),
            **{k: v for k, v in parsed.items() if k not in {"raw_length"}},
        }
        rows.append(row)
        if parsed.get("att_opcode") in VALUE_OPCODES:
            stats["att_values"] += 1
            att_row = {
                "type": "bluetooth_att_value",
                "kind": "bluetooth_att_value",
                "severity": "medium" if parsed.get("att_opcode") in {0x0B, 0x1B, 0x1D} else "info",
                "timestamp": event.get("timestamp"),
                "packet_index": event.get("packet_index"),
                "connection_handle": event.get("connection_handle"),
                "hci_direction": event.get("hci_direction"),
                "att_opcode": parsed.get("att_opcode"),
                "att_opcode_name": parsed.get("att_opcode_name"),
                "att_handle": parsed.get("att_handle"),
                "att_value_length": parsed.get("att_value_length"),
                "att_value_sha256": parsed.get("att_value_sha256"),
                "att_value_preview": parsed.get("att_value_preview"),
                "manual_next_step": "ATT value bytes are exported as host-visible HCI evidence. Interpret attribute handles using GATT service discovery packets in this capture; do not infer physical layer encryption/decryption state from these bytes alone.",
            }
            if att_row.get("att_handle") is None:
                att_row.pop("att_handle", None)
            rows.append(att_row)
            group["att_operations"].append({"opcode": parsed.get("att_opcode"), "handle": parsed.get("att_handle"), "packet_index": event.get("packet_index")})

    for number, (key, group) in enumerate(sorted(groups.items(), key=lambda item: str(item[0])), 1):
        combined = b"".join(group["payloads"])
        export_path = output_dir / f"bluetooth_acl_group_{number:04d}.bin"
        export_path.write_bytes(combined)
        strings = []
        for text in printable_strings(combined):
            if text not in strings:
                strings.append(text)
            if len(strings) >= 40:
                break
        summary = {
            "type": "bluetooth_acl_payload_summary",
            "kind": "bluetooth_acl_payload_summary",
            "severity": "medium" if strings else "info",
            "connection_handle": group.get("connection_handle"),
            "l2cap_cid": group.get("l2cap_cid"),
            "l2cap_cid_name": group.get("l2cap_cid_name"),
            "hci_direction": group.get("hci_direction"),
            "packet_count": len(group["packet_indexes"]),
            "packet_indexes": group["packet_indexes"][:200],
            "first_seen": group["timestamps"][0] if group["timestamps"] else "",
            "last_seen": group["timestamps"][-1] if group["timestamps"] else "",
            "payload_bytes_exported": len(combined),
            "sha256": hashlib.sha256(combined).hexdigest(),
            "export_path": str(export_path),
            "printable_strings": strings,
            "string_preview": strings[:12],
            "att_operations": group["att_operations"][:100],
            "pb_flags": sorted(group["pb_flags"]),
            "manual_next_step": "Open the exported concatenated ACL payload bytes and per-packet JSON rows. Fragment boundaries are preserved through packet indexes and PB flags; concatenation is a review aid, not proof of application-layer message ordering. Map ATT handles using GATT discovery traffic before attributing characteristic meaning.",
        }
        rows.append(summary)
    stats["acl_payload_groups"] = len(groups)
    return rows, stats
