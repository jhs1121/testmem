"""USB Mass Storage / SCSI Bulk-Only-Transport forensic reconstruction."""
from __future__ import annotations

import gzip
import hashlib
import json
import re
import struct
import zlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

def usbms_embedded_object_extent(data: bytes, offset: int, kind: str, max_size: int = 64 * 1024 * 1024) -> int:
    remaining = min(len(data) - offset, max_size)
    if remaining <= 0:
        return 0
    if kind == "png":
        end = data.find(b"IEND", offset + 8)
        if end >= 0:
            return min(remaining, end + 8 - offset)
    elif kind == "jpeg":
        end = data.find(b"\xff\xd9", offset + 2)
        if end >= 0:
            return min(remaining, end + 2 - offset)
    elif kind == "gzip":
        try:
            decoder = zlib.decompressobj(31)
            chunk = data[offset:offset + remaining]
            decoder.decompress(chunk)
            consumed = len(chunk) - len(decoder.unused_data)
            if consumed > 10:
                return consumed
        except Exception:
            pass
    elif kind == "zip":
        end = data.find(b"PK\x05\x06", offset + 4)
        if end >= 0 and end + 22 <= len(data):
            comment_length = int.from_bytes(data[end + 20:end + 22], "little")
            return min(remaining, end + 22 + comment_length - offset)
    elif kind == "tar":
        # tar is 512-byte blocked; two zero blocks normally terminate it.
        cursor = offset
        while cursor + 1024 <= min(len(data), offset + remaining):
            if data[cursor:cursor + 1024] == b"\x00" * 1024:
                return cursor + 1024 - offset
            cursor += 512
    # Binary formats whose exact length needs format-specific parsing still get a
    # bounded byte-exact window for manual carving rather than no intermediate.
    return min(remaining, 16 * 1024 * 1024)


CBW_SIGNATURE = b"USBC"
CSW_SIGNATURE = b"USBS"
USB_LINUX = 189
USB_LINUX_MMAPPED = 220
USBPCAP = 249

SCSI_OPCODES = {
    0x00: "TEST UNIT READY", 0x03: "REQUEST SENSE", 0x12: "INQUIRY", 0x1A: "MODE SENSE(6)",
    0x1B: "START STOP UNIT", 0x1E: "PREVENT/ALLOW MEDIUM REMOVAL", 0x25: "READ CAPACITY(10)",
    0x28: "READ(10)", 0x2A: "WRITE(10)", 0x2F: "VERIFY(10)", 0x35: "SYNCHRONIZE CACHE(10)",
    0x5A: "MODE SENSE(10)", 0x9E: "READ CAPACITY(16)", 0xA0: "REPORT LUNS", 0xA8: "READ(12)", 0xAA: "WRITE(12)",
}
PRINTABLE_RE = re.compile(rb"[ -~]{4,}")


def utc_iso(timestamp: float | None) -> str:
    if timestamp is None:
        return ""
    return datetime.fromtimestamp(float(timestamp), tz=timezone.utc).isoformat().replace("+00:00", "Z")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def iter_pcap_packets(path: Path) -> Iterator[tuple[int, int, float, bytes]]:
    data = path.read_bytes()
    if len(data) < 24:
        return
    magic = data[:4]
    endian = "<"
    nano = False
    if magic == b"\xd4\xc3\xb2\xa1":
        endian = "<"
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian = ">"
    elif magic == b"\x4d\x3c\xb2\xa1":
        endian = "<"; nano = True
    elif magic == b"\xa1\xb2\x3c\x4d":
        endian = ">"; nano = True
    else:
        return
    linktype = struct.unpack_from(endian + "I", data, 20)[0]
    pos = 24
    index = 0
    scale = 1_000_000_000 if nano else 1_000_000
    while pos + 16 <= len(data):
        sec, fraction, captured, original = struct.unpack_from(endian + "IIII", data, pos)
        pos += 16
        payload = data[pos:pos + captured]
        pos += captured
        if len(payload) < min(captured, 1):
            break
        yield index, linktype, sec + fraction / scale, payload
        index += 1


def iter_capture_packets(path: Path) -> Iterator[tuple[int, int, float, bytes]]:
    """Yield (packet index, linktype, timestamp, payload) from classic pcap or simple pcapng."""
    data = path.read_bytes()
    if len(data) >= 12 and data[:4] == b"\x0a\x0d\x0d\x0a":
        endian = "<" if data[8:12] == b"\x4d\x3c\x2b\x1a" else ">"
        pos = 0
        interfaces: list[int] = []
        packet_index = 0
        while pos + 12 <= len(data):
            block_type, block_len = struct.unpack_from(endian + "II", data, pos)
            if block_len < 12 or pos + block_len > len(data):
                break
            body = data[pos + 8:pos + block_len - 4]
            if block_type == 1 and len(body) >= 8:
                interfaces.append(struct.unpack_from(endian + "H", body, 0)[0])
            elif block_type == 6 and len(body) >= 20:
                interface_id, high, low, captured, _original = struct.unpack_from(endian + "IIIII", body, 0)
                timestamp = (((high << 32) | low) / 1_000_000)
                payload = body[20:20 + captured]
                linktype = interfaces[interface_id] if interface_id < len(interfaces) else 0
                yield packet_index, linktype, timestamp, payload
                packet_index += 1
            elif block_type == 3 and len(body) >= 4:
                original = struct.unpack_from(endian + "I", body, 0)[0]
                payload = body[4:4 + original]
                linktype = interfaces[0] if interfaces else 0
                yield packet_index, linktype, 0.0, payload
                packet_index += 1
            pos += block_len
        return
    yield from iter_pcap_packets(path)


def parse_usbmon(packet: bytes, linktype: int) -> dict[str, Any] | None:
    header_len = 48 if linktype == USB_LINUX else 64 if linktype == USB_LINUX_MMAPPED else 0
    if not header_len or len(packet) < header_len:
        return None
    transfer_type = packet[9]
    endpoint = packet[10]
    data_len = struct.unpack_from("<I", packet, 36)[0]
    captured = packet[header_len:header_len + data_len]
    event = chr(packet[8]) if 32 <= packet[8] < 127 else ""
    direction_in = bool(endpoint & 0x80)
    has_data = bool(captured) and ((event == "S" and not direction_in) or (event == "C" and direction_in) or event not in {"S", "C"})
    return {
        "format": "usbmon", "event": event, "transfer_type": transfer_type, "endpoint": endpoint,
        "direction": "in" if direction_in else "out", "device": packet[11], "bus": struct.unpack_from("<H", packet, 12)[0],
        "urb_length": struct.unpack_from("<I", packet, 32)[0], "data_length": data_len, "payload": captured if has_data else b"",
        "status": struct.unpack_from("<i", packet, 28)[0],
    }


def parse_usbpcap(packet: bytes, linktype: int) -> dict[str, Any] | None:
    if linktype != USBPCAP or len(packet) < 27:
        return None
    header_len = struct.unpack_from("<H", packet, 0)[0]
    if header_len < 27 or len(packet) < header_len:
        return None
    transfer_type = packet[22]
    endpoint = packet[21]
    data_len = struct.unpack_from("<I", packet, 23)[0]
    payload = packet[header_len:header_len + data_len]
    info = packet[16]
    return {
        "format": "usbpcap", "event": "C" if info & 1 else "S", "transfer_type": transfer_type, "endpoint": endpoint,
        "direction": "in" if endpoint & 0x80 else "out", "device": struct.unpack_from("<H", packet, 19)[0],
        "bus": struct.unpack_from("<H", packet, 17)[0], "urb_length": data_len, "data_length": data_len,
        "payload": payload, "status": struct.unpack_from("<i", packet, 10)[0],
    }


def parse_usb_packet(packet: bytes, linktype: int) -> dict[str, Any] | None:
    return parse_usbmon(packet, linktype) or parse_usbpcap(packet, linktype)


def scsi_decode(cdb: bytes) -> dict[str, Any]:
    if not cdb:
        return {"opcode": 0, "operation": "empty-cdb"}
    opcode = cdb[0]
    result: dict[str, Any] = {"opcode": opcode, "operation": SCSI_OPCODES.get(opcode, f"SCSI opcode 0x{opcode:02x}")}
    if opcode in {0x28, 0x2A, 0x2F} and len(cdb) >= 10:
        result["lba"] = int.from_bytes(cdb[2:6], "big")
        result["block_count"] = int.from_bytes(cdb[7:9], "big")
    elif opcode in {0xA8, 0xAA} and len(cdb) >= 12:
        result["lba"] = int.from_bytes(cdb[2:6], "big")
        result["block_count"] = int.from_bytes(cdb[6:10], "big")
    elif opcode == 0x25:
        result["lba"] = None
        result["block_count"] = None
    return result


def fat_directory_entries(data: bytes, transfer: dict[str, Any]) -> list[dict[str, Any]]:
    rows = []
    # FAT entries are 32-byte records inside sector-aligned directory writes.
    # Validate conservatively to avoid interpreting file payload as filenames.
    for sector_off in range(0, len(data) - 31, 512):
        for entry_off in range(sector_off, min(sector_off + 512, len(data) - 31), 32):
            entry = data[entry_off:entry_off + 32]
            attr = entry[11]
            if attr == 0x0F or not entry[0] or entry[0] in {0x20, 0xFF}:
                continue
            if attr not in {0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x21, 0x22, 0x24, 0x30, 0x32, 0x36}:
                continue
            name_raw = entry[:8]
            ext_raw = entry[8:11]
            allowed = bytes(range(0x20, 0x7F)) + b"\xe5"
            if any(byte not in allowed for byte in name_raw + ext_raw):
                continue
            name = (name_raw + b"." + ext_raw).decode("ascii", "replace").replace(" ", "").strip(".")
            if len(name) < 2:
                continue
            rows.append({
                "kind": "usbms_fat_directory_entry", "name": name, "deleted": entry[0] == 0xE5,
                "attribute_hex": f"0x{attr:02x}", "first_cluster": int.from_bytes(entry[26:28], "little"),
                "size_bytes": int.from_bytes(entry[28:32], "little"), "transfer_tag": transfer.get("tag"),
                "lba": transfer.get("lba"), "entry_offset_in_transfer": entry_off,
                "evidence_offset_bytes": (int(transfer.get("lba") or 0) * 512 + entry_off) if transfer.get("lba") is not None else "",
                "manual_next_step": "FAT directory entry reconstructed from a byte-exact USB write. Entry 0xE5 means deletion-marker overwrite, not a normal filename. Correlate first_cluster and size_bytes with neighboring file-content writes to manually recover the file.",
            })
    return rows


def scan_embedded_magic(data: bytes) -> list[dict[str, Any]]:
    signatures = [
        (b"\x89PNG\r\n\x1a\n", "png"), (b"\xff\xd8\xff", "jpeg"), (b"PK\x03\x04", "zip"),
        (b"\x1f\x8b\x08", "gzip"), (b"%PDF-", "pdf"), (b"ustar", "tar"),
    ]
    rows = []
    for magic, kind in signatures:
        start = 0
        while len(rows) < 40:
            offset = data.find(magic, start)
            if offset < 0:
                break
            if kind != "tar" or (offset >= 257 and data[offset - 257:offset - 256].strip(b"\x00")):
                rows.append({"kind": "embedded_magic", "file_type": kind, "offset": offset - (257 if kind == "tar" and offset >= 257 else 0)})
            start = offset + 1
    rows.sort(key=lambda row: int(row["offset"]))
    return rows[:40]


def ascii_strings(data: bytes, limit: int = 12) -> list[str]:
    return [match.group().decode("ascii", "replace")[:200] for match in list(PRINTABLE_RE.finditer(data))[:limit]]


def analyze_usbms_capture(capture_path: Path, output_dir: Path, max_transfer_export: int = 128 * 1024 * 1024) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    output_dir.mkdir(parents=True, exist_ok=True)
    export_dir = output_dir / "usbms_transfers"
    active: dict[tuple[int, int], dict[str, Any]] = {}
    transfers: list[dict[str, Any]] = []
    usb_packets = 0
    bulk_packets = 0
    unsupported_linktypes: set[int] = set()

    def finalize(key: tuple[int, int], csw: bytes | None, packet_index: int, timestamp: float) -> None:
        transfer = active.pop(key, None)
        if not transfer:
            return
        data = bytes(transfer.pop("data"))
        expected = int(transfer.get("expected_bytes") or 0)
        transfer["captured_data_bytes"] = len(data)
        transfer["data_complete"] = len(data) >= expected if expected else True
        transfer["data_truncated"] = bool(expected and len(data) < expected)
        transfer["end_packet_index"] = packet_index
        transfer["end_timestamp"] = utc_iso(timestamp)
        if csw and len(csw) >= 13:
            transfer["csw_tag"] = int.from_bytes(csw[4:8], "little")
            transfer["data_residue"] = int.from_bytes(csw[8:12], "little")
            transfer["command_status"] = csw[12]
        if data:
            transfer["data_sha256"] = sha256(data[:expected or len(data)])
        transfer["data_preview_strings"] = ascii_strings(data[:2 * 1024 * 1024])
        transfers.append(transfer)
        transfer["_payload"] = data[:expected or len(data)]

    for index, linktype, timestamp, frame in iter_capture_packets(capture_path):
        if linktype not in {USB_LINUX, USB_LINUX_MMAPPED, USBPCAP}:
            unsupported_linktypes.add(linktype)
            continue
        parsed = parse_usb_packet(frame, linktype)
        if not parsed:
            continue
        usb_packets += 1
        if int(parsed["transfer_type"]) != 3:
            continue
        bulk_packets += 1
        payload = parsed["payload"]
        key = (int(parsed["bus"]), int(parsed["device"]))
        if payload.startswith(CBW_SIGNATURE) and len(payload) >= 31:
            if key in active:
                finalize(key, None, index, timestamp)
            cdb_len = min(int(payload[14]), max(0, len(payload) - 15))
            cdb = payload[15:15 + cdb_len]
            decoded = scsi_decode(cdb)
            active[key] = {
                "kind": "usbms_transfer", "tag": int.from_bytes(payload[4:8], "little"),
                "expected_bytes": int.from_bytes(payload[8:12], "little"), "cbw_flags": payload[12],
                "data_direction": "device-to-host" if payload[12] & 0x80 else "host-to-device",
                "lun": payload[13], "cdb_hex": cdb.hex(), **decoded,
                "bus": key[0], "device": key[1], "first_packet_index": index, "first_timestamp": utc_iso(timestamp),
                "data": bytearray(), "data_packet_indexes": [],
            }
        elif payload.startswith(CSW_SIGNATURE) and len(payload) >= 13:
            tag = int.from_bytes(payload[4:8], "little")
            matched_key = key if key in active and active[key].get("tag") == tag else next((candidate for candidate, item in active.items() if item.get("tag") == tag), key)
            finalize(matched_key, payload, index, timestamp)
        elif payload and key in active:
            transfer = active[key]
            transfer["data"].extend(payload)
            if len(transfer["data_packet_indexes"]) < 1000:
                transfer["data_packet_indexes"].append(index)
            transfer["last_data_timestamp"] = utc_iso(timestamp)

    for key in list(active):
        finalize(key, None, -1, 0.0)

    rows: list[dict[str, Any]] = []
    write_segments: list[dict[str, Any]] = []
    read_segments: list[dict[str, Any]] = []
    embedded_candidates: list[tuple[dict[str, Any], bytes]] = []
    max_write_end = 0
    max_read_end = 0
    for transfer in transfers:
        payload = transfer.pop("_payload", b"")
        row = {key: value for key, value in transfer.items() if key != "data"}
        expected = int(row.get("expected_bytes") or 0)
        opcode = int(row.get("opcode") or 0)
        operation = str(row.get("operation") or "")
        is_write = opcode in {0x2A, 0xAA}
        is_read = opcode in {0x28, 0xA8}
        if payload:
            export_dir.mkdir(parents=True, exist_ok=True)
            if len(payload) <= max_transfer_export:
                lba_part = f"lba{int(row.get('lba') or 0):08x}" if row.get("lba") is not None else "nolba"
                export = export_dir / f"tag{int(row['tag']):05d}_{'write' if is_write else 'read' if is_read else 'data'}_{lba_part}_{len(payload)}.bin"
                export.write_bytes(payload)
                row["export_path"] = str(export)
                row["export_sha256"] = sha256(payload)
            if is_write and row.get("lba") is not None:
                offset = int(row["lba"]) * 512
                write_segments.append({"kind": "usbms_write_segment", "tag": row["tag"], "lba": row["lba"], "block_count": row.get("block_count"), "sector_offset_bytes": offset, "bytes_written": len(payload), "sha256": sha256(payload), "first_packet_index": row.get("first_packet_index"), "timestamp": row.get("first_timestamp")})
                max_write_end = max(max_write_end, offset + len(payload))
            if is_read and row.get("lba") is not None:
                offset = int(row["lba"]) * 512
                read_segments.append({"kind": "usbms_read_segment", "tag": row["tag"], "lba": row["lba"], "block_count": row.get("block_count"), "sector_offset_bytes": offset, "bytes_read": len(payload), "sha256": sha256(payload), "first_packet_index": row.get("first_packet_index"), "timestamp": row.get("first_timestamp")})
                max_read_end = max(max_read_end, offset + len(payload))
            for magic_hit in scan_embedded_magic(payload):
                embedded_candidates.append((magic_hit, payload))
            if is_write:
                rows.extend(fat_directory_entries(payload, row))
        if expected and len(payload) < expected:
            row["manual_next_step"] = "SCSI data phase is incomplete in the capture. Exported bytes are byte-exact but cannot be treated as a complete file or disk block; inspect surrounding packet loss and URB status before attributing content."
        elif is_write:
            row["manual_next_step"] = "This is byte-exact data written to a USB storage device. Correlate the LBA/sector offset with FAT directory writes and the sparse write image; file content usually starts at data-cluster sectors rather than at the directory sector itself."
        elif is_read:
            row["manual_next_step"] = "This is byte-exact data read from a USB storage device. Use LBA order and the sparse readback image to reconstruct source disk regions; do not treat one transfer as a whole file without filesystem correlation."
        rows.append(row)

    def write_sparse_image(segments: list[dict[str, Any]], max_end: int, name: str) -> str:
        if not segments or not max_end:
            return ""
        target = output_dir / name
        with target.open("wb") as handle:
            handle.truncate(max_end)
            for row in rows:
                if not row.get("export_path") or row.get("lba") is None:
                    continue
                is_target_write = name.startswith("usbms_written") and int(row.get("opcode") or 0) in {0x2A, 0xAA}
                is_target_read = name.startswith("usbms_readback") and int(row.get("opcode") or 0) in {0x28, 0xA8}
                if not (is_target_write or is_target_read):
                    continue
                segment_data = Path(str(row["export_path"])).read_bytes()
                handle.seek(int(row["lba"]) * 512)
                handle.write(segment_data)
        return str(target)

    written_image = write_sparse_image(write_segments, max_write_end, "usbms_written_sectors_sparse.img")
    readback_image = write_sparse_image(read_segments, max_read_end, "usbms_readback_sectors_sparse.img")
    rows.extend(write_segments)
    rows.extend(read_segments)
    if written_image:
        image_bytes = Path(written_image).read_bytes()
        hits = scan_embedded_magic(image_bytes)
        for hit in hits[:20]:
            extent = usbms_embedded_object_extent(image_bytes, int(hit["offset"]), str(hit["file_type"]))
            if extent < 8:
                continue
            payload = image_bytes[int(hit["offset"]):int(hit["offset"]) + extent]
            carved = output_dir / "usbms_carved_objects" / f"{len(rows):04d}_{hit['file_type']}_{int(hit['offset']):x}.bin"
            carved.parent.mkdir(parents=True, exist_ok=True)
            carved.write_bytes(payload)
            rows.append({**hit, "kind": "usbms_embedded_object_export", "size_bytes": len(payload), "sha256": sha256(payload), "export_path": str(carved), "manual_next_step": "Embedded object carved from reconstructed USB write sectors. Validate its end boundary manually before recursive parsing; write sectors often include unrelated slack or FAT metadata."})
    summary = {
        "capture": str(capture_path), "usb_packets": usb_packets, "bulk_packets": bulk_packets,
        "unsupported_linktypes": sorted(unsupported_linktypes), "transfers": len(transfers),
        "scsi_write_transfers": sum(1 for row in rows if row.get("kind") == "usbms_transfer" and int(row.get("opcode") or 0) in {0x2A, 0xAA}),
        "scsi_read_transfers": sum(1 for row in rows if row.get("kind") == "usbms_transfer" and int(row.get("opcode") or 0) in {0x28, 0xA8}),
        "fat_directory_entries": sum(1 for row in rows if row.get("kind") == "usbms_fat_directory_entry"),
        "written_sectors_image": written_image, "readback_sectors_image": readback_image,
    }
    rows.insert(0, {"kind": "usbms_capture_summary", **summary, "manual_next_step": "Start with transfer rows and sparse sector images. Written-sector images contain zeros outside captured writes; use LBA segment rows as provenance rather than treating zero holes as real disk content."})
    return rows, summary


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")


def capture_magic(data: bytes) -> str:
    if data.startswith(b"\x0a\x0d\x0d\x0a"):
        return "pcapng"
    if data[:4] in {b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"}:
        return "pcap"
    return ""


def expand_nested_captures(rows: list[dict[str, Any]], output_dir: Path, max_depth: int = 2) -> list[dict[str, Any]]:
    """Decode gzip-carved nested captures and analyze USBMS inside them.

    This is deliberately bounded: nesting is common in CTF USB-storage tasks,
    but recursive decompression must not become an uncontrolled extraction
    bomb.  Every nested row is labelled with its parent object hash and depth.
    """
    queue = [(row, 1) for row in list(rows) if row.get("kind") == "usbms_embedded_object_export" and row.get("file_type") == "gzip"]
    seen: set[str] = set()
    nested_rows: list[dict[str, Any]] = []
    nested_index = 0
    while queue and nested_index < 12:
        row, depth = queue.pop(0)
        if depth > max_depth:
            continue
        export_path = str(row.get("export_path") or "")
        if not export_path or export_path in seen or not Path(export_path).exists():
            continue
        seen.add(export_path)
        try:
            decompressed = gzip.decompress(Path(export_path).read_bytes())
        except Exception:
            continue
        magic = capture_magic(decompressed)
        if not magic or len(decompressed) > 128 * 1024 * 1024:
            continue
        nested_index += 1
        nested_dir = output_dir / f"usbms_nested_{nested_index:02d}"
        nested_dir.mkdir(parents=True, exist_ok=True)
        nested_capture = nested_dir / f"nested_depth{depth}_{nested_index:02d}.{magic}"
        nested_capture.write_bytes(decompressed)
        row["nested_capture_path"] = str(nested_capture)
        row["nested_capture_format"] = magic
        row["nested_capture_sha256"] = sha256(decompressed)
        row["manual_next_step"] = "This gzip object is itself a capture file and has been decompressed byte-exactly. Nested USBMS rows are labelled nested_depth; continue recursion manually if another archive/filesystem layer appears."
        child_rows, child_summary = analyze_usbms_capture(nested_capture, nested_dir)
        write_jsonl(nested_dir / "network_usb_mass_storage_nested.jsonl", child_rows)
        for child in child_rows:
            child["nested_depth"] = depth
            child["nested_capture_path"] = str(nested_capture)
            child["parent_object_sha256"] = row.get("sha256", "")
        nested_rows.extend(child_rows)
        queue.extend((child, depth + 1) for child in child_rows if child.get("kind") == "usbms_embedded_object_export" and child.get("file_type") == "gzip")
    return rows + nested_rows


def write_usbms_outputs(capture_path: Path, output_dir: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    rows, summary = analyze_usbms_capture(capture_path, output_dir)
    rows = expand_nested_captures(rows, output_dir)
    if summary.get("bulk_packets"):
        write_jsonl(output_dir / "network_usb_mass_storage.jsonl", rows)
        handoff = output_dir / "usb_mass_storage_analyst_handoff.md"
        lines = [
            "# USB Mass Storage Analyst Handoff", "",
            "SCSI Bulk-Only-Transport transfers were reconstructed by correlating CBW/CSW tags with raw bulk data URBs. Every exported transfer is byte-exact capture data; sparse images place sectors at `LBA * 512` and contain zero-filled holes where the capture did not cover the disk.", "",
            f"- transfers: {summary.get('transfers', 0)}", f"- write transfers: {summary.get('scsi_write_transfers', 0)}", f"- read transfers: {summary.get('scsi_read_transfers', 0)}",
            f"- written-sector image: `{summary.get('written_sectors_image', '')}`", f"- readback-sector image: `{summary.get('readback_sectors_image', '')}`", "",
            "Manual continuation: use FAT directory entries and LBA offsets to link filenames to data-cluster writes; inspect transfer exports and sparse images in a hex editor; treat incomplete transfers and image holes as missing evidence, not zeros written by the attacker.",
        ]
        handoff.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return rows, summary
