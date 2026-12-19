from __future__ import annotations

import hashlib
import hmac
import json
import struct
import zlib
from pathlib import Path
from typing import Any

TAG_DOMAIN = b"chronoglyph/v1/tag:"
PERM_DOMAIN = b"chronoglyph/v1/perm"
BITS_PER_FILE = 10
MARKED_FILES = 160
PAYLOAD_LEN = 200


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")


def looks_like_ext4_image(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            handle.seek(1024 + 0x38)
            return handle.read(2) == b"\x53\xef"
    except OSError:
        return False


class Ext4Image:
    def __init__(self, data: bytes):
        self.data = data
        if len(data) < 2048:
            raise ValueError("image too small for ext4 superblock")
        self.sb = data[1024:2048]
        sb = self.sb
        if struct.unpack_from("<H", sb, 0x38)[0] != 0xEF53:
            raise ValueError("not an ext filesystem")
        self.uuid = sb[0x68:0x78]
        self.inodes_count = struct.unpack_from("<I", sb, 0x00)[0]
        self.blocks_count = struct.unpack_from("<I", sb, 0x04)[0]
        self.first_data_block = struct.unpack_from("<I", sb, 0x14)[0]
        self.log_block_size = struct.unpack_from("<I", sb, 0x18)[0]
        self.blocks_per_group = struct.unpack_from("<I", sb, 0x20)[0]
        self.inodes_per_group = struct.unpack_from("<I", sb, 0x28)[0]
        self.inode_size = struct.unpack_from("<H", sb, 0x58)[0] or 128
        self.desc_size = struct.unpack_from("<H", sb, 0xFE)[0] or 32
        self.block_size = 1024 << self.log_block_size
        self.gdt = (self.first_data_block + 1) * self.block_size
        self.groups = max(1, (self.blocks_count - self.first_data_block + self.blocks_per_group - 1) // self.blocks_per_group)

    def group_descriptor_offset(self, group: int) -> int:
        return self.gdt + group * self.desc_size

    def inode_table_block(self, group: int) -> int:
        offset = self.group_descriptor_offset(group)
        low = struct.unpack_from("<I", self.data, offset + 8)[0]
        high = 0
        if self.desc_size >= 64 and offset + 0x2C + 4 <= len(self.data):
            high = struct.unpack_from("<I", self.data, offset + 0x28 + 4)[0]
        return (high << 32) | low

    def inode_offset(self, inode: int) -> int:
        group, index = divmod(inode - 1, self.inodes_per_group)
        table = self.inode_table_block(group)
        return table * self.block_size + index * self.inode_size

    def inode_row(self, inode: int) -> dict[str, Any] | None:
        try:
            offset = self.inode_offset(inode)
        except Exception:
            return None
        if offset + min(self.inode_size, 0x98) > len(self.data):
            return None
        mode = struct.unpack_from("<H", self.data, offset)[0]
        if mode == 0:
            return None
        size_low = struct.unpack_from("<I", self.data, offset + 0x04)[0]
        size_high = struct.unpack_from("<I", self.data, offset + 0x6C)[0] if self.inode_size >= 0x70 else 0
        row = {
            "kind": "ext4_inode",
            "inode": inode,
            "inode_offset": offset,
            "mode_octal": oct(mode),
            "file_type": "regular" if mode & 0xF000 == 0x8000 else "directory" if mode & 0xF000 == 0x4000 else "symlink" if mode & 0xF000 == 0xA000 else "other",
            "size_bytes": size_low | (size_high << 32),
            "links": struct.unpack_from("<H", self.data, offset + 0x1A)[0],
            "atime": struct.unpack_from("<I", self.data, offset + 0x08)[0],
            "ctime": struct.unpack_from("<I", self.data, offset + 0x0C)[0],
            "mtime": struct.unpack_from("<I", self.data, offset + 0x10)[0],
            "dtime": struct.unpack_from("<I", self.data, offset + 0x14)[0],
            "generation": struct.unpack_from("<I", self.data, offset + 0x64)[0] if self.inode_size >= 0x68 else 0,
        }
        if self.inode_size >= 0x98:
            extra_isize = struct.unpack_from("<H", self.data, offset + 0x80)[0]
            row.update({
                "extra_isize": extra_isize,
                "ctime_extra_raw": struct.unpack_from("<I", self.data, offset + 0x84)[0],
                "mtime_extra_raw": struct.unpack_from("<I", self.data, offset + 0x88)[0],
                "atime_extra_raw": struct.unpack_from("<I", self.data, offset + 0x8C)[0],
                "crtime": struct.unpack_from("<I", self.data, offset + 0x90)[0],
                "crtime_extra_raw": struct.unpack_from("<I", self.data, offset + 0x94)[0],
            })
            row["crtime_extra_nanoseconds"] = row["crtime_extra_raw"] >> 2
        return row

    def regular_inodes(self, min_inode: int = 12, max_inodes: int = 250000) -> list[int]:
        output = []
        for inode in range(min_inode, min(self.inodes_count, max_inodes) + 1):
            row = self.inode_row(inode)
            if row and row["file_type"] == "regular":
                output.append(inode)
        return output

    def extents(self, inode: int) -> list[tuple[int, int]]:
        offset = self.inode_offset(inode)
        flags = struct.unpack_from("<I", self.data, offset + 0x20)[0]
        block_area = self.data[offset + 0x28:offset + 0x28 + 60]
        blocks: list[tuple[int, int]] = []
        if not flags & 0x80000:
            for block in struct.unpack("<15I", block_area):
                if block:
                    blocks.append((block, 1))
            return blocks
        magic, entries, _max_entries, depth, _generation = struct.unpack_from("<HHHHI", block_area, 0)
        if magic != 0xF30A or depth != 0:
            return blocks
        for index in range(entries):
            _logical, length, high, low = struct.unpack_from("<IHHI", block_area, 12 + 12 * index)
            blocks.append(((high << 32) | low, length))
        return blocks

    def allocated_block_numbers(self) -> set[int]:
        allocated: set[int] = set()
        for group in range(self.groups):
            descriptor = self.group_descriptor_offset(group)
            bitmap = struct.unpack_from("<I", self.data, descriptor)[0]
            start = bitmap * self.block_size
            bitmap_bytes = self.data[start:start + self.block_size]
            for index in range(min(self.blocks_per_group, len(bitmap_bytes) * 8)):
                if bitmap_bytes[index >> 3] >> (index & 7) & 1:
                    allocated.add(group * self.blocks_per_group + index + (self.first_data_block if group == 0 else 0))
        return allocated

    def unallocated_bytes(self, max_bytes: int = 256 * 1024 * 1024) -> tuple[bytes, int, bool]:
        allocated = self.allocated_block_numbers()
        chunks = []
        total = 0
        truncated = False
        for block in range(self.blocks_count):
            if block in allocated:
                continue
            start = block * self.block_size
            end = min(start + self.block_size, len(self.data))
            if start >= len(self.data):
                continue
            chunk = self.data[start:end]
            if total + len(chunk) > max_bytes:
                keep = max_bytes - total
                chunks.append(chunk[:keep])
                total += keep
                truncated = True
                break
            chunks.append(chunk)
            total += len(chunk)
        return b"".join(chunks), total, truncated


class HmacStream:
    def __init__(self, uuid_bytes: bytes):
        info = PERM_DOMAIN
        self.key = hmac.new(uuid_bytes, b"\x00" + info, hashlib.sha256).digest()
        self.value = hmac.new(self.key, b"\x01" + info, hashlib.sha256).digest()
        self.buffer = b""

    def refill(self) -> None:
        self.value = hmac.new(self.key, self.value, hashlib.sha256).digest()
        self.buffer += self.value

    def take(self, count: int) -> bytes:
        while len(self.buffer) < count:
            self.refill()
        output, self.buffer = self.buffer[:count], self.buffer[count:]
        return output


def rand_below(stream: HmacStream, upper: int) -> int:
    mask = (1 << upper.bit_length()) - 1
    while True:
        value = int.from_bytes(stream.take(8), "big") & mask
        if value < upper:
            return value


def permute(candidates: list[int], uuid_bytes: bytes) -> list[int]:
    values = list(candidates)
    stream = HmacStream(uuid_bytes)
    for index in range(len(values) - 1, 0, -1):
        chosen = rand_below(stream, index + 1)
        values[index], values[chosen] = values[chosen], values[index]
    return values


def tag16(uuid_bytes: bytes, inode: int) -> bytes:
    return hmac.new(uuid_bytes, TAG_DOMAIN + struct.pack("<I", inode), hashlib.sha256).digest()[:2]


def decode_chronoglyph(fs: Ext4Image, rows_by_inode: dict[int, dict[str, Any]]) -> dict[str, Any]:
    candidates = [inode for inode in sorted(rows_by_inode) if inode >= 12 and rows_by_inode[inode].get("file_type") == "regular"]
    if len(candidates) < MARKED_FILES:
        return {"status": "not-enough-regular-inodes", "candidate_count": len(candidates)}
    marked = permute(candidates, fs.uuid)[:MARKED_FILES]
    bits = []
    verified = 0
    marked_rows = []
    for inode in marked:
        row = rows_by_inode.get(inode) or fs.inode_row(inode) or {}
        nanoseconds = int(row.get("crtime_extra_nanoseconds") or 0)
        valid = struct.pack("<H", nanoseconds & 0xFFFF) == tag16(fs.uuid, inode)
        verified += int(valid)
        bits.append(format((nanoseconds >> 16) & 0x3FF, "010b"))
        marked_rows.append({"inode": inode, "tag_valid": valid, "crtime_extra_nanoseconds": nanoseconds})
    if verified != MARKED_FILES:
        return {"status": "tag-check-failed", "verified_tags": verified, "marked_files": MARKED_FILES, "marked_rows": marked_rows[:20]}
    bitstring = "".join(bits)
    payload = bytes(int(bitstring[index:index + 8], 2) for index in range(0, PAYLOAD_LEN * 8, 8))
    body = payload[:168]
    mac = payload[168:200]
    mac_valid = hmac.compare_digest(mac, hmac.new(fs.uuid, body, hashlib.sha256).digest())
    if not payload.startswith(b"CGLYPHv1") or not mac_valid:
        return {"status": "payload-authentication-failed", "verified_tags": verified, "payload_sha256": hashlib.sha256(payload).hexdigest()}
    inner_offset = struct.unpack("<Q", payload[8:16])[0]
    inner_length = struct.unpack("<Q", payload[16:24])[0]
    passphrase = payload[24:88].split(b"\x00", 1)[0]
    return {
        "status": "decoded-authenticated",
        "verified_tags": verified,
        "payload": payload,
        "payload_sha256": hashlib.sha256(payload).hexdigest(),
        "inner_offset": inner_offset,
        "inner_length": inner_length,
        "passphrase_length": len(passphrase),
        "passphrase_sha256": hashlib.sha256(passphrase).hexdigest(),
        "marked_rows": marked_rows,
    }


def carve_zlib_and_git_objects(blob: bytes, output_dir: Path, max_objects: int = 60, max_output: int = 8 * 1024 * 1024) -> list[dict[str, Any]]:
    """Carve zlib streams and git loose objects from concatenated unallocated bytes."""
    rows: list[dict[str, Any]] = []
    if len(blob) < 16:
        return rows
    export_dir = output_dir / "unallocated_carved_objects"
    export_dir.mkdir(parents=True, exist_ok=True)
    positions = []
    for index in range(len(blob) - 2):
        first, second = blob[index], blob[index + 1]
        if first != 0x78 or ((first << 8) + second) % 31:
            continue
        positions.append(index)
        if len(positions) >= 5000:
            break
    seen_sha256 = set()
    for position in positions:
        if len(rows) >= max_objects:
            break
        decompressor = zlib.decompressobj()
        try:
            output = decompressor.decompress(blob[position:position + min(len(blob) - position, max_output)], max_output + 1)
            output += decompressor.flush()
        except zlib.error:
            continue
        if len(output) < 8:
            continue
        digest = hashlib.sha256(output).hexdigest()
        if digest in seen_sha256:
            continue
        seen_sha256.add(digest)
        object_kind = "zlib_stream"
        content = output
        git_oid = ""
        header_end = output.find(b"\x00", 0, 128)
        if header_end > 0:
            header = output[:header_end]
            parts = header.split(b" ", 1)
            if len(parts) == 2 and parts[0] in {b"blob", b"commit", b"tree", b"tag"} and parts[1].isdigit():
                expected = int(parts[1])
                content = output[header_end + 1:header_end + 1 + expected]
                if len(content) == expected:
                    object_kind = "git_" + parts[0].decode("ascii")
                    git_oid = hashlib.sha1(output[:header_end + 1] + content).hexdigest()
        filename = f"carved_{len(rows):03d}_{object_kind}_{position:x}.bin"
        target = export_dir / filename
        target.write_bytes(content)
        preview = content[:500].decode("utf-8", "replace")
        rows.append({
            "kind": "unallocated_carved_object",
            "object_kind": object_kind,
            "unallocated_concat_offset": position,
            "compressed_stream_end_offset": position + (len(blob[position:position + max_output]) - len(decompressor.unused_data)),
            "output_bytes": len(content),
            "sha256": hashlib.sha256(content).hexdigest(),
            "git_object_id": git_oid,
            "exported_path": str(target),
            "preview": preview,
            "manual_next_step": "Carved from concatenated ext4 unallocated blocks. Block concatenation order is a forensic convenience, not proof of original contiguity; validate zlib stream end, git object type/length and SHA1 object ID before relying on content. Deleted git blobs can survive even when .git/objects fan-out directories are empty.",
        })
    return rows


def scan_ext4_image(image_path: Path, output_dir: Path, max_inodes: int = 250000, max_unallocated: int = 128 * 1024 * 1024, max_image_bytes: int = 1536 * 1024 * 1024) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    if image_path.stat().st_size > max_image_bytes:
        return {"status": "skipped-image-size-cap", "image": str(image_path), "size_bytes": image_path.stat().st_size, "max_image_bytes": max_image_bytes}
    data = image_path.read_bytes()
    fs = Ext4Image(data)
    rows: list[dict[str, Any]] = []
    rows_by_inode: dict[int, dict[str, Any]] = {}
    for inode in range(1, min(fs.inodes_count, max_inodes) + 1):
        row = fs.inode_row(inode)
        if not row:
            continue
        rows.append(row)
        rows_by_inode[inode] = row
    write_jsonl(output_dir / "ext4_inode_crtime_rows.jsonl", rows)
    unallocated, unallocated_size, unallocated_truncated = fs.unallocated_bytes(max_unallocated)
    unallocated_path = output_dir / "ext4_unallocated_blocks.bin"
    unallocated_path.write_bytes(unallocated)
    carved_rows = carve_zlib_and_git_objects(unallocated, output_dir)
    write_jsonl(output_dir / "ext4_unallocated_carved_objects.jsonl", carved_rows)
    chronoglyph = decode_chronoglyph(fs, rows_by_inode)
    chronoglyph_rows: list[dict[str, Any]] = []
    inner_region_path = ""
    payload_path = ""
    if chronoglyph.get("payload"):
        payload_path = str(output_dir / "chronoglyph_payload.bin")
        Path(payload_path).write_bytes(chronoglyph["payload"])
    if chronoglyph.get("status") == "decoded-authenticated":
        inner_offset = int(chronoglyph["inner_offset"])
        inner_length = int(chronoglyph["inner_length"])
        if 0 <= inner_offset < len(data) and 0 < inner_length <= len(data) - inner_offset:
            inner_region_path = str(output_dir / "chronoglyph_inner_region.bin")
            Path(inner_region_path).write_bytes(data[inner_offset:inner_offset + inner_length])
        chronoglyph_rows.append({
            "kind": "ext4_crtime_covert_channel",
            "scheme": "chronoglyph-v1",
            "status": chronoglyph["status"],
            "verified_tags": chronoglyph["verified_tags"],
            "payload_path": payload_path,
            "payload_sha256": chronoglyph["payload_sha256"],
            "inner_offset": inner_offset,
            "inner_length": inner_length,
            "inner_region_path": inner_region_path,
            "passphrase_length": chronoglyph["passphrase_length"],
            "passphrase_sha256": chronoglyph["passphrase_sha256"],
            "manual_next_step": "Authenticated Chronoglyph payload exported as raw bytes. The passphrase bytes are inside the exported payload at offset 24 but are deliberately not printed here; inspect the binary payload in a controlled workflow, then use the exported inner region with authorized decryption tooling. LUKS/password decryption is not claimed automatically.",
        })
    elif chronoglyph.get("status") not in {"not-enough-regular-inodes"}:
        chronoglyph_rows.append({"kind": "ext4_crtime_covert_channel", "scheme": "chronoglyph-v1", **{key: value for key, value in chronoglyph.items() if key != "payload"}})
    write_jsonl(output_dir / "ext4_crtime_covert_channel.jsonl", chronoglyph_rows)
    summary = {
        "status": "completed",
        "image": str(image_path),
        "uuid_hex": fs.uuid.hex(),
        "block_size": fs.block_size,
        "inode_size": fs.inode_size,
        "inodes_count": fs.inodes_count,
        "inodes_indexed": len(rows),
        "regular_files": sum(1 for row in rows if row.get("file_type") == "regular"),
        "unallocated_export": str(unallocated_path),
        "unallocated_bytes": unallocated_size,
        "unallocated_truncated": unallocated_truncated,
        "unallocated_carved_objects": len(carved_rows),
        "git_objects_carved": sum(1 for row in carved_rows if row.get("object_kind", "").startswith("git_")),
        "chronoglyph_status": chronoglyph.get("status"),
        "chronoglyph_rows": len(chronoglyph_rows),
    }
    (output_dir / "ext4_forensics_manifest.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    handoff = [
        "# ext4 crtime/unallocated forensic handoff",
        "",
        f"- image: `{image_path}` UUID `{fs.uuid.hex()}`",
        f"- inode rows: `ext4_inode_crtime_rows.jsonl` ({len(rows)} rows)",
        f"- unallocated blocks: `{unallocated_path}` ({unallocated_size} bytes)",
        f"- carved zlib/git objects: `{len(carved_rows)}` rows in `ext4_unallocated_carved_objects.jsonl`",
        f"- Chronoglyph status: `{chronoglyph.get('status')}`",
        "",
        "Inode rows preserve raw crtime extra values and inode offsets. Unallocated bytes are concatenated free blocks for manual zlib/git-object carving; block ordering is filesystem order, not proof of original file continuity.",
    ]
    if payload_path:
        handoff.append(f"Authenticated covert payload: `{payload_path}`; plaintext secrets are intentionally not rendered in this handoff.")
    if inner_region_path:
        handoff.append(f"Inner encrypted region: `{inner_region_path}`; decrypt only in an authorized controlled workflow.")
    (output_dir / "ext4_analyst_handoff.md").write_text("\n".join(handoff) + "\n", encoding="utf-8")
    return summary
