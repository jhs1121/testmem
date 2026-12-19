from __future__ import annotations

import hashlib
import hmac
import json
import re
import struct
import zlib
from datetime import datetime, timezone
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


def looks_like_ext4_at_offset(path: Path, byte_offset: int = 0) -> bool:
    try:
        with path.open("rb") as handle:
            handle.seek(byte_offset + 1024 + 0x38)
            return handle.read(2) == b"\x53\xef"
    except OSError:
        return False


def looks_like_ext4_image(path: Path) -> bool:
    return looks_like_ext4_at_offset(path, 0)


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

    def parse_inode_row(self, inode_data: bytes, inode: int, inode_offset: int) -> dict[str, Any] | None:
        if len(inode_data) < min(self.inode_size, 0x98):
            return None
        mode = struct.unpack_from("<H", inode_data, 0)[0]
        if mode == 0:
            return None
        size_low = struct.unpack_from("<I", inode_data, 0x04)[0]
        size_high = struct.unpack_from("<I", inode_data, 0x6C)[0] if self.inode_size >= 0x70 else 0
        row = {
            "kind": "ext4_inode",
            "inode": inode,
            "inode_offset": inode_offset,
            "mode_octal": oct(mode),
            "file_type": "regular" if mode & 0xF000 == 0x8000 else "directory" if mode & 0xF000 == 0x4000 else "symlink" if mode & 0xF000 == 0xA000 else "other",
            "size_bytes": size_low | (size_high << 32),
            "links": struct.unpack_from("<H", inode_data, 0x1A)[0],
            "atime": struct.unpack_from("<I", inode_data, 0x08)[0],
            "ctime": struct.unpack_from("<I", inode_data, 0x0C)[0],
            "mtime": struct.unpack_from("<I", inode_data, 0x10)[0],
            "dtime": struct.unpack_from("<I", inode_data, 0x14)[0],
            "flags": struct.unpack_from("<I", inode_data, 0x20)[0],
            "generation": struct.unpack_from("<I", inode_data, 0x64)[0] if self.inode_size >= 0x68 else 0,
        }
        if self.inode_size >= 0x98:
            extra_isize = struct.unpack_from("<H", inode_data, 0x80)[0]
            row.update({
                "extra_isize": extra_isize,
                "ctime_extra_raw": struct.unpack_from("<I", inode_data, 0x84)[0],
                "mtime_extra_raw": struct.unpack_from("<I", inode_data, 0x88)[0],
                "atime_extra_raw": struct.unpack_from("<I", inode_data, 0x8C)[0],
                "crtime": struct.unpack_from("<I", inode_data, 0x90)[0],
                "crtime_extra_raw": struct.unpack_from("<I", inode_data, 0x94)[0],
            })
            row["crtime_extra_nanoseconds"] = row["crtime_extra_raw"] >> 2
        return row

    def inode_row(self, inode: int) -> dict[str, Any] | None:
        try:
            offset = self.inode_offset(inode)
        except Exception:
            return None
        if offset + min(self.inode_size, 0x98) > len(self.data):
            return None
        return self.parse_inode_row(self.data[offset:offset + self.inode_size], inode, offset)

    def inode_table_membership(self, filesystem_block: int) -> tuple[int, int] | None:
        table_length = max(1, (self.inodes_per_group * self.inode_size + self.block_size - 1) // self.block_size)
        for group in range(self.groups):
            start = self.inode_table_block(group)
            if start <= filesystem_block < start + table_length:
                return group, filesystem_block - start
        return None

    def historical_inode_rows_from_block_copy(self, filesystem_block: int, block_copy: bytes) -> list[dict[str, Any]]:
        membership = self.inode_table_membership(filesystem_block)
        if not membership:
            return []
        group, table_block_index = membership
        rows = []
        slots_per_block = self.block_size // self.inode_size
        for slot in range(slots_per_block):
            local_index = table_block_index * slots_per_block + slot
            if local_index >= self.inodes_per_group:
                break
            inode = group * self.inodes_per_group + local_index + 1
            inode_data = block_copy[slot * self.inode_size:(slot + 1) * self.inode_size]
            row = self.parse_inode_row(inode_data, inode, 0)
            if row:
                row["extent_mappings"] = [{"logical": logical, "physical": physical, "length": length} for logical, physical, length in self.extent_mappings_from_area(inode_data[0x28:0x28 + 60])]
                rows.append(row)
        return rows

    def regular_inodes(self, min_inode: int = 12, max_inodes: int = 250000) -> list[int]:
        output = []
        for inode in range(min_inode, min(self.inodes_count, max_inodes) + 1):
            row = self.inode_row(inode)
            if row and row["file_type"] == "regular":
                output.append(inode)
        return output

    def extents(self, inode: int) -> list[tuple[int, int]]:
        return [(physical, length) for _logical, physical, length in self.extent_mappings(inode)]

    def parse_extent_block(self, block_number: int, expected_depth: int, depth_seen: int = 0) -> list[tuple[int, int, int]]:
        if depth_seen > 5:
            return []
        start = block_number * self.block_size
        block = self.data[start:start + self.block_size]
        if len(block) < 12:
            return []
        magic, entries, max_entries, depth, _generation = struct.unpack_from("<HHHHI", block, 0)
        if magic != 0xF30A or entries > max_entries or entries > 340:
            return []
        mappings: list[tuple[int, int, int]] = []
        if depth == 0:
            for index in range(entries):
                logical, length_raw, high, low = struct.unpack_from("<IHHI", block, 12 + 12 * index)
                length = length_raw & 0x7FFF
                if length:
                    mappings.append((logical, (high << 32) | low, length))
            return mappings
        for index in range(entries):
            _logical, low, high, _unused = struct.unpack_from("<I I H H", block, 12 + 12 * index)
            child = (high << 32) | low
            if child:
                mappings.extend(self.parse_extent_block(child, depth - 1, depth_seen + 1))
        return sorted(mappings)

    def extent_mappings_from_area(self, block_area: bytes) -> list[tuple[int, int, int]]:
        mappings: list[tuple[int, int, int]] = []
        if len(block_area) < 60:
            return mappings
        magic, entries, max_entries, depth, _generation = struct.unpack_from("<HHHHI", block_area, 0)
        if magic == 0xF30A and entries <= max_entries:
            if depth == 0:
                for index in range(entries):
                    logical, length_raw, high, low = struct.unpack_from("<IHHI", block_area, 12 + 12 * index)
                    length = length_raw & 0x7FFF
                    if length:
                        mappings.append((logical, (high << 32) | low, length))
                return mappings
            for index in range(entries):
                _logical, low, high, _unused = struct.unpack_from("<I I H H", block_area, 12 + 12 * index)
                child = (high << 32) | low
                if child:
                    mappings.extend(self.parse_extent_block(child, depth - 1, 1))
            return sorted(mappings)
        # Legacy direct-block layout: no extent magic. Treat nonzero entries as direct blocks.
        for logical, block in enumerate(struct.unpack("<15I", block_area)):
            if block:
                mappings.append((logical, block, 1))
        return mappings

    def extent_mappings(self, inode: int) -> list[tuple[int, int, int]]:
        offset = self.inode_offset(inode)
        flags = struct.unpack_from("<I", self.data, offset + 0x20)[0]
        block_area = self.data[offset + 0x28:offset + 0x28 + 60]
        if not flags & 0x80000:
            mappings: list[tuple[int, int, int]] = []
            for logical, block in enumerate(struct.unpack("<15I", block_area)):
                if block:
                    mappings.append((logical, block, 1))
            return mappings
        return self.extent_mappings_from_area(block_area)

    def read_data_from_mappings(self, mappings: list[tuple[int, int, int]], size_bytes: int, max_bytes: int = 20 * 1024 * 1024) -> tuple[bytes, bool]:
        wanted = min(size_bytes, max_bytes)
        output = bytearray()
        for logical, physical, length in mappings:
            for offset in range(length):
                logical_block = logical + offset
                block_start = logical_block * self.block_size
                block_end = block_start + self.block_size
                if block_start >= wanted:
                    continue
                source_start = (physical + offset) * self.block_size
                if source_start >= len(self.data):
                    continue
                take = min(block_end, wanted) - block_start
                output.extend(self.data[source_start:source_start + take])
                if len(output) >= wanted:
                    break
            if len(output) >= wanted:
                break
        return bytes(output[:wanted]), size_bytes > max_bytes

    def read_inode_data(self, inode: int, size_bytes: int, max_bytes: int = 20 * 1024 * 1024) -> tuple[bytes, bool]:
        return self.read_data_from_mappings(self.extent_mappings(inode), size_bytes, max_bytes=max_bytes)

    def directory_entries(self, inode: int, max_entries: int = 5000) -> list[dict[str, Any]]:
        row = self.inode_row(inode)
        if not row or row.get("file_type") != "directory":
            return []
        size = min(int(row.get("size_bytes") or 0), 16 * 1024 * 1024)
        if size <= 0:
            return []
        data, _truncated = self.read_inode_data(inode, size, max_bytes=16 * 1024 * 1024)
        entries = []
        block_count = (len(data) + self.block_size - 1) // self.block_size
        for block_index in range(block_count):
            block_start = block_index * self.block_size
            block_end = min(block_start + self.block_size, len(data))
            cursor = block_start
            while cursor + 8 <= block_end and len(entries) < max_entries:
                child_inode, rec_len, name_len, file_type = struct.unpack_from("<IHBB", data, cursor)
                if rec_len < 8 or rec_len % 4 or cursor + rec_len > block_end:
                    break
                name = data[cursor + 8:cursor + 8 + min(name_len, max(0, rec_len - 8))].split(b"\x00", 1)[0].decode("utf-8", "replace")
                if child_inode and name:
                    entries.append({"inode": child_inode, "name": name, "file_type": file_type, "record_offset": cursor, "rec_len": rec_len, "name_len": name_len})
                cursor += rec_len
                if rec_len == 0:
                    break
        return entries

    def path_index(self, max_nodes: int = 20000, max_depth: int = 12) -> tuple[dict[int, str], list[dict[str, Any]]]:
        paths: dict[int, str] = {2: "/"}
        rows: list[dict[str, Any]] = [{"inode": 2, "path": "/", "depth": 0, "file_type": "directory"}]
        queue: list[tuple[int, str, int]] = [(2, "/", 0)]
        visited_directories = {2}
        while queue and len(rows) < max_nodes:
            inode, parent_path, depth = queue.pop(0)
            if depth >= max_depth:
                continue
            for entry in self.directory_entries(inode):
                name = entry.get("name") or ""
                child_inode = int(entry.get("inode") or 0)
                if name in {".", ".."} or not child_inode:
                    continue
                child_path = (parent_path.rstrip("/") + "/" + name) if parent_path != "/" else "/" + name
                child_row = self.inode_row(child_inode)
                child_type = child_row.get("file_type") if child_row else "unknown"
                rows.append({"inode": child_inode, "path": child_path, "depth": depth + 1, "file_type": child_type, "directory_entry_offset": entry.get("record_offset"), "parent_inode": inode})
                paths.setdefault(child_inode, child_path)
                if child_type == "directory" and child_inode not in visited_directories:
                    visited_directories.add(child_inode)
                    queue.append((child_inode, child_path, depth + 1))
        return paths, rows[:max_nodes]

    def file_slack(self, inode: int, size_bytes: int, max_slack_bytes: int = 1024 * 1024) -> tuple[bytes, int, int] | None:
        if size_bytes <= 0 or not self.extent_mappings(inode):
            return None
        offset_in_last_block = size_bytes % self.block_size
        if offset_in_last_block == 0:
            return None
        final_logical = (size_bytes - 1) // self.block_size
        physical_block = None
        for logical, physical, length in self.extent_mappings(inode):
            if logical <= final_logical < logical + length:
                physical_block = physical + (final_logical - logical)
                break
        if physical_block is None:
            return None
        slack_start = physical_block * self.block_size + offset_in_last_block
        slack_end = (physical_block + 1) * self.block_size
        slack = self.data[slack_start:min(slack_end, len(self.data))]
        truncated = False
        if len(slack) > max_slack_bytes:
            slack = slack[:max_slack_bytes]
            truncated = True
        return slack, slack_start, int(truncated)

    def parse_xattr_entries(self, area: bytes, value_base_offset: int, inode: int, storage_kind: str) -> list[dict[str, Any]]:
        entries = []
        position = 0
        for _ in range(64):
            if position + 16 > len(area):
                break
            name_len = area[position]
            if name_len == 0:
                break
            name_index = area[position + 1]
            value_offs = struct.unpack_from("<H", area, position + 2)[0]
            value_inum = struct.unpack_from("<I", area, position + 4)[0]
            value_size = struct.unpack_from("<I", area, position + 8)[0]
            name_start = position + 16
            name_end = name_start + name_len
            if name_end > len(area):
                break
            name = area[name_start:name_end].decode("utf-8", "replace")
            prefixes = {1: "user.", 2: "system.posix_acl_access", 3: "system.posix_acl_default", 4: "trusted.", 6: "security.", 7: "system.", 8: "system.richacl"}
            prefix = prefixes.get(name_index, f"index{name_index}.")
            full_name = name if name_index in {2, 3, 8} else prefix + name
            value = b""
            value_source = ""
            if value_inum:
                value_source = f"external-value-inode-{value_inum}"
            elif value_size:
                start = value_base_offset + value_offs
                end = start + value_size
                if 0 <= start < len(self.data) and end <= len(self.data):
                    value = self.data[start:end]
                    value_source = "inline-value-area"
            entries.append({
                "inode": inode,
                "storage_kind": storage_kind,
                "attribute": full_name,
                "attribute_name": name,
                "name_index": name_index,
                "value_size": value_size,
                "value_offset": value_offs,
                "value_inum": value_inum,
                "value_source": value_source,
                "value": value,
            })
            position = (name_end + 3) & ~3
        return entries

    def inode_xattrs(self, inode: int) -> list[dict[str, Any]]:
        try:
            inode_offset = self.inode_offset(inode)
        except Exception:
            return []
        inode_data = self.data[inode_offset:inode_offset + self.inode_size]
        if len(inode_data) < 128:
            return []
        output = []
        extra_isize = struct.unpack_from("<H", inode_data, 0x80)[0] if self.inode_size >= 0x84 else 0
        body_start = 128 + extra_isize
        body_start = (body_start + 3) & ~3
        if body_start + 4 <= len(inode_data) and struct.unpack_from("<I", inode_data, body_start)[0] == 0xEA020000:
            entries = self.parse_xattr_entries(inode_data[body_start + 4:], inode_offset + body_start + 4, inode, "inode-body")
            output.extend(entries)
        file_acl_low = struct.unpack_from("<I", inode_data, 0x68)[0] if len(inode_data) >= 0x6c else 0
        if file_acl_low:
            block_start = file_acl_low * self.block_size
            block = self.data[block_start:block_start + self.block_size]
            if len(block) >= 32 and struct.unpack_from("<I", block, 0)[0] == 0xEA020000:
                output.extend(self.parse_xattr_entries(block[32:], block_start + 32, inode, "external-block"))
        return output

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


def be32(data: bytes, offset: int) -> int:
    return struct.unpack_from(">I", data, offset)[0]


def be64(data: bytes, offset: int) -> int:
    return struct.unpack_from(">Q", data, offset)[0]


def parse_ext4_journal(journal: bytes) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if len(journal) < 4096 or be32(journal, 0) != 0xC03B3998:
        return rows, {"status": "not-jbd2-journal"}
    block_size = be32(journal, 0x0C) or 4096
    if block_size < 1024 or block_size > 65536 or len(journal) < block_size:
        return rows, {"status": "invalid-journal-block-size", "block_size": block_size}
    superblock = {
        "kind": "jbd2_superblock",
        "journal_block": 0,
        "sequence": be32(journal, 8),
        "block_size": block_size,
        "max_len": be32(journal, 0x10),
        "first": be32(journal, 0x14),
        "start": be32(journal, 0x1C),
        "errno": be32(journal, 0x20),
        "feature_incompat": be32(journal, 0x28),
        "uuid_hex": journal[0x30:0x40].hex(),
        "nr_users": be32(journal, 0x40),
        "checksum_type": journal[0x50] if len(journal) > 0x50 else 0,
        "manual_next_step": "JBD2 journal superblock. Start/sequence identify the circular journal head, but parsing here is transaction metadata only; it is not journal replay or proof of current filesystem state.",
    }
    rows.append(superblock)
    is_64bit = bool(superblock["feature_incompat"] & 0x2)
    type_names = {1: "descriptor", 2: "commit", 3: "superblock-v1", 4: "superblock-v2", 5: "revoke"}
    parse_errors = 0
    unknown_blocks = 0
    block_count = min(len(journal) // block_size, int(superblock["max_len"] or len(journal) // block_size))
    for journal_block in range(1, block_count):
        block = journal[journal_block * block_size:(journal_block + 1) * block_size]
        if len(block) < 12 or be32(block, 0) != 0xC03B3998:
            unknown_blocks += 1
            continue
        block_type = be32(block, 4)
        sequence = be32(block, 8)
        row: dict[str, Any] = {"kind": f"jbd2_{type_names.get(block_type, 'unknown')}", "journal_block": journal_block, "sequence": sequence, "block_type": block_type, "block_type_name": type_names.get(block_type, "unknown")}
        if block_type == 1:
            tags = []
            cursor = 12
            while cursor + 16 <= len(block) and len(tags) < 200:
                flags = be32(block, cursor + 4)
                low = be32(block, cursor)
                high = be32(block, cursor + 8) if is_64bit else 0
                block_number = (high << 32) | low
                same_uuid = bool(flags & 0x2)
                last = bool(flags & 0x8)
                if block_number:
                    tags.append({"filesystem_block": block_number, "escaped": bool(flags & 1), "same_uuid": same_uuid})
                cursor += 16 if same_uuid else 32
                if last:
                    break
            row.update({"tag_count": len(tags), "filesystem_blocks": [tag["filesystem_block"] for tag in tags[:100]], "tags": tags[:100], "manual_next_step": "JBD2 descriptor block: tags identify filesystem blocks whose metadata/data copies belong to this transaction sequence. This parser exposes transaction membership but does not yet replay tagged block contents into prior inode states."})
        elif block_type == 2 and len(block) >= 0x3C:
            seconds = be64(block, 0x30)
            nanoseconds = be32(block, 0x38)
            timestamp = ""
            try:
                timestamp = datetime.fromtimestamp(seconds, tz=timezone.utc).isoformat()
            except Exception:
                pass
            row.update({"commit_seconds": seconds, "commit_nanoseconds": nanoseconds, "commit_time_utc": timestamp, "manual_next_step": "JBD2 commit block. A commit proves transaction completion ordering/time, not by itself which semantic file operation occurred; correlate descriptor tags and filesystem metadata."})
        elif block_type == 5 and len(block) >= 16:
            byte_count = min(be32(block, 12), len(block))
            entry_size = 8 if is_64bit else 4
            revoked = []
            for cursor in range(16, max(16, byte_count - entry_size + 1), entry_size):
                if cursor + entry_size > len(block):
                    break
                revoked.append(be64(block, cursor) if entry_size == 8 else be32(block, cursor))
            row.update({"revoked_count": len(revoked), "revoked_blocks": revoked[:200], "manual_next_step": "JBD2 revoke block: these old block versions must not be replayed. Presence can indicate metadata reuse/deletion activity but requires transaction correlation."})
        elif block_type in {3, 4}:
            row["manual_next_step"] = "Additional journal superblock copy."
        else:
            parse_errors += 1
            row["parse_warning"] = "unknown or unsupported jbd2 block type"
        rows.append(row)
    metadata = {"status": "parsed", "journal_bytes": len(journal), "journal_block_size": block_size, "journal_blocks_scanned": block_count, "rows": len(rows), "commits": sum(1 for row in rows if row.get("block_type") == 2), "descriptors": sum(1 for row in rows if row.get("block_type") == 1), "revokes": sum(1 for row in rows if row.get("block_type") == 5), "unknown_nonjournal_blocks": unknown_blocks, "parse_errors": parse_errors}
    return rows, metadata


def export_journal_tagged_blocks(journal: bytes, journal_rows: list[dict[str, Any]], block_size: int, output_dir: Path) -> int:
    export_dir = output_dir / "ext4_journal_tagged_blocks"
    exported = 0
    for row in journal_rows:
        if row.get("kind") != "jbd2_descriptor":
            continue
        tags = row.get("tags") or []
        exports = []
        for tag_index, tag in enumerate(tags[:100], 1):
            data_journal_block = int(row.get("journal_block") or 0) + tag_index
            start = data_journal_block * block_size
            end = start + block_size
            if start >= len(journal):
                break
            payload = journal[start:min(end, len(journal))]
            if not payload:
                break
            export_dir.mkdir(parents=True, exist_ok=True)
            digest = hashlib.sha256(payload).hexdigest()
            filesystem_block = int(tag.get("filesystem_block") or 0)
            export_path = export_dir / f"seq-{row.get('sequence')}-journal-{data_journal_block}-fsblock-{filesystem_block}-{digest[:12]}.bin"
            export_path.write_bytes(payload)
            preview = ""
            try:
                decoded = payload[:4096].decode("utf-8")
                printable = sum(character.isprintable() or character in "\t\r\n" for character in decoded) / max(1, len(decoded))
                if printable > 0.7:
                    preview = decoded[:1000]
            except UnicodeDecodeError:
                pass
            exports.append({
                "filesystem_block": filesystem_block,
                "journal_block": data_journal_block,
                "journal_offset": start,
                "size": len(payload),
                "sha256": digest,
                "export_path": str(export_path),
                "nonzero": any(payload),
                "text_preview": preview,
                "escaped_tag": bool(tag.get("escaped")),
            })
            exported += 1
        row["tagged_block_exports"] = exports
        row["tagged_block_export_count"] = len(exports)
        if exports:
            row["manual_next_step"] = str(row.get("manual_next_step") or "") + " Tagged following journal blocks are exported byte-for-byte under ext4_journal_tagged_blocks with journal offset/filesystem-block mapping and SHA256. These are historical/copied block hypotheses for manual comparison, not journal-replayed filesystem state."
    return exported


def parse_directory_block_entries(block: bytes) -> list[dict[str, Any]]:
    if len(block) < 24:
        return []
    entries = []
    cursor = 0
    while cursor + 8 <= len(block) and len(entries) < 512:
        inode, rec_len, name_len, file_type = struct.unpack_from("<IHBB", block, cursor)
        if rec_len < 8 or rec_len % 4 or cursor + rec_len > len(block):
            break
        name = block[cursor + 8:cursor + 8 + min(name_len, rec_len - 8)].split(b"\x00", 1)[0].decode("utf-8", "replace")
        entries.append({"inode": inode, "name": name, "file_type": file_type, "entry_offset": cursor, "rec_len": rec_len})
        cursor += rec_len
    if len(entries) < 2 or entries[0].get("name") != "." or entries[1].get("name") != "..":
        return []
    return entries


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
    try:
        inode_paths, path_rows = fs.path_index()
    except Exception:
        inode_paths, path_rows = {}, []
    write_jsonl(output_dir / "ext4_paths.jsonl", path_rows)
    timeline_rows: list[dict[str, Any]] = []
    for inode, inode_row in sorted(rows_by_inode.items()):
        for field, event_type in [("atime", "access"), ("mtime", "modify"), ("ctime", "inode-change"), ("crtime", "create"), ("dtime", "delete")]:
            epoch = int(inode_row.get(field) or 0)
            if epoch <= 0:
                continue
            nanoseconds = int(inode_row.get(field + "_extra_nanoseconds") or 0)
            if field == "crtime":
                nanoseconds = int(inode_row.get("crtime_extra_nanoseconds") or 0)
            timestamp_utc = ""
            try:
                timestamp_utc = datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()
            except Exception:
                pass
            timeline_rows.append({"kind": "ext4_timestamp_event", "event_type": event_type, "timestamp_epoch": epoch, "timestamp_utc": timestamp_utc, "nanoseconds": nanoseconds, "inode": inode, "inode_offset": inode_row.get("inode_offset"), "path": inode_paths.get(inode, ""), "file_type": inode_row.get("file_type"), "manual_next_step": "ext4 inode timestamp event. Nanosecond field decoding is exposed where present; epoch-extension bits and filesystem checksum validation are not fully modeled. Deleted entries may lack paths because active directory reconstruction cannot see removed names."})
        for prefix in ("ctime", "mtime", "atime"):
            raw_key = prefix + "_extra_raw"
            if raw_key in inode_row:
                for timeline_row in reversed(timeline_rows):
                    if timeline_row.get("inode") == inode and ((prefix == "ctime" and timeline_row.get("event_type") == "inode-change") or (prefix == "mtime" and timeline_row.get("event_type") == "modify") or (prefix == "atime" and timeline_row.get("event_type") == "access")):
                        timeline_row["nanoseconds"] = int(inode_row.get(raw_key) or 0) >> 2
                        break
    timeline_rows.sort(key=lambda row: (row.get("timestamp_epoch") or 0, row.get("nanoseconds") or 0, row.get("inode") or 0, row.get("event_type") or ""))
    write_jsonl(output_dir / "ext4_timeline.jsonl", timeline_rows)
    xattr_rows: list[dict[str, Any]] = []
    xattr_export_dir = output_dir / "ext4_xattr_exports"
    for inode in sorted(rows_by_inode):
        try:
            for item in fs.inode_xattrs(inode):
                value = bytes(item.pop("value", b""))
                if not item.get("attribute") or not value:
                    continue
                xattr_export_dir.mkdir(exist_ok=True)
                digest = hashlib.sha256(value).hexdigest()
                export_name = f"inode-{inode}-" + re.sub(r"[^A-Za-z0-9_.-]+", "_", str(item.get("attribute")))[:100] + f"-{digest[:12]}.bin"
                export_path = xattr_export_dir / export_name
                export_path.write_bytes(value)
                preview = ""
                try:
                    decoded = value.decode("utf-8")
                    if sum(character.isprintable() or character in "\t\r\n" for character in decoded) / max(1, len(decoded)) > 0.85:
                        preview = decoded[:1000]
                except UnicodeDecodeError:
                    pass
                xattr_rows.append({
                    "kind": "ext4_extended_attribute",
                    "path": inode_paths.get(inode, ""),
                    **item,
                    "sha256": digest,
                    "exported_path": str(export_path),
                    "text_preview": preview,
                    "manual_next_step": "Parsed directly from ext4 inode-body or external xattr blocks in the image, so unlike icat extraction this preserves xattrs. Correlate inode numbers with fls/debugfs paths manually; xattr value bytes are exported exactly but ACL/security attributes may be binary structures rather than hidden text.",
                })
        except Exception:
            pass
    write_jsonl(output_dir / "ext4_xattr_rows.jsonl", xattr_rows)
    slack_rows: list[dict[str, Any]] = []
    deleted_rows: list[dict[str, Any]] = []
    slack_export_dir = output_dir / "ext4_slack_exports"
    deleted_export_dir = output_dir / "ext4_deleted_file_exports"
    for inode, inode_row in sorted(rows_by_inode.items()):
        if inode_row.get("file_type") != "regular":
            continue
        size_bytes = int(inode_row.get("size_bytes") or 0)
        try:
            slack_result = fs.file_slack(inode, size_bytes)
            if slack_result:
                slack, slack_start, slack_truncated = slack_result
                nonzero = any(slack)
                if nonzero:
                    slack_export_dir.mkdir(exist_ok=True)
                    digest = hashlib.sha256(slack).hexdigest()
                    export_path = slack_export_dir / f"inode-{inode}-slack-{digest[:12]}.bin"
                    export_path.write_bytes(slack)
                    preview = ""
                    try:
                        decoded_slack = slack[:4096].decode("utf-8")
                        printable = sum(character.isprintable() or character in "\t\r\n" for character in decoded_slack) / max(1, len(decoded_slack))
                        if printable > 0.7:
                            preview = decoded_slack[:1000]
                    except UnicodeDecodeError:
                        pass
                    slack_rows.append({
                        "kind": "ext4_file_slack",
                        "path": inode_paths.get(inode, ""),
                        "inode": inode,
                        "inode_offset": inode_row.get("inode_offset"),
                        "file_size": size_bytes,
                        "slack_size": len(slack),
                        "slack_start_offset": slack_start,
                        "truncated": bool(slack_truncated),
                        "sha256": digest,
                        "export_path": str(export_path),
                        "text_preview": preview,
                        "manual_next_step": "Bytes after EOF inside the final allocated block. This slack can contain remnants of earlier content, but block reuse means it is not attributable to the current filename without independent corroboration.",
                    })
        except Exception:
            pass
        try:
            if int(inode_row.get("dtime") or 0) and int(inode_row.get("links") or 0) == 0 and size_bytes > 0:
                recovered, truncated = fs.read_inode_data(inode, size_bytes)
                if recovered and any(recovered):
                    deleted_export_dir.mkdir(exist_ok=True)
                    digest = hashlib.sha256(recovered).hexdigest()
                    export_path = deleted_export_dir / f"inode-{inode}-deleted-{digest[:12]}.bin"
                    export_path.write_bytes(recovered)
                    preview = ""
                    try:
                        decoded_deleted = recovered[:4096].decode("utf-8")
                        printable = sum(character.isprintable() or character in "\t\r\n" for character in decoded_deleted) / max(1, len(decoded_deleted))
                        if printable > 0.7:
                            preview = decoded_deleted[:1000]
                    except UnicodeDecodeError:
                        pass
                    deleted_rows.append({
                        "kind": "ext4_deleted_file_recovery",
                        "path": inode_paths.get(inode, ""),
                        "inode": inode,
                        "inode_offset": inode_row.get("inode_offset"),
                        "file_size": size_bytes,
                        "recovered_bytes": len(recovered),
                        "truncated": truncated,
                        "dtime": inode_row.get("dtime"),
                        "generation": inode_row.get("generation"),
                        "sha256": digest,
                        "export_path": str(export_path),
                        "text_preview": preview,
                        "manual_next_step": "Recovered by following extent mappings still present in a deleted inode. This is a best-effort reconstruction: overwritten/reallocated blocks, inline data, indirect blocks and deeper extent trees may be missing, so validate hashes/content against independent evidence.",
                    })
        except Exception:
            pass
    write_jsonl(output_dir / "ext4_slack_space.jsonl", slack_rows)
    write_jsonl(output_dir / "ext4_deleted_file_recovery.jsonl", deleted_rows)
    journal_rows: list[dict[str, Any]] = []
    journal_metadata: dict[str, Any] = {"status": "not-attempted"}
    try:
        journal_inode = fs.inode_row(8)
        if journal_inode and int(journal_inode.get("size_bytes") or 0) > 0:
            journal_size = int(journal_inode.get("size_bytes") or 0)
            journal_data, journal_truncated = fs.read_inode_data(8, journal_size, max_bytes=64 * 1024 * 1024)
            journal_rows, journal_metadata = parse_ext4_journal(journal_data)
            tagged_exports = export_journal_tagged_blocks(journal_data, journal_rows, int(journal_metadata.get("journal_block_size") or 4096), output_dir) if journal_rows else 0
            journal_metadata["tagged_block_exports"] = tagged_exports
            journal_directory_rows: list[dict[str, Any]] = []
            for journal_row in journal_rows:
                if journal_row.get("kind") != "jbd2_descriptor":
                    continue
                entries_for_descriptor = []
                for export in journal_row.get("tagged_block_exports") or []:
                    try:
                        payload = Path(export.get("export_path") or "").read_bytes()
                    except OSError:
                        continue
                    parsed_entries = parse_directory_block_entries(payload)
                    if not parsed_entries:
                        continue
                    directory_inode = parsed_entries[0].get("inode")
                    for entry in parsed_entries:
                        if not entry.get("inode") and not entry.get("name"):
                            continue
                        entry_row = {
                            "kind": "jbd2_directory_entry",
                            "sequence": journal_row.get("sequence"),
                            "journal_block": export.get("journal_block"),
                            "filesystem_block": export.get("filesystem_block"),
                            "directory_inode": directory_inode,
                            "inode": entry.get("inode"),
                            "name": entry.get("name"),
                            "file_type": entry.get("file_type"),
                            "entry_offset": entry.get("entry_offset"),
                            "export_path": export.get("export_path"),
                            "manual_next_step": "Directory entry decoded from a journaled copy of a filesystem directory block. It represents the directory state captured in that journal transaction and may predate later deletion/renames; correlate sequence/commit time before using it as historical naming evidence.",
                        }
                        entries_for_descriptor.append(entry_row)
                        journal_directory_rows.append(entry_row)
                if entries_for_descriptor:
                    journal_row["journal_directory_entry_count"] = len(entries_for_descriptor)
            write_jsonl(output_dir / "ext4_journal_directory_entries.jsonl", journal_directory_rows)
            journal_metadata["journal_directory_entries"] = len(journal_directory_rows)
            commit_times = {row.get("sequence"): row.get("commit_time_utc") for row in journal_rows if row.get("kind") == "jbd2_commit"}
            historical_inode_rows: list[dict[str, Any]] = []
            for journal_row in journal_rows:
                if journal_row.get("kind") != "jbd2_descriptor":
                    continue
                for export in journal_row.get("tagged_block_exports") or []:
                    try:
                        payload = Path(export.get("export_path") or "").read_bytes()
                    except OSError:
                        continue
                    filesystem_block = int(export.get("filesystem_block") or 0)
                    if not fs.inode_table_membership(filesystem_block):
                        continue
                    for inode_state in fs.historical_inode_rows_from_block_copy(filesystem_block, payload):
                        inode_state.update({
                            "kind": "jbd2_historical_inode",
                            "sequence": journal_row.get("sequence"),
                            "commit_time_utc": commit_times.get(journal_row.get("sequence"), ""),
                            "journal_block": export.get("journal_block"),
                            "filesystem_block": filesystem_block,
                            "export_path": export.get("export_path"),
                            "inode_offset": "relative-to-journaled-inode-table-copy",
                        })
                        historical_inode_rows.append(inode_state)
            write_jsonl(output_dir / "ext4_journal_inode_states.jsonl", historical_inode_rows)
            journal_metadata["journal_inode_states"] = len(historical_inode_rows)
            journal_deleted_rows: list[dict[str, Any]] = []
            journal_deleted_dir = output_dir / "ext4_journal_deleted_files"
            names_by_inode: dict[int, list[dict[str, Any]]] = {}
            for entry in journal_directory_rows:
                inode_number = int(entry.get("inode") or 0)
                if inode_number and entry.get("name") not in {"", ".", ".."}:
                    names_by_inode.setdefault(inode_number, []).append(entry)
            seen_recovery_keys = set()
            for state in historical_inode_rows:
                inode_number = int(state.get("inode") or 0)
                size_bytes = int(state.get("size_bytes") or 0)
                if not inode_number or state.get("file_type") != "regular" or size_bytes <= 0 or int(state.get("links") or 0) <= 0:
                    continue
                current_state = fs.inode_row(inode_number)
                current_deleted = bool(current_state and int(current_state.get("dtime") or 0) and int(current_state.get("links") or 0) == 0)
                current_changed = not current_state or current_deleted or int(current_state.get("generation") or 0) != int(state.get("generation") or 0) or int(current_state.get("size_bytes") or 0) != size_bytes
                if not current_changed:
                    continue
                mappings = [(int(item.get("logical") or 0), int(item.get("physical") or 0), int(item.get("length") or 0)) for item in state.get("extent_mappings") or []]
                if not mappings:
                    continue
                key = (inode_number, int(state.get("generation") or 0), size_bytes)
                if key in seen_recovery_keys:
                    continue
                recovered, truncated = fs.read_data_from_mappings(mappings, size_bytes)
                if not recovered or not any(recovered):
                    continue
                seen_recovery_keys.add(key)
                journal_deleted_dir.mkdir(exist_ok=True)
                digest = hashlib.sha256(recovered).hexdigest()
                export_path = journal_deleted_dir / f"inode-{inode_number}-journal-{digest[:12]}.bin"
                export_path.write_bytes(recovered)
                names = names_by_inode.get(inode_number) or []
                name = next((str(item.get("name")) for item in names if item.get("name")), "")
                parent_inode = next((int(item.get("directory_inode") or 0) for item in names if item.get("directory_inode")), 0)
                parent_path = inode_paths.get(parent_inode, "")
                reconstructed_path = (parent_path.rstrip("/") + "/" + name) if parent_path and name else name
                preview = ""
                try:
                    decoded = recovered[:4096].decode("utf-8")
                    printable = sum(character.isprintable() or character in "\t\r\n" for character in decoded) / max(1, len(decoded))
                    if printable > 0.7:
                        preview = decoded[:1000]
                except UnicodeDecodeError:
                    pass
                journal_deleted_rows.append({
                    "kind": "ext4_journal_deleted_file_recovery",
                    "inode": inode_number,
                    "journal_inode_sequence": state.get("sequence"),
                    "commit_time_utc": state.get("commit_time_utc"),
                    "path": reconstructed_path,
                    "name": name,
                    "parent_inode": parent_inode,
                    "file_size": size_bytes,
                    "recovered_bytes": len(recovered),
                    "truncated": truncated,
                    "generation": state.get("generation"),
                    "current_dtime": (current_state or {}).get("dtime"),
                    "sha256": digest,
                    "export_path": str(export_path),
                    "text_preview": preview,
                    "extent_mappings": state.get("extent_mappings") or [],
                    "manual_next_step": "Reconstructed by combining a pre-deletion inode copy preserved in the ext4 journal with file data blocks still present in the current image. Metadata journaling does not journal file contents, so this is opportunistic recovery, not journal replay; verify content against hashes, timestamps, journal directory entries and overwrite/reuse risk before attribution.",
                })
            write_jsonl(output_dir / "ext4_journal_deleted_file_recovery.jsonl", journal_deleted_rows)
            journal_metadata["journal_deleted_file_recoveries"] = len(journal_deleted_rows)
            journal_metadata["inode_size_bytes"] = journal_size
            journal_metadata["truncated"] = journal_truncated
            journal_export = output_dir / "ext4_journal.bin"
            journal_export.write_bytes(journal_data)
            journal_metadata["journal_export"] = str(journal_export)
    except Exception as exc:
        journal_metadata = {"status": "parse-error", "error": str(exc)[:300]}
    write_jsonl(output_dir / "ext4_journal_transactions.jsonl", journal_rows)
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
        "paths_indexed": len(path_rows),
        "timeline_events": len(timeline_rows),
        "regular_files": sum(1 for row in rows if row.get("file_type") == "regular"),
        "unallocated_export": str(unallocated_path),
        "unallocated_bytes": unallocated_size,
        "unallocated_truncated": unallocated_truncated,
        "xattr_rows": len(xattr_rows),
        "slack_rows": len(slack_rows),
        "deleted_file_recoveries": len(deleted_rows),
        "journal_rows": len(journal_rows),
        "journal_status": journal_metadata.get("status"),
        "journal_commits": journal_metadata.get("commits", 0),
        "journal_directory_entries": journal_metadata.get("journal_directory_entries", 0),
        "journal_inode_states": journal_metadata.get("journal_inode_states", 0),
        "journal_deleted_file_recoveries": journal_metadata.get("journal_deleted_file_recoveries", 0),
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
        f"- reconstructed paths: `ext4_paths.jsonl` ({len(path_rows)} rows)",
        f"- timeline events: `ext4_timeline.jsonl` ({len(timeline_rows)} rows)",
        f"- unallocated blocks: `{unallocated_path}` ({unallocated_size} bytes)",
        f"- carved zlib/git objects: `{len(carved_rows)}` rows in `ext4_unallocated_carved_objects.jsonl`",
        f"- extended attributes: `{len(xattr_rows)}` rows in `ext4_xattr_rows.jsonl`",
        f"- file slack: `{len(slack_rows)}` rows in `ext4_slack_space.jsonl`",
        f"- deleted inode recoveries: `{len(deleted_rows)}` rows in `ext4_deleted_file_recovery.jsonl`",
        f"- jbd2 journal rows: `{len(journal_rows)}` rows in `ext4_journal_transactions.jsonl`",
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
