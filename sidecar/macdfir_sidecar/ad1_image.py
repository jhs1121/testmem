"""AccessData AD1 logical-image reader/extractor.

The low-level v4 object-tree parser is adapted from the MIT-licensed
`ad1-viewer` project (Copyright (c) 2026 Animesh Roy) and the public AD1
format notes in `pyad1`. It is kept dependency-free so AD1 logical evidence
can be processed on macOS without FTK Imager.
"""
from __future__ import annotations

import hashlib
import json
import re
import struct
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

BASE = 0x200
DEFAULT_CHUNK = 0x10000
CHUNK_WINDOW = 0x12000


class AD1Error(Exception):
    pass


@dataclass
class AD1Node:
    name: str
    is_dir: bool
    size: int
    offset: int
    meta_rel: int = 0
    chunk_desc_rel: int = 0
    path: str = ""
    children: list["AD1Node"] = field(default_factory=list)


class SegmentedAD1Data:
    def __init__(self, paths: list[Path]):
        self.paths = [Path(path) for path in paths]
        self.files = []
        self.segment_sizes = []
        for path in self.paths:
            handle = path.open("rb")
            size = path.stat().st_size
            if size <= BASE:
                handle.close()
                raise AD1Error(f"AD1 分段过小：{path.name}")
            self.files.append(handle)
            self.segment_sizes.append(size - BASE)
        self.total_size = BASE + sum(self.segment_sizes)

    def __len__(self) -> int:
        return self.total_size

    def close(self) -> None:
        for handle in self.files:
            handle.close()

    def read(self, offset: int, length: int) -> bytes:
        if length <= 0 or offset >= self.total_size:
            return b""
        output = bytearray()
        remaining = min(length, self.total_size - offset)
        if offset < BASE:
            handle = self.files[0]
            handle.seek(offset)
            chunk = handle.read(min(remaining, BASE - offset))
            output.extend(chunk)
            remaining -= len(chunk)
            offset = BASE
            if remaining <= 0:
                return bytes(output)
        logical = offset - BASE
        segment_index = 0
        while segment_index < len(self.segment_sizes) and logical >= self.segment_sizes[segment_index]:
            logical -= self.segment_sizes[segment_index]
            segment_index += 1
        while remaining > 0 and segment_index < len(self.segment_sizes):
            handle = self.files[segment_index]
            handle.seek(BASE + logical)
            take = min(remaining, self.segment_sizes[segment_index] - logical)
            chunk = handle.read(take)
            if not chunk:
                break
            output.extend(chunk)
            remaining -= len(chunk)
            logical = 0
            segment_index += 1
        return bytes(output)


class AD1Image:
    def __init__(self, path: Path):
        self.path = Path(path)
        stem = self.path.name[:-4] if self.path.name.lower().endswith(".ad1") else self.path.stem
        candidates = sorted(self.path.parent.glob(stem + ".ad[0-9]"), key=lambda item: int(item.name.lower().rsplit(".ad", 1)[-1]))
        self._data = SegmentedAD1Data(candidates or [self.path])
        self._validate()
        self.chunk_size = self._u32(BASE + 0x18) or DEFAULT_CHUNK
        self.root = self._build_tree()

    def close(self) -> None:
        self._data.close()

    def __enter__(self) -> "AD1Image":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _u32(self, offset: int) -> int:
        return struct.unpack("<I", self._data.read(offset, 4))[0]

    def _u64(self, offset: int) -> int:
        return struct.unpack("<Q", self._data.read(offset, 8))[0]

    def _bytes(self, offset: int, length: int) -> bytes:
        return self._data.read(offset, length)

    def _validate(self) -> None:
        if self._data.read(0, 15) != b"ADSEGMENTEDFILE":
            raise AD1Error("不是 AD1 文件：缺少 ADSEGMENTEDFILE 签名")
        logical = self._u64(0x28)
        if logical != BASE or self._data.read(BASE, 14) != b"ADLOGICALIMAGE":
            raise AD1Error("暂不支持该 AD1 变体：logical header 位置或签名异常")

    def _build_tree(self) -> AD1Node:
        path_length = self._u32(BASE + 0x2C)
        root_path = self._bytes(BASE + 0x5C, path_length).decode("utf-8", "replace") or "AD1"
        root = AD1Node(root_path, True, 0, BASE, meta_rel=0x80, path=root_path)
        first_child_rel = self._u32(BASE + 0x24)
        if first_child_rel:
            root.children = self._walk_siblings(BASE + first_child_rel, root_path, set(), 0)
        return root

    def _walk_siblings(self, offset: int, parent_path: str, visited: set[int], depth: int) -> list[AD1Node]:
        if depth > 128:
            raise AD1Error("AD1 目录深度异常")
        nodes = []
        guard = 0
        while offset and offset + 0x30 <= len(self._data):
            if offset in visited:
                break
            visited.add(offset)
            guard += 1
            if guard > 1000000:
                raise AD1Error("AD1 sibling list 过长或损坏")
            next_rel = self._u64(offset)
            child_rel = self._u64(offset + 0x08)
            meta_rel = self._u64(offset + 0x10)
            chunk_desc_rel = self._u64(offset + 0x18)
            size = self._u64(offset + 0x20)
            name_length = self._u32(offset + 0x2C)
            if name_length > 4096 or offset + 0x30 + name_length > len(self._data):
                break
            name = self._bytes(offset + 0x30, name_length).decode("utf-8", "replace")
            is_dir = child_rel != 0
            node = AD1Node(name, is_dir, size, offset, meta_rel, chunk_desc_rel, parent_path + "/" + name)
            if child_rel:
                node.children = self._walk_siblings(BASE + child_rel, node.path, visited, depth + 1)
            nodes.append(node)
            offset = BASE + next_rel if next_rel else 0
        return nodes

    def iter_chunks(self, node: AD1Node) -> Iterator[bytes]:
        if node.is_dir or not node.chunk_desc_rel:
            return
        desc = BASE + node.chunk_desc_rel
        count = self._u64(desc)
        if count > 1000000 or desc + 8 + count * 8 > len(self._data):
            raise AD1Error("AD1 chunk descriptor 异常")
        for index in range(count):
            chunk_rel = self._u64(desc + 8 + index * 8)
            chunk_offset = BASE + chunk_rel
            if chunk_offset >= len(self._data):
                break
            window = self._data.read(chunk_offset, CHUNK_WINDOW)
            try:
                data = zlib.decompressobj().decompress(window)
            except zlib.error:
                continue
            if data:
                yield data

    def metadata(self, node: AD1Node) -> dict[str, str]:
        attrs: dict[str, str] = {}
        if not node.meta_rel:
            return attrs
        offset = BASE + node.meta_rel
        seen: set[int] = set()
        while offset and offset + 20 <= len(self._data) and offset not in seen:
            seen.add(offset)
            next_rel = self._u64(offset)
            category = self._u32(offset + 0x08)
            key = self._u32(offset + 0x0C)
            value_length = self._u32(offset + 0x10)
            if value_length > 1024 * 1024 or offset + 0x14 + value_length > len(self._data):
                break
            value = self._bytes(offset + 0x14, value_length).decode("utf-8", "replace")
            attrs[f"{category}_{key}"] = value
            offset = BASE + next_rel if next_rel else 0
        return attrs


def walk_nodes(node: AD1Node) -> Iterator[AD1Node]:
    yield node
    for child in node.children:
        yield from walk_nodes(child)


def ad1_output_relative(path: str) -> Path:
    normalized = path.replace("\\", "/").replace(":", "")
    parts = [re.sub(r"[^A-Za-z0-9._\-\u4e00-\u9fff $]", "_", part).strip() for part in normalized.split("/")]
    parts = [part or "_" for part in parts if part not in {"", ".", ".."}]
    # Drop the original top-level source path; its children are the forensic content.
    if len(parts) > 1:
        parts = parts[1:]
    return Path(*parts) if parts else Path("ad1-root")


def parse_ad1_timestamp(value: str) -> str:
    value = str(value or "").strip()
    if not value:
        return ""
    match = re.match(r"^(\d{8})T(\d{6})(?:\.(\d+))?", value)
    if not match:
        return value
    date, time_part, fraction = match.groups()
    output = f"{date[:4]}-{date[4:6]}-{date[6:]}T{time_part[:2]}:{time_part[2:4]}:{time_part[4:]}"
    if fraction:
        output += "." + fraction[:6].ljust(6, "0")
    return output + "Z"


def extract_ad1_payload(archive_path: Path, payload_dir: Path, max_files: int, max_bytes: int, max_file_bytes: int = 100 * 1024 * 1024, catalog_path: Path | None = None) -> tuple[int, int, int]:
    extracted = 0
    skipped = 0
    extracted_bytes = 0
    rows = []
    with AD1Image(archive_path) as image:
        for node in walk_nodes(image.root):
            if node is image.root:
                continue
            rel = ad1_output_relative(node.path)
            target = payload_dir / rel
            metadata = image.metadata(node)
            row: dict[str, Any] = {
                "path": node.path,
                "output_path": str(target),
                "name": node.name,
                "entry_type": "directory" if node.is_dir else "file",
                "size_bytes": int(node.size or 0),
                "accessed": parse_ad1_timestamp(metadata.get("5_7", "")),
                "modified": parse_ad1_timestamp(metadata.get("5_8", "")),
                "created": parse_ad1_timestamp(metadata.get("5_9", "")),
                "md5_recorded": metadata.get("1_20481", ""),
                "sha1_recorded": metadata.get("1_20482", ""),
                "metadata": metadata,
            }
            if node.is_dir:
                target.mkdir(parents=True, exist_ok=True)
                rows.append(row)
                continue
            if extracted >= max_files or extracted_bytes >= max_bytes:
                skipped += 1
                row["skipped"] = True
                rows.append(row)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            written = 0
            sha256 = hashlib.sha256()
            md5 = hashlib.md5()
            try:
                with target.open("wb") as output:
                    for chunk in image.iter_chunks(node):
                        remaining = min(max_file_bytes - written, max_bytes - extracted_bytes - written)
                        if remaining <= 0:
                            row["truncated"] = True
                            break
                        data = chunk[:remaining]
                        output.write(data)
                        sha256.update(data)
                        md5.update(data)
                        written += len(data)
                        if len(data) < len(chunk):
                            row["truncated"] = True
                            break
            except OSError:
                skipped += 1
                row["skipped"] = True
                rows.append(row)
                continue
            extracted += 1
            extracted_bytes += written
            row.update({
                "written_bytes": written,
                "sha256": sha256.hexdigest(),
                "md5": md5.hexdigest(),
                "truncated": bool(row.get("truncated")) or written < int(node.size or written),
            })
            rows.append(row)
    if catalog_path is not None:
        with catalog_path.open("w", encoding="utf-8") as handle:
            for row in rows:
                row = dict(row)
                row.pop("metadata", None)
                handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    return extracted, skipped, extracted_bytes
