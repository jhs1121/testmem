"""RDP bitmap cache extraction with analyst-safe visual handoff."""
from __future__ import annotations

import hashlib
import json
import re
import struct
import zipfile
import zlib
from pathlib import Path
from typing import Any

from .db import connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job

TILE = 64
BIN_MAGIC = b"RDP8bmp\x00"
CACHE_NAME = re.compile(r"^(cache\d{4}\.bin|bcache\d*\.bmc)$", re.IGNORECASE)
BMC_DEPTH = {"bcache2.bmc": 1, "bcache22.bmc": 2, "bcache24.bmc": 4}


def png_rgba(width: int, height: int, rgba_rows_top_down: bytes) -> bytes:
    def chunk(kind: bytes, body: bytes) -> bytes:
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body) & 0xFFFFFFFF)
    stride = width * 4
    raw = b"".join(b"\x00" + rgba_rows_top_down[row * stride:(row + 1) * stride] for row in range(height))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(raw, 6)) + chunk(b"IEND", b"")


def palette_8bit() -> list[tuple[int, int, int]]:
    system_low = [(0, 0, 0), (128, 0, 0), (0, 128, 0), (128, 128, 0), (0, 0, 128), (128, 0, 128), (0, 128, 128), (192, 192, 192), (192, 220, 192), (166, 202, 240)]
    system_high = [(255, 251, 240), (160, 160, 164), (128, 128, 128), (255, 0, 0), (0, 255, 0), (255, 255, 0), (0, 0, 255), (255, 0, 255), (0, 255, 255), (255, 255, 255)]
    output = []
    for index in range(256):
        if index < 10:
            output.append(system_low[index])
        elif index >= 246:
            output.append(system_high[index - 246])
        else:
            # RDP's 3-3-2 color cube: red/green in 32-level steps, blue in four 64-level steps.
            output.append(((index & 7) * 32, ((index >> 3) & 7) * 32, (index >> 6) * 64))
    return output


PALETTE = palette_8bit()


def pixels_to_bgra(data: bytes, bpp: int) -> bytes:
    """Convert native cache pixels to canonical BGRA without changing row order."""
    if bpp == 4:
        output = bytearray(data)
        output[3::4] = b"\xff" * (len(data) // 4)
        return bytes(output)
    if bpp == 3:
        output = bytearray()
        for pos in range(0, len(data) - 2, 3):
            blue, green, red = data[pos:pos + 3]
            output.extend((blue, green, red, 255))
        return bytes(output)
    if bpp == 2:
        output = bytearray()
        for value in struct.unpack("<" + "H" * (len(data) // 2), data[:len(data) // 2 * 2]):
            red5 = (value >> 11) & 0x1F
            green6 = (value >> 5) & 0x3F
            blue5 = value & 0x1F
            output.extend(((blue5 << 3) | (blue5 >> 2), (green6 << 2) | (green6 >> 4), (red5 << 3) | (red5 >> 2), 255))
        return bytes(output)
    output = bytearray()
    for value in data:
        red, green, blue = PALETTE[value]
        output.extend((blue, green, red, 255))
    return bytes(output)


def canonical_bgra_top_down(native_pixels: bytes, width: int, height: int, bpp: int, bottom_up: bool) -> bytes:
    bgra = pixels_to_bgra(native_pixels, bpp)
    stride = width * 4
    rows = [bgra[row * stride:(row + 1) * stride] for row in range(height)]
    if bottom_up:
        rows.reverse()
    return b"".join(rows)


def pixels_to_rgba(data: bytes, bpp: int) -> bytes:
    if bpp == 4:
        output = bytearray()
        for pos in range(0, len(data) - 3, 4):
            blue, green, red, _alpha = data[pos:pos + 4]
            output.extend((red, green, blue, 255))
        return bytes(output)
    if bpp == 3:
        output = bytearray()
        for pos in range(0, len(data) - 2, 3):
            blue, green, red = data[pos:pos + 3]
            output.extend((red, green, blue, 255))
        return bytes(output)
    if bpp == 2:
        output = bytearray()
        for value in struct.unpack("<" + "H" * (len(data) // 2), data[:len(data) // 2 * 2]):
            red5 = (value >> 11) & 0x1F
            green6 = (value >> 5) & 0x3F
            blue5 = value & 0x1F
            output.extend(((red5 << 3) | (red5 >> 2), (green6 << 2) | (green6 >> 4), (blue5 << 3) | (blue5 >> 2), 255))
        return bytes(output)
    output = bytearray()
    for value in data:
        red, green, blue = PALETTE[value]
        output.extend((red, green, blue, 255))
    return bytes(output)


def rows_to_top(pixels: bytes, width: int, height: int, bpp: int, bottom_up: bool) -> bytes:
    stride = width * bpp
    rows = [pixels[row * stride:(row + 1) * stride] for row in range(height)]
    if bottom_up:
        rows.reverse()
    return b"".join(rows)



class RleDecodeError(ValueError):
    pass


def rle_decompress(stream: bytes, width: int, height: int, bpp: int) -> bytes:
    """Decode RDP Interleaved RLE into bottom-up raw pixels.

    Implemented from the public [MS-RDPBCGR] order-code specification.  The
    caller converts the resulting bottom-up rows for image output.
    """
    row_size = width * bpp
    capacity = row_size * height
    output = bytearray()
    pos = 0
    foreground = b"\xff" * bpp
    first_row = True
    insert_foreground = False

    def read_byte() -> int:
        nonlocal pos
        if pos >= len(stream):
            raise RleDecodeError("stream ends inside an order")
        value = stream[pos]
        pos += 1
        return value

    def read_pixel() -> bytes:
        nonlocal pos
        if pos + bpp > len(stream):
            raise RleDecodeError("stream ends inside a pixel")
        value = stream[pos:pos + bpp]
        pos += bpp
        return value

    def push(pixel: bytes) -> None:
        if len(output) + bpp > capacity:
            raise RleDecodeError("order writes past bitmap")
        output.extend(pixel[:bpp])

    def above() -> bytes:
        start = len(output) - row_size
        if start < 0 or start + bpp > len(output):
            raise RleDecodeError("no row above")
        return bytes(output[start:start + bpp])

    def xor_pixel(left: bytes, right: bytes) -> bytes:
        return bytes(a ^ b for a, b in zip(left, right))

    def foreground_pixel(is_first: bool) -> bytes:
        if is_first:
            return foreground
        return xor_pixel(above(), foreground)

    def masked(mask: int, count: int, is_first: bool) -> None:
        for bit in range(count):
            if mask & (1 << bit):
                push(foreground_pixel(is_first))
            else:
                push(b"\x00" * bpp if is_first else above())

    while pos < len(stream):
        if first_row and len(output) >= row_size:
            first_row = False
            insert_foreground = False
        header = read_byte()
        low5 = header & 0x1F
        low4 = header & 0x0F
        # Decode order type and run length.  Ranges below are the public RDP
        # order-code classes; 0xF0+ are two-byte-extended "mega-mega" runs.
        if header <= 0x1F:
            order, run = "background", (read_byte() + 32) if low5 == 0 else low5
        elif header <= 0x3F:
            order, run = "foreground", (read_byte() + 32) if low5 == 0 else low5
            set_color = False
        elif header <= 0x5F:
            order, run = "fgbg", ((read_byte() + 1) if low5 == 0 else low5 * 8)
            set_color = False
        elif header <= 0x7F:
            order, run = "color-run", (read_byte() + 32) if low5 == 0 else low5
        elif header <= 0x9F:
            order, run = "color-image", (read_byte() + 32) if low5 == 0 else low5
        elif 0xC0 <= header <= 0xCF:
            order, run = "foreground", (read_byte() + 16) if low4 == 0 else low4
            set_color = True
        elif 0xD0 <= header <= 0xDF:
            order, run = "fgbg", ((read_byte() + 1) if low4 == 0 else low4 * 8)
            set_color = True
        elif 0xE0 <= header <= 0xEF:
            order, run = "dither", (read_byte() + 16) if low4 == 0 else low4
        elif header in {0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xF6, 0xF7, 0xF8}:
            run = read_byte() | (read_byte() << 8)
            order = {0xF0: "background", 0xF1: "foreground", 0xF2: "fgbg", 0xF3: "color-run", 0xF4: "color-image", 0xF6: "foreground", 0xF7: "fgbg", 0xF8: "dither"}[header]
            set_color = header in {0xF6, 0xF7}
        elif header in {0xF9, 0xFA, 0xFD, 0xFE}:
            order = {0xF9: "fixed-mask-1", 0xFA: "fixed-mask-2", 0xFD: "white", 0xFE: "black"}[header]
            run = 8 if header in {0xF9, 0xFA} else 1
        else:
            raise RleDecodeError(f"unknown order 0x{header:02x}")

        if order == "background":
            remaining = run
            if insert_foreground and remaining:
                push(foreground_pixel(first_row))
                remaining -= 1
            for _ in range(remaining):
                push(b"\x00" * bpp if first_row else above())
            insert_foreground = True
            continue
        insert_foreground = False
        if order == "foreground":
            if set_color:
                foreground = read_pixel()
            for _ in range(run):
                push(foreground_pixel(first_row))
        elif order == "dither":
            first = read_pixel()
            second = read_pixel()
            for _ in range(run):
                push(first)
                push(second)
        elif order == "color-run":
            color = read_pixel()
            for _ in range(run):
                push(color)
        elif order == "color-image":
            for _ in range(run):
                push(read_pixel())
        elif order == "fgbg":
            if set_color:
                foreground = read_pixel()
            left = run
            while left > 0:
                mask = read_byte()
                count = min(8, left)
                masked(mask, count, first_row)
                left -= count
        elif order == "fixed-mask-1":
            masked(0x03, run, first_row)
        elif order == "fixed-mask-2":
            masked(0x05, run, first_row)
        elif order == "white":
            push(b"\xff" * bpp)
        elif order == "black":
            push(b"\x00" * bpp)
    if len(output) != capacity:
        raise RleDecodeError(f"stream produced {len(output) // bpp} of {width * height} pixels")
    return bytes(output)


def parse_cache_bin(data: bytes) -> tuple[list[dict[str, Any]], list[str]]:
    if not data.startswith(BIN_MAGIC) or len(data) < 12:
        return [], ["missing RDP8bmp signature"]
    tiles = []
    problems = []
    pos = 12
    while pos + 12 <= len(data):
        key1, key2, width, height = struct.unpack_from("<IIHH", data, pos)
        size = width * height * 4
        if not (0 < width <= TILE and 0 < height <= TILE) or pos + 12 + size > len(data):
            problems.append(f"invalid tile header at offset {pos}: {width}x{height}")
            break
        raw = data[pos + 12:pos + 12 + size]
        rgba = pixels_to_rgba(rows_to_top(raw, width, height, 4, bottom_up=False), 4)
        tiles.append({"index": len(tiles), "key1": key1, "key2": key2, "width": width, "height": height, "compressed": False, "rgba": rgba, "source_offset": pos, "raw_sha256": hashlib.sha256(raw).hexdigest(), "pixel_sha256": hashlib.sha256(canonical_bgra_top_down(raw, width, height, 4, bottom_up=False)).hexdigest()})
        pos += 12 + size
    return tiles, problems


def infer_bmc_depth(data: bytes, name: str) -> int:
    depth = BMC_DEPTH.get(name.lower())
    if depth:
        return depth
    pos = 0
    while pos + 20 <= len(data):
        _key1, _key2, width, height, length, flags = struct.unpack_from("<IIHHII", data, pos)
        if width and height and not flags & 0x08 and length % (width * height) == 0:
            candidate = length // (width * height)
            if candidate in {1, 2, 3, 4}:
                return candidate
        if not width or not height:
            break
        pos += 20 + length
    return 0


def parse_bmc(data: bytes, name: str) -> tuple[list[dict[str, Any]], list[str], int]:
    bpp = infer_bmc_depth(data, name)
    if not bpp:
        return [], ["color depth could not be inferred from filename or first raw tile"], 0
    slot_size = 20 + TILE * TILE * bpp
    tiles = []
    problems = []
    for pos in range(0, len(data) - 19, slot_size):
        key1, key2, width, height, length, flags = struct.unpack_from("<IIHHII", data, pos)
        if not (0 < width <= TILE and 0 < height <= TILE):
            if any(data[pos:pos + 20]):
                problems.append(f"invalid slot header at offset {pos}: {width}x{height}")
            continue
        body = data[pos + 20:pos + 20 + min(length, slot_size - 20)]
        tile = {"index": len(tiles), "key1": key1, "key2": key2, "width": width, "height": height, "compressed": bool(flags & 0x08), "source_offset": pos, "raw_sha256": hashlib.sha256(body).hexdigest(), "raw_body": body}
        if flags & 0x08:
            try:
                decoded = rle_decompress(body, width, height, bpp)
                tile["pixel_sha256"] = hashlib.sha256(canonical_bgra_top_down(decoded, width, height, bpp, bottom_up=True)).hexdigest()
                tile["rgba"] = pixels_to_rgba(rows_to_top(decoded, width, height, bpp, bottom_up=True), bpp)
                tile["compression"] = "interleaved-rle"
            except RleDecodeError as exc:
                tile["rgba"] = b""
                tile["unsupported_reason"] = "interleaved-rle-decode-error"
                tile["decode_error"] = str(exc)
        elif length != width * height * bpp:
            problems.append(f"tile {tile['index']} length {length} does not match {width}x{height}x{bpp}")
            continue
        else:
            tile["pixel_sha256"] = hashlib.sha256(canonical_bgra_top_down(body, width, height, bpp, bottom_up=True)).hexdigest()
            tile["rgba"] = pixels_to_rgba(rows_to_top(body, width, height, bpp, bottom_up=True), bpp)
        tiles.append(tile)
    return tiles, problems, bpp


def cache_files(target: Path) -> list[Path]:
    if target.is_file() and CACHE_NAME.match(target.name):
        return [target]
    if not target.is_dir():
        return []
    return sorted(path for path in target.rglob("*") if path.is_file() and CACHE_NAME.match(path.name))[:100]


def export_cache(path: Path, output_dir: Path) -> dict[str, Any]:
    data = path.read_bytes()
    if path.name.lower().startswith("cache"):
        tiles, problems = parse_cache_bin(data)
        depth_bits = 32
        file_format = "rdp8-cache-bin"
    else:
        tiles, problems, bpp = parse_bmc(data, path.name)
        depth_bits = bpp * 8
        file_format = "legacy-bmc"
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", path.name)
    cache_dir = output_dir / safe
    cache_dir.mkdir(parents=True, exist_ok=True)
    zip_path = cache_dir / f"{safe}_tiles.zip"
    rendered = 0
    compressed_bodies = 0
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as archive:
        for tile in tiles:
            if tile.get("rgba"):
                archive.writestr(f"{safe}_{tile['index']:05d}.png", png_rgba(tile["width"], tile["height"], tile["rgba"]))
                rendered += 1
            elif tile.get("raw_body"):
                archive.writestr(f"{safe}_{tile['index']:05d}.rle.bin", tile["raw_body"])
                compressed_bodies += 1
    collage_path = ""
    renderable = [tile for tile in tiles if tile.get("rgba")]
    if renderable:
        columns = min(16, len(renderable))
        rows = (len(renderable) + columns - 1) // columns
        width = columns * TILE
        height = rows * TILE
        canvas = bytearray(b"\x30\x30\x30\xff" * width * height)
        for index, tile in enumerate(renderable):
            cell_x = index % columns
            cell_y = index // columns
            for row in range(tile["height"]):
                src = row * tile["width"] * 4
                dest = ((cell_y * TILE + row) * width + cell_x * TILE) * 4
                canvas[dest:dest + tile["width"] * 4] = tile["rgba"][src:src + tile["width"] * 4]
        target = cache_dir / f"{safe}_collage.png"
        target.write_bytes(png_rgba(width, height, bytes(canvas)))
        collage_path = str(target)
    manifest_rows = []
    for tile in tiles:
        manifest_rows.append({key: value for key, value in tile.items() if key not in {"rgba", "raw_body"}})
    manifest_path = cache_dir / f"{safe}_tile_manifest.json"
    manifest_path.write_text(json.dumps(manifest_rows, ensure_ascii=False, indent=2), encoding="utf-8")
    return {"file": str(path), "format": file_format, "color_depth_bits": depth_bits, "tile_count": len(tiles), "rendered_tiles": rendered, "compressed_tiles": compressed_bodies, "problems": problems, "zip_path": str(zip_path), "collage_path": collage_path, "manifest_path": str(manifest_path), "sha256": hashlib.sha256(data).hexdigest(), "size_bytes": len(data)}


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")


def run_rdp_cache_scan(case_path: str, evidence_id: int) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    target = Path(evidence["path"]).expanduser().resolve()
    files = cache_files(target)
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "rdp-cache:scan", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=30, message="解析 RDP bitmap cache")
    try:
        rows = []
        for path in files:
            try:
                rows.append({"kind": "rdp_bitmap_cache_file", **export_cache(path, output_dir)})
            except Exception as exc:
                rows.append({"kind": "rdp_bitmap_cache_error", "file": str(path), "error": str(exc)[:400]})
        rows_path = output_dir / "rdp_bitmap_cache_rows.jsonl"
        write_jsonl(rows_path, rows)
        handoff = output_dir / "rdp_bitmap_cache_analyst_handoff.md"
        lines = ["# RDP Bitmap Cache Analyst Handoff", "", "Each cache has a tile ZIP, JSON manifest and collage PNG. Tiles are 64x64 screen fragments in cache order, not reconstructed desktops. Interleaved-RLE tiles that could not be decoded are exported as raw `.rle.bin` for external validation.", ""]
        for row in rows:
            lines.append(f"- `{row.get('file')}`: {row.get('tile_count', 0)} tiles, rendered {row.get('rendered_tiles', 0)}, collage `{row.get('collage_path', '')}`, zip `{row.get('zip_path', '')}`")
        handoff.write_text("\n".join(lines) + "\n", encoding="utf-8")
        summary = {"files": len(files), "rows": len(rows), "tiles": sum(int(row.get("tile_count") or 0) for row in rows), "rendered_tiles": sum(int(row.get("rendered_tiles") or 0) for row in rows)}
        cur = conn.execute(
            """INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (case_id, evidence_id, job_id, "rdp_bitmap_cache", "rdp-bitmap-cache", "RDP Bitmap Cache", len(rows), str(rows_path), utc_now(), json.dumps(summary, ensure_ascii=False)),
        )
        conn.commit()
        final = {"artifact_id": int(cur.lastrowid), "row_count": len(rows), "output_dir": str(output_dir), "handoff_path": str(handoff), **summary}
        update_job(conn, job_id, status="completed", progress=100, message=f"完成，{len(files)} 个 RDP 缓存", result=final)
        return {"job_id": job_id, "status": "completed", **final}
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="RDP bitmap cache 分析失败", error=str(exc)[-4000:])
        return {"job_id": job_id, "status": "failed", "error": str(exc)[-4000:]}
