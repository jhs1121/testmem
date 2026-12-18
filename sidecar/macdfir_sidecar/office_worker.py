from __future__ import annotations

import argparse
import json
import os
import re
import zipfile
from pathlib import Path
from xml.etree import ElementTree

OFFICE_EXTENSIONS = {".docx", ".xlsx", ".pptx", ".wps", ".et", ".dps", ".doc", ".xls", ".ppt"}
PRINTABLE = set(range(32, 127)) | {9}


def local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def xml_texts(xml_bytes: bytes) -> list[str]:
    try:
        root = ElementTree.fromstring(xml_bytes)
    except Exception:
        return []
    return [node.text or "" for node in root.iter() if local_name(node.tag) in {"t", "text"} and node.text]


def metadata_rows(xml_bytes: bytes, source: str, source_file: str) -> list[dict]:
    rows = []
    try:
        root = ElementTree.fromstring(xml_bytes)
    except Exception:
        return rows
    for node in root.iter():
        if node.text and node.text.strip():
            rows.append({"kind": "office_metadata", "file": source_file, "part": source, "property": local_name(node.tag), "value": node.text.strip()})
    return rows


def analyze_ooxml(path: Path) -> list[dict]:
    rows = []
    try:
        archive = zipfile.ZipFile(path)
    except Exception as exc:
        return [{"kind": "office_error", "file": str(path), "error": str(exc)}]
    with archive:
        names = archive.namelist()
        rows.append({"kind": "office_container", "file": str(path), "container": "ooxml_zip", "parts": len(names), "media_count": sum(name.startswith(("word/media/", "xl/media/", "ppt/media/")) for name in names), "embedded_count": sum("embeddings/" in name for name in names), "has_vba_project": any(name.lower().endswith("vbaproject.bin") for name in names)})
        for part in ["docProps/core.xml", "docProps/app.xml", "docProps/custom.xml"]:
            try:
                rows.extend(metadata_rows(archive.read(part), part, str(path)))
            except KeyError:
                pass
        for name in names:
            lowered = name.lower()
            try:
                data = archive.read(name)
            except Exception:
                continue
            if lowered == "xl/workbook.xml":
                try:
                    root = ElementTree.fromstring(data)
                    for sheet in root.iter():
                        if local_name(sheet.tag) == "sheet":
                            state = sheet.attrib.get("state", "visible")
                            if state != "visible":
                                rows.append({"kind": "hidden_sheet", "file": str(path), "part": name, "sheet_name": sheet.attrib.get("name", ""), "state": state, "sheet_id": sheet.attrib.get("sheetId", ""), "relationship_id": sheet.attrib.get("{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id", "")})
                except Exception:
                    pass
            if lowered.startswith("xl/worksheets/") and lowered.endswith(".xml"):
                try:
                    root = ElementTree.fromstring(data)
                    hidden_rows = 0
                    hidden_cols = []
                    outline_rows = 0
                    for node in root.iter():
                        tag = local_name(node.tag)
                        if tag == "row" and node.attrib.get("hidden") in {"1", "true"}:
                            hidden_rows += 1
                            values = [child.text or "" for child in node.iter() if local_name(child.tag) in {"v", "t"} and child.text]
                            rows.append({"kind": "hidden_row", "file": str(path), "part": name, "row": node.attrib.get("r", ""), "values": values[:30]})
                        elif tag == "row" and node.attrib.get("outlineLevel"):
                            outline_rows += 1
                        elif tag == "col" and node.attrib.get("hidden") in {"1", "true"}:
                            hidden_cols.append({"min": node.attrib.get("min", ""), "max": node.attrib.get("max", "")})
                    if hidden_rows or hidden_cols or outline_rows:
                        rows.append({"kind": "spreadsheet_visibility_summary", "file": str(path), "part": name, "hidden_rows": hidden_rows, "hidden_columns": hidden_cols, "outline_rows": outline_rows})
                except Exception:
                    pass
            if lowered.endswith("comments.xml") or "comments" in lowered and lowered.endswith(".xml"):
                texts = xml_texts(data)
                if texts:
                    rows.append({"kind": "office_comments", "file": str(path), "part": name, "text": "\n".join(texts)[:8000], "text_count": len(texts)})
            if lowered.endswith("document.xml"):
                text = data.decode("utf-8", "replace")
                hidden_texts = []
                for match in re.finditer(r"<w:r\b(?:(?!</w:r>).)*?<w:vanish[^>]*/?>(?:(?!</w:r>).)*?<w:t[^>]*>(.*?)</w:t>(?:(?!</w:r>).)*</w:r>", text, re.S):
                    hidden_texts.append(re.sub(r"<[^>]+>", "", match.group(1)))
                if hidden_texts:
                    rows.append({"kind": "hidden_text", "file": str(path), "part": name, "text": "".join(hidden_texts)[:8000], "segments": len(hidden_texts)})
                revisions = []
                for tag in ["ins", "del"]:
                    for match in re.finditer(rf"<w:{tag}\b.*?</w:{tag}>", text, re.S):
                        plain = "".join(re.findall(r"<w:t[^>]*>(.*?)</w:t>", match.group(0), re.S))
                        if plain:
                            revisions.append({"type": tag, "text": plain[:1000]})
                if revisions:
                    rows.append({"kind": "tracked_revisions", "file": str(path), "part": name, "revisions": revisions[:200], "count": len(revisions)})
            if lowered.endswith(".rels"):
                text = data.decode("utf-8", "replace")
                external = re.findall(r'Target="([^"]+)"[^>]*TargetMode="External"', text)
                if external:
                    rows.append({"kind": "external_links", "file": str(path), "part": name, "targets": external[:200]})
        interesting = [name for name in names if "customxml" in name.lower() or "embeddings" in name.lower() or name.lower().endswith("vbaproject.bin")]
        if interesting:
            rows.append({"kind": "embedded_objects", "file": str(path), "parts": interesting[:300]})
    return rows


def ascii_strings(data: bytes, minimum: int = 4) -> list[str]:
    output = []
    current = bytearray()
    for byte in data:
        if byte in PRINTABLE:
            current.append(byte)
        else:
            if len(current) >= minimum:
                output.append(bytes(current).decode("ascii", "replace"))
            current.clear()
    if len(current) >= minimum:
        output.append(bytes(current).decode("ascii", "replace"))
    return output


def utf16_strings(data: bytes, minimum: int = 4) -> list[str]:
    output = []
    current = []
    for index in range(0, len(data) - 1, 2):
        value = data[index] | (data[index + 1] << 8)
        if value in PRINTABLE or 0x4E00 <= value <= 0x9FFF:
            current.append(chr(value))
        else:
            if len(current) >= minimum:
                output.append("".join(current))
            current = []
    if len(current) >= minimum:
        output.append("".join(current))
    return output


def decode_wps_coordinate(value: int) -> tuple[int, int] | None:
    encoded_x, encoded_y = divmod(value, 1000)
    x = (encoded_x ^ 85) - 100
    y = (encoded_y ^ 85) - 100
    if -20 <= x <= 600 and -20 <= y <= 600:
        return x, y
    return None


def render_points(points: list[tuple[int, int]], output_path: Path) -> dict:
    if len(points) < 10:
        return {}
    try:
        from PIL import Image, ImageDraw
    except Exception:
        return {"decode_error": "Pillow unavailable"}
    min_x = min(x for x, _ in points)
    min_y = min(y for _, y in points)
    width = max(x for x, _ in points) - min_x + 3
    height = max(y for _, y in points) - min_y + 3
    if width > 1200 or height > 1200:
        return {"decode_error": f"implausible point canvas {width}x{height}"}
    scale = 5
    image = Image.new("RGB", (max(1, width * scale), max(1, height * scale)), "white")
    draw = ImageDraw.Draw(image)
    for x, y in points:
        px = (x - min_x + 1) * scale
        py = (y - min_y + 1) * scale
        draw.rectangle((px, py, px + scale - 1, py + scale - 1), fill="black")
    image.save(output_path)
    row = {"rendered_image": str(output_path), "points": len(points), "width": width, "height": height, "coordinate_formula": "x=((value//1000)^85)-100; y=((value%1000)^85)-100"}
    try:
        from rapidocr_onnxruntime import RapidOCR
        ocr = RapidOCR()
        result, _ = ocr(str(output_path))
        texts = [str(item[1]) for item in result or [] if len(item) >= 2]
        if texts:
            row["ocr_text"] = texts
            row["ocr_text_joined"] = "\n".join(texts)
    except Exception as exc:
        row["ocr_error"] = str(exc)[:200]
    return row


def analyze_ole(path: Path, output_dir: Path) -> list[dict]:
    rows = []
    try:
        import olefile
    except Exception as exc:
        return [{"kind": "office_error", "file": str(path), "error": f"olefile unavailable: {exc}"}]
    try:
        ole = olefile.OleFileIO(str(path))
    except Exception as exc:
        return [{"kind": "office_error", "file": str(path), "error": str(exc)}]
    with ole:
        streams = ole.listdir(streams=True, storages=False)
        rows.append({"kind": "office_container", "file": str(path), "container": "ole_cfb", "streams": len(streams), "stream_names": ["/".join(item) for item in streams[:200]]})
        all_text = []
        all_data = b""
        for stream in streams:
            stream_name = "/".join(stream)
            try:
                data = ole.openstream(stream).read()
            except Exception:
                continue
            rows.append({"kind": "ole_stream", "file": str(path), "stream": stream_name, "size": len(data), "sha256_prefix": __import__("hashlib").sha256(data).hexdigest()[:16]})
            if len(data) <= 32 * 1024 * 1024:
                all_data += data + b"\x00" * 8
                strings = ascii_strings(data) + utf16_strings(data)
                for text in strings:
                    lowered = text.lower()
                    if any(token in lowered for token in ["alternativetext", "password", "passwd", "mima", "baoxiang", "保险", "密码", "hidden", "flag{"]):
                        rows.append({"kind": "ole_interesting_string", "file": str(path), "stream": stream_name, "text": text[:2000]})
                    all_text.append(text)
        combined = "\n".join(all_text)
        # Extract decimal coordinate encodings both from string text and raw binary text windows.
        numeric_tokens = [int(item) for item in re.findall(r"(?<!\d)(\d{4,9})(?!\d)", combined)]
        points = []
        for value in numeric_tokens[:200000]:
            decoded = decode_wps_coordinate(value)
            if decoded:
                points.append(decoded)
        if len(points) >= 10:
            safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", path.name)[:80]
            decoded_row = render_points(points, output_dir / f"wps_shape_points_{safe}.png")
            if decoded_row:
                decoded_row.update({"kind": "wps_shape_pointcloud_decode", "file": str(path), "numeric_tokens": len(numeric_tokens)})
                rows.append(decoded_row)
        rows.append({"kind": "ole_text_summary", "file": str(path), "ascii_utf16_strings": len(all_text), "numeric_tokens": len(numeric_tokens), "plausible_wps_points": len(points)})
    return rows


def office_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target] if target.suffix.lower() in OFFICE_EXTENSIONS else []
    return sorted(path for path in target.rglob("*") if path.is_file() and path.suffix.lower() in OFFICE_EXTENSIONS)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("target")
    parser.add_argument("rows_output")
    parser.add_argument("output_dir")
    parser.add_argument("--max-files", type=int, default=1000)
    args = parser.parse_args()
    target = Path(args.target)
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    rows = []
    files = office_files(target)[:args.max_files]
    for path in files:
        try:
            if zipfile.is_zipfile(path):
                rows.extend(analyze_ooxml(path))
            elif path.read_bytes()[:8] == bytes.fromhex("d0cf11e0a1b11ae1"):
                rows.extend(analyze_ole(path, output_dir))
            else:
                rows.append({"kind": "office_error", "file": str(path), "error": "not OOXML ZIP or OLE CFB"})
        except Exception as exc:
            rows.append({"kind": "office_error", "file": str(path), "error": str(exc)})
    with open(args.rows_output, "w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    print(json.dumps({"ok": True, "files": len(files), "rows": len(rows)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
