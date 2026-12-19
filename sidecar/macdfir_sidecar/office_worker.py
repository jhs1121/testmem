from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path
from xml.etree import ElementTree

OFFICE_EXTENSIONS = {".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".wps", ".et", ".dps", ".doc", ".xls", ".ppt", ".odt", ".ods", ".odp"}
PRINTABLE = set(range(32, 127)) | {9}


def local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def xml_texts(xml_bytes: bytes) -> list[str]:
    try:
        root = ElementTree.fromstring(xml_bytes)
    except Exception:
        return []
    return [node.text or "" for node in root.iter() if local_name(node.tag) in {"t", "text", "p", "span", "h"} and node.text]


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
        suffix = path.suffix.lower()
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
            if lowered == "content.xml" and suffix in {".odt", ".ods", ".odp"}:
                texts = xml_texts(data)
                if texts:
                    rows.append({"kind": "odf_content_text", "file": str(path), "part": name, "text": "\n".join(texts)[:20000], "text_count": len(texts)})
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


def printable_score(data: bytes) -> float:
    if not data:
        return 0.0
    return sum(byte in PRINTABLE or byte in {10, 13} for byte in data) / len(data)


def xor_bruteforce_candidates(data: bytes, source: str, limit: int = 8) -> list[dict]:
    rows = []
    for key in range(1, 256):
        decoded = bytes(byte ^ key for byte in data)
        score = printable_score(decoded)
        text = decoded.decode("utf-8", "replace")
        flags = re.findall(r"[A-Za-z][A-Za-z0-9_-]{1,30}\{[\x20-\x7e]{3,200}\}", text)
        if score >= 0.92 or flags:
            letters = [char for char in text if char.isalpha()]
            lowercase_ratio = sum(char.islower() for char in letters) / max(1, len(letters))
            readability = score + lowercase_ratio * 0.5 + (2.0 if flags else 0.0)
            rows.append({"kind": "vba_xor_candidate", "source": source, "xor_key": key, "xor_key_hex": hex(key), "printable_ratio": round(score, 4), "lowercase_ratio": round(lowercase_ratio, 4), "readability_score": round(readability, 4), "decoded_preview": text[:1000], "flags": flags})
    rows.sort(key=lambda row: (bool(row.get("flags")), float(row.get("readability_score", 0))), reverse=True)
    return rows[:limit]


def text_printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    return sum(character.isprintable() or character in "\t\r\n" for character in text) / len(text)


def decoded_text_candidate(data: bytes) -> tuple[str, str, float]:
    candidates = [("utf-8", data.decode("utf-8", "replace"))]
    if len(data) >= 4:
        candidates.append(("utf-16le", data.decode("utf-16le", "replace")))
        candidates.append(("utf-16be", data.decode("utf-16be", "replace")))
    best_encoding, best_text, best_score = "utf-8", candidates[0][1], 0.0
    for encoding, text in candidates:
        replacement_penalty = text.count("\ufffd") / max(1, len(text))
        control_penalty = sum((ord(character) < 32 and character not in "\t\r\n") for character in text) / max(1, len(text))
        score = text_printable_ratio(text) - replacement_penalty - control_penalty * 2
        if score > best_score:
            best_encoding, best_text, best_score = encoding, text, score
    return best_encoding, best_text, max(0.0, best_score)


def analyze_vba_code(code: str, module: str, source_file: str) -> list[dict]:
    rows = []
    assignments: dict[str, str] = {}
    for match in re.finditer(r"(?im)^\s*([A-Za-z_]\w*)\s*=\s*\"([^\"]*)\"\s*(?:'.*)?$", code):
        assignments[match.group(1)] = match.group(2)
    for match in re.finditer(r"(?im)^\s*([A-Za-z_]\w*)\s*=\s*((?:[A-Za-z_]\w*\s*&\s*)+[A-Za-z_]\w*)\s*(?:'.*)?$", code):
        target, expression = match.groups()
        parts = [part.strip() for part in expression.split("&")]
        if parts and all(part in assignments for part in parts):
            joined = "".join(assignments[part] for part in parts)
            rows.append({"kind": "vba_joined_string", "file": source_file, "module": module, "variable": target, "parts": parts, "length": len(joined), "value": joined[:1000]})
            import base64
            compact = re.sub(r"\s+", "", joined)
            if len(compact) >= 8 and len(compact) % 4 == 0 and re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", compact):
                try:
                    decoded = base64.b64decode(compact, validate=True)
                    encoding, preview, score = decoded_text_candidate(decoded)
                    rows.append({"kind": "vba_base64_decode", "file": source_file, "module": module, "variable": target, "decoded_hex": decoded.hex()[:1000], "decoded_preview": preview[:1000], "decoded_encoding": encoding, "printable_ratio": round(score, 4), "flags": re.findall(r"[A-Za-z][A-Za-z0-9_-]{1,30}\{[ -~]{3,200}\}", preview)})
                    rows.extend(xor_bruteforce_candidates(decoded, f"{source_file}:{module}:{target}"))
                except Exception:
                    pass
    import base64
    seen_literal_decodes = set()
    for quoted_match in re.finditer(r'"([^"]{0,1200})"', code):
        quoted_literal = quoted_match.group(1)
        if len(quoted_literal) < 20:
            continue
        for literal_match in re.finditer(r"[A-Za-z0-9+/=_-]{20,1000}", quoted_literal):
            literal = literal_match.group(0)
            compact = re.sub(r"\s+", "", literal)
            padded = compact + "=" * ((4 - len(compact) % 4) % 4)
            if len(compact) < 20 or not re.fullmatch(r"[A-Za-z0-9+/=_-]+", padded):
                continue
            try:
                decoded = base64.b64decode(padded.replace("-", "+").replace("_", "/"), validate=False)
            except Exception:
                continue
            encoding, preview, score = decoded_text_candidate(decoded)
            flags = re.findall(r"[A-Za-z][A-Za-z0-9_-]{1,30}\{[\x20-\x7e]{3,200}\}", preview)
            if score < 0.72 and not flags:
                continue
            key = (compact, decoded[:80])
            if key in seen_literal_decodes:
                continue
            seen_literal_decodes.add(key)
            rows.append({"kind": "vba_literal_base64_decode", "file": source_file, "module": module, "literal_preview": literal[:160], "decoded_hex": decoded.hex()[:1000], "decoded_preview": preview[:1000], "decoded_encoding": encoding, "printable_ratio": round(score, 4), "flags": flags, "manual_next_step": "Treat decoded macro literals as hypotheses: VBA stomping/decoy source can intentionally disagree with hidden P-code, so corroborate with pcodedmp output and document behavior before using them as answers."})

    arrays: dict[str, list[int]] = {}
    # Numeric arrays are a common macro payload encoding. Preserve both raw values and
    # simple +/- transforms used by the surrounding macro loop.
    indexed_arrays: dict[str, dict[int, int]] = {}
    for match in re.finditer(r"(?im)^\s*([A-Za-z_]\w*)\((\d+)\)\s*=\s*(\d+)\s*(?:'.*)?$", code):
        indexed_arrays.setdefault(match.group(1), {})[int(match.group(2))] = int(match.group(3))
    for name, values in indexed_arrays.items():
        if len(values) < 8:
            continue
        ordered = [values[index] for index in sorted(values)]
        arrays[name] = ordered
        rows.append({"kind": "vba_numeric_array", "file": source_file, "module": module, "variable": name, "entries": len(ordered), "values": ordered[:1000]})
        for delta_match in re.finditer(rf"(?im){re.escape(name)}\((\w+)\)\s*=\s*{re.escape(name)}\(\1\)\s*([+-])\s*(\d+)", code):
            sign, amount = delta_match.groups()[1:]
            delta = int(amount) if sign == "+" else -int(amount)
            transformed = bytes((value + delta) & 0xFF for value in ordered)
            rows.append({"kind": "vba_numeric_array_transform", "file": source_file, "module": module, "variable": name, "transform": f"{'+' if delta >= 0 else '-'}{abs(delta)}", "decoded_preview": transformed.decode("latin-1", "replace")[:1000], "printable_ratio": round(printable_score(transformed), 4)})
            rows.extend(xor_bruteforce_candidates(transformed, f"{source_file}:{module}:{name}{delta:+d}"))
    for match in re.finditer(r"(?im)([A-Za-z_]\w*)\s*=\s*Array\(([^)]{10,20000})\)", code):
        name, body = match.groups()
        try:
            values = [int(item.strip()) for item in body.split(",") if item.strip().isdigit()]
        except Exception:
            continue
        if len(values) >= 8:
            arrays[name] = values
            data = bytes(value & 0xFF for value in values)
            rows.append({"kind": "vba_numeric_array", "file": source_file, "module": module, "variable": name, "entries": len(values), "values": values[:1000]})
            rows.extend(xor_bruteforce_candidates(data, f"{source_file}:{module}:{name}"))
    # Emulate the common two-stage Array-XOR pattern used by macro challenges:
    # first array XOR a numeric key, second array XOR the resulting plaintext.
    scalar_assignments = {match.group(1): int(match.group(2)) for match in re.finditer(r"(?im)([A-Za-z_]\w*)\s*=\s*(\d+)(?!\d)", code)}
    first_match = re.search(r"Chr\((\w+)\(i\)\s+Xor\s+Asc\(Mid\(Chr\((\w+)\)", code, re.I)
    if first_match:
        first_name, key_name = first_match.groups()
        if first_name in arrays and key_name in scalar_assignments:
            key = scalar_assignments[key_name] & 0xFF
            stage_one = bytes((value & 0xFF) ^ key for value in arrays[first_name])
            rows.append({"kind": "vba_array_xor_stage", "file": source_file, "module": module, "stage": 1, "input_variable": first_name, "key_variable": key_name, "key_hex": hex(key), "decoded_preview": stage_one.decode("utf-8", "replace")[:1000], "printable_ratio": round(printable_score(stage_one), 4), "flags": re.findall(r"[A-Za-z][A-Za-z0-9_-]{1,30}\{[\x20-\x7e]{3,200}\}", stage_one.decode("utf-8", "replace"))})
            second_match = None
            for candidate in re.finditer(r"Chr\((\w+)\(i\)\s+Xor\s+Asc\(Mid\((\w+)", code, re.I):
                if candidate.group(2).lower() != "chr":
                    second_match = candidate
                    break
            if second_match:
                second_name, key_text_name = second_match.groups()
                if second_name in arrays and key_text_name.lower() in {"v9", "key", "keytext", "stageone"} or second_name in arrays:
                    stage_two = bytes((value & 0xFF) ^ stage_one[index % len(stage_one)] for index, value in enumerate(arrays.get(second_name, []))) if stage_one else b""
                    if stage_two:
                        text = stage_two.decode("utf-8", "replace")
                        rows.append({"kind": "vba_array_xor_stage", "file": source_file, "module": module, "stage": 2, "input_variable": second_name, "key_variable": key_text_name, "decoded_preview": text[:1000], "printable_ratio": round(printable_score(stage_two), 4), "flags": re.findall(r"[A-Za-z][A-Za-z0-9_-]{1,30}\{[\x20-\x7e]{3,200}\}", text)})
    return rows


def analyze_vba_pcode(path: Path, output_dir: Path | None = None) -> list[dict]:
    executable = shutil.which("pcodedmp") or str(Path(sys.executable).with_name("pcodedmp"))
    if not executable or not Path(executable).exists():
        return []
    try:
        completed = subprocess.run([executable, str(path)], capture_output=True, timeout=60)
    except Exception as exc:
        return [{"kind": "vba_pcode_error", "file": str(path), "error": str(exc)[:300]}]
    if completed.returncode != 0 or not completed.stdout:
        return []
    text = completed.stdout.decode("utf-8", "replace")
    rows = []
    export_path = ""
    if output_dir:
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", path.name)[:100]
        export_path = str(output_dir / f"vba_pcode_{safe}.txt")
        try:
            Path(export_path).write_text(text, encoding="utf-8", errors="replace")
        except Exception:
            export_path = ""
    literal_strings = []
    for match in re.finditer(r'LitStr\s+0x[0-9A-Fa-f]+\s+"([^"]*)"', text):
        value = match.group(1)
        if value not in literal_strings:
            literal_strings.append(value)
    identifier_section = re.search(r"Identifiers:\n\n(.*?)(?:\n\n|\n_VBA_PROJECT)", text, re.S)
    identifiers = []
    if identifier_section:
        for line in identifier_section.group(1).splitlines():
            match = re.match(r"\s*[0-9A-Fa-f]{4}:\s*(\S+)", line)
            if match:
                identifiers.append(match.group(1))
    row = {"kind": "vba_pcode_disassembly", "file": str(path), "bytes": len(completed.stdout), "sha256": hashlib.sha256(completed.stdout).hexdigest(), "export_path": export_path, "literal_strings": literal_strings[:80], "identifiers": identifiers[:120], "line_count": len(text.splitlines()), "manual_next_step": "Inspect the exported pcodedmp disassembly when oletools reports VBA stomping. Hidden P-code can be the real behavior even when visible VBA source is a decoy; trace LitStr assignments, XOR loops and calls line by line before trusting either version."}
    rows.append(row)
    return rows


def analyze_vba(path: Path, output_dir: Path | None = None) -> list[dict]:
    try:
        from oletools.olevba import VBA_Parser
    except Exception as exc:
        return [{"kind": "vba_error", "file": str(path), "error": f"oletools unavailable: {exc}"}]
    rows = []
    try:
        parser = VBA_Parser(str(path))
    except Exception as exc:
        return [{"kind": "vba_error", "file": str(path), "error": str(exc)}]
    try:
        has_macros = bool(parser.detect_vba_macros())
        rows.append({"kind": "vba_summary", "file": str(path), "has_macros": has_macros})
        if not has_macros:
            return rows
        try:
            for category, keyword, description in parser.analyze_macros():
                rows.append({"kind": "vba_keyword", "file": str(path), "category": category, "keyword": keyword, "description": description})
        except Exception as exc:
            rows.append({"kind": "vba_analysis_error", "file": str(path), "error": str(exc)})
        for container, module, filename, code in parser.extract_macros():
            code = code or ""
            rows.append({"kind": "vba_module", "file": str(path), "container": container, "module": module, "filename": filename, "code_length": len(code), "code_preview": code[:4000]})
            rows.extend(analyze_vba_code(code, module or filename or "", str(path)))
        rows.extend(analyze_vba_pcode(path, output_dir))
    finally:
        try:
            parser.close()
        except Exception:
            pass
    return rows



def read_password_file(path_text: str, limit: int = 1000) -> list[str]:
    if not path_text:
        return []
    output: list[str] = []
    seen = set()
    try:
        for raw in Path(path_text).read_text(encoding="utf-8", errors="replace").splitlines():
            value = raw.strip("\r\n")
            if value and len(value) <= 256 and value not in seen:
                seen.add(value)
                output.append(value)
            if len(output) >= limit:
                break
    except OSError:
        pass
    return output


def decrypt_encrypted_office(path: Path, output_dir: Path, passwords: list[str], max_bytes: int = 256 * 1024 * 1024) -> tuple[list[dict], Path | None]:
    rows: list[dict] = []
    try:
        import io
        import msoffcrypto
    except Exception as exc:
        return [{"kind": "office_encrypted_error", "file": str(path), "error": f"msoffcrypto unavailable: {exc}"}], None
    try:
        with open(path, "rb") as handle:
            office = msoffcrypto.OfficeFile(handle)
            encrypted = bool(office.is_encrypted())
    except Exception as exc:
        return [{"kind": "office_encrypted_error", "file": str(path), "error": str(exc)}], None
    if not encrypted:
        return rows, None
    rows.append({"kind": "office_encrypted", "file": str(path), "container": "ole_cfb_encrypted_package", "password_candidates": len(passwords), "file_size": path.stat().st_size})
    for index, password in enumerate(passwords):
        try:
            decrypted = io.BytesIO()
            with open(path, "rb") as handle:
                office = msoffcrypto.OfficeFile(handle)
                office.load_key(password=password, verify_password=True)
                office.decrypt(decrypted)
            data = decrypted.getvalue()
            if len(data) > max_bytes:
                raise ValueError("decrypted office file exceeds safety limit")
            safe = re.sub(r"[^A-Za-z0-9_.\-\u4e00-\u9fff]+", "_", path.name)[:100]
            decrypted_dir = output_dir / "decrypted_office"
            decrypted_dir.mkdir(parents=True, exist_ok=True)
            decrypted_path = decrypted_dir / f"{safe}.decrypted{path.suffix.lower()}"
            decrypted_path.write_bytes(data)
            rows.append({
                "kind": "office_decrypted",
                "file": str(path),
                "password_candidate_index": index,
                "decrypted_path": str(decrypted_path),
                "decrypted_sha256": __import__("hashlib").sha256(data).hexdigest(),
                "decrypted_size": len(data),
                "manual_next_step": "The decrypted OOXML/OLE payload was exported and recursively analyzed. Password plaintext is not stored in the row; password_candidate_index only refers to the candidate file order.",
            })
            return rows, decrypted_path
        except Exception as exc:
            if index == len(passwords) - 1:
                rows.append({"kind": "office_decrypt_failed", "file": str(path), "password_candidates": len(passwords), "last_error": str(exc)[:300], "manual_next_step": "Encrypted Office evidence is preserved. Recover the password using office2john/hashcat or correlate credentials from other evidence, then rerun Office scan with the recovered candidate in the password file."})
    if not any(row.get("kind") == "office_decrypt_failed" for row in rows):
        rows.append({"kind": "office_decrypt_failed", "file": str(path), "password_candidates": len(passwords), "manual_next_step": "No supplied password decrypted the file; use office2john/hashcat or credentials recovered from mobile/browser artifacts."})
    return rows, None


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
    parser.add_argument("--password-file", default="")
    args = parser.parse_args()
    target = Path(args.target)
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    rows = []
    passwords = read_password_file(args.password_file)
    files = office_files(target)[:args.max_files]
    for path in files:
        try:
            if zipfile.is_zipfile(path):
                rows.extend(analyze_ooxml(path))
                rows.extend(analyze_vba(path, output_dir))
            elif path.read_bytes()[:8] == bytes.fromhex("d0cf11e0a1b11ae1"):
                decrypt_rows, decrypted_path = decrypt_encrypted_office(path, output_dir, passwords)
                rows.extend(decrypt_rows)
                analysis_path = decrypted_path or path
                if decrypted_path and zipfile.is_zipfile(decrypted_path):
                    rows.extend(analyze_ooxml(decrypted_path))
                    rows.extend(analyze_vba(decrypted_path, output_dir))
                else:
                    rows.extend(analyze_ole(analysis_path, output_dir))
                    rows.extend(analyze_vba(analysis_path, output_dir))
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
