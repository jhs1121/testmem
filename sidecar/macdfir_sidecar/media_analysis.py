from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from .db import connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job
from .toolchain import tool_python

RUNNER_TEMPLATE = r'''
import glob
import json
import os
import string
import subprocess
import traceback

target_path = __TARGET_PATH__
rows_output = __ROWS_OUTPUT__
output_dir = __OUTPUT_DIR__
mode = __MODE__
max_files = int(__MAX_FILES__)

result = {"ok": False, "error": "", "files": 0, "rows": 0}
try:
    from PIL import Image
    rows = []
    seen = 0
    printable = set(bytes(string.printable, "ascii"))

    def image_paths():
        if os.path.isfile(target_path):
            if target_path.lower().endswith((".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tif", ".tiff", ".webp")):
                yield target_path
            return
        paths = []
        for root, _, files in os.walk(target_path):
            for name in files:
                if name.lower().endswith((".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tif", ".tiff", ".webp")):
                    paths.append(os.path.join(root, name))
        try:
            paths.sort(key=lambda value: os.path.getsize(value), reverse=True)
        except OSError:
            paths.sort(reverse=True)
        for path in paths:
            yield path

    def add_exif(path, image):
        exif = image.getexif()
        row = {"file": path, "format": image.format, "width": image.width, "height": image.height, "mode": image.mode}
        for tag_id, value in exif.items():
            try:
                row[f"exif_{tag_id}"] = value if isinstance(value, (str, int, float)) else repr(value)
            except Exception:
                pass
        gps = exif.get_ifd(0x8825) if hasattr(exif, "get_ifd") else {}
        if gps:
            row["gps_raw"] = {str(k): repr(v) for k, v in gps.items()}
        rows.append(row)

    def ffprobe_info(path):
        try:
            completed = subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration,size,bit_rate:stream=index,codec_type,codec_name,width,height,sample_rate,channels", "-of", "json", path], capture_output=True, text=True, timeout=20)
            return json.loads(completed.stdout or "{}") if completed.returncode == 0 else {}
        except Exception:
            return {}

    def decode_pcm(path, seconds=60, rate=22050):
        command = ["ffmpeg", "-v", "error", "-t", str(seconds), "-i", path, "-vn", "-ac", "1", "-ar", str(rate), "-f", "s16le", "-"]
        completed = subprocess.run(command, capture_output=True, timeout=45)
        return completed.stdout if completed.returncode == 0 else b""

    def tone_nibble_candidates(samples, rate):
        import base64
        import numpy as np
        candidates = []
        if len(samples) < int(rate * 0.5):
            return candidates
        analysis_rate = rate
        frame = max(64, int(analysis_rate * 0.01))
        window = np.hanning(frame)
        best_rows = []
        for symbol_ms in range(35, 101, 5):
            symbol_len = analysis_rate * symbol_ms / 1000.0
            count = int(len(samples) // symbol_len)
            if count < 8 or count > 2000:
                continue
            nibbles = []
            valid = 0
            for symbol_index in range(count):
                center = int((symbol_index + 0.5) * symbol_len)
                start = max(0, center - frame // 2)
                segment = samples[start:start + frame]
                if len(segment) < frame:
                    break
                spectrum = np.abs(np.fft.rfft(segment * window))
                frequency = float(np.argmax(spectrum)) * analysis_rate / frame
                nibble = int(round((frequency - 400.0) / 100.0))
                if 0 <= nibble <= 15 and 350 <= frequency <= 2050:
                    nibbles.append(nibble)
                    valid += 1
                else:
                    nibbles.append(-1)
            if valid / max(1, len(nibbles)) < 0.85:
                continue
            for offset in [0, 1]:
                output = []
                for index in range(offset, len(nibbles) - 1, 2):
                    if nibbles[index] >= 0 and nibbles[index + 1] >= 0:
                        output.append((nibbles[index] << 4) | nibbles[index + 1])
                data = bytes(output)
                if len(data) < 4:
                    continue
                printable_ratio_value = sum(byte in printable for byte in data) / len(data)
                base32_ratio = sum(chr(byte) in "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567=" for byte in data) / len(data)
                decoded = recursive_text_candidates(data)
                score = printable_ratio_value + base32_ratio + (2 if decoded else 0)
                best_rows.append((score, symbol_ms, offset, data, decoded))
        best_rows.sort(key=lambda item: item[0], reverse=True)
        seen = set()
        for score, symbol_ms, offset, data, decoded in best_rows[:4]:
            text = data.decode("utf-8", "replace")
            key = (symbol_ms, text[:120])
            if key in seen:
                continue
            seen.add(key)
            candidates.append({"symbol_ms": symbol_ms, "offset": offset, "text": text[:2000], "decoded": decoded[:8]})
        return candidates

    def audio_features(path):
        import numpy as np
        pcm = decode_pcm(path)
        row = {"file": path, "media_kind": "audio", **ffprobe_info(path)}
        if len(pcm) < 2048:
            row["error"] = row.get("error") or "无法解码足够音频样本"
            return row
        samples = np.frombuffer(pcm, dtype=np.int16).astype(np.float32) / 32768.0
        row["decoded_samples"] = int(len(samples))
        row["rms_energy"] = round(float(np.sqrt(np.mean(samples * samples))), 8)
        row["peak_amplitude"] = round(float(np.max(np.abs(samples))), 8)
        frame = 1024
        hop = 512
        usable = (len(samples) - frame) // hop * hop + frame
        if usable > frame:
            frames = np.lib.stride_tricks.sliding_window_view(samples[:usable], frame)[::hop]
            spectrum = np.abs(np.fft.rfft(frames * np.hanning(frame), axis=1))
            power = np.log10(spectrum + 1e-8)
            power = (power - power.min()) / max(1e-8, float(power.max() - power.min()))
            power = np.flipud((power.T * 255).astype(np.uint8))
            spec_path = os.path.join(output_dir, f"spectrogram_{os.path.basename(path)}.png".replace("/", "_"))
            Image.fromarray(power, "L").resize((min(1600, power.shape[1] * 2), 513)).save(spec_path)
            row["spectrogram_path"] = spec_path
            bands = np.array_split(np.mean(spectrum, axis=0), 32)
            band_means = np.array([float(np.mean(part)) for part in bands])
            band_hash = ''.join('1' if value >= float(np.mean(band_means)) else '0' for value in band_means)
            row["audio_band_hash"] = band_hash
        tone_rows = tone_nibble_candidates(samples, 22050)
        if tone_rows:
            row["tone_nibble_candidates"] = tone_rows
        try:
            sstv_rows = decode_sstv_images(path)
            if sstv_rows:
                row["sstv_images"] = sstv_rows
        except Exception as exc:
            row["sstv_error"] = str(exc)[:300]
        try:
            bitplane_rows = analyze_audio_bitplanes(path)
            if bitplane_rows:
                row["audio_bitplane_candidates"] = bitplane_rows
        except Exception as exc:
            row["audio_bitplane_error"] = str(exc)[:300]
        return row

    def decode_sstv_images(path):
        if not path.lower().endswith(".wav"):
            return []
        try:
            import sstv
        except Exception:
            return []
        decoded = []
        for index, image in enumerate(sstv.decode_from_wav(path) or []):
            if index >= 8:
                break
            output = os.path.join(output_dir, f"sstv_{os.path.basename(path)}_{index}.png".replace("/", "_"))
            image.save(output)
            row = {"path": output, "width": image.width, "height": image.height}
            try:
                texts = analyze_ocr(output, image)
                if texts:
                    row["ocr_text"] = texts
            except Exception:
                pass
            decoded.append(row)
        return decoded

    def wav_pcm_channels(path):
        if not path.lower().endswith(".wav"):
            return []
        try:
            import wave
            import numpy as np
            with wave.open(path, "rb") as handle:
                if handle.getsampwidth() != 2 or handle.getcomptype() != "NONE":
                    return []
                channels = handle.getnchannels()
                frames = handle.readframes(handle.getnframes())
            data = np.frombuffer(frames, dtype="<i2")
            if channels <= 0 or len(data) % channels:
                return []
            data = data.reshape(-1, channels)
            if channels == 1:
                return [("mono", data[:, 0])]
            return [(f"channel_{index}", data[:, index]) for index in range(channels)] + [("interleaved", data.reshape(-1))]
        except Exception:
            return []

    def analyze_audio_bitplanes(path):
        import numpy as np
        candidates = []
        signatures = [
            (b"PK\x03\x04", "zip"), (b"7z\xbc\xaf", "7z"), (b"Rar!\x1a\x07", "rar"),
            (b"\x1f\x8b\x08", "gzip"), (b"\xfd7zXZ", "xz"), (b"%PDF-", "pdf"),
            (b"\x89PNG\r\n", "png"), (b"SQLite format 3", "sqlite"), (b"flag{", "flag"), (b"CTF{", "flag"),
        ]
        for channel_name, samples in wav_pcm_channels(path):
            unsigned = samples.astype(np.int32) & 0xffff
            for depth in [1, 2]:
                values = (unsigned & ((1 << depth) - 1)).astype(np.uint8)
                for order in (["msb"] if depth == 1 else ["msb", "lsb"]):
                    sample_limit = min(len(values), 2_000_000)
                    reduced = values[:sample_limit, None].astype(np.uint16)
                    shifts = list(range(depth - 1, -1, -1)) if order == "msb" else list(range(depth))
                    bits = np.concatenate([((reduced >> np.uint16(shift)) & 1).astype(np.uint8) for shift in shifts], axis=1).reshape(-1)
                    bits = bits[:len(bits) // 8 * 8]
                    if len(bits) < 64:
                        continue
                    payload = np.packbits(bits).tobytes()
                    prefix = payload[:4096]
                    printable_ratio = sum(byte in printable for byte in prefix) / max(1, len(prefix))
                    hits = []
                    lower = payload.lower()
                    for signature, kind in signatures:
                        needle = signature.lower() if kind == "flag" else signature
                        index = lower.find(needle)
                        if index >= 0:
                            hits.append({"kind": kind, "offset": index, "preview": payload[index:index + 160].decode("utf-8", "replace")})
                    if printable_ratio >= 0.78 or hits:
                        row = {"channel": channel_name, "bit_depth": depth, "bit_order": order, "bytes": len(payload), "printable_ratio": round(printable_ratio, 4)}
                        if hits:
                            row["signature_hits"] = hits[:8]
                        preview = payload[:160].decode("utf-8", "replace")
                        row["preview"] = preview
                        decoded = recursive_text_candidates(payload[: min(len(payload), 1024 * 1024)])
                        if decoded:
                            row["decoded_candidates"] = decoded[:8]
                        if printable_ratio >= 0.9 or hits:
                            safe = os.path.basename(path).replace("/", "_")
                            output = os.path.join(output_dir, f"audio_bits_{safe}_{channel_name}_{depth}_{order}.bin")
                            with open(output, "wb") as handle:
                                handle.write(payload)
                            row["payload_path"] = output
                        candidates.append(row)
                    if len(candidates) >= 12:
                        return candidates
        return candidates

    def video_features(path):
        row = {"file": path, "media_kind": "video", **ffprobe_info(path)}
        base = os.path.basename(path).replace("/", "_")
        frame_pattern = os.path.join(output_dir, f"scene_{base}_%02d.jpg")
        try:
            subprocess.run(["ffmpeg", "-v", "error", "-y", "-i", path, "-vf", "select='gt(scene,0.30)',scale=320:-1", "-fps_mode", "vfr", "-frames:v", "8", frame_pattern], capture_output=True, timeout=45)
        except Exception as exc:
            row["scene_extract_error"] = str(exc)
        frames = [PathFrame for PathFrame in sorted(glob.glob(os.path.join(output_dir, f"scene_{base}_*.jpg")))]
        if not frames:
            fallback = os.path.join(output_dir, f"scene_{base}_01.jpg")
            subprocess.run(["ffmpeg", "-v", "error", "-y", "-i", path, "-frames:v", "1", "-vf", "scale=320:-1", fallback], capture_output=True, timeout=20)
            frames = [fallback] if os.path.exists(fallback) else []
        row["scene_frames"] = [str(frame) for frame in frames[:8]]
        if frames:
            try:
                with Image.open(frames[0]) as frame_image:
                    thumb = frame_image.convert("L").resize((16, 16))
                    pixels = list(thumb.getdata())
                    avg = sum(pixels) / len(pixels)
                    row["first_scene_ahash"] = ''.join('1' if pixel >= avg else '0' for pixel in pixels)
            except Exception:
                pass
        audio_row = audio_features(path)
        for key in ["rms_energy", "peak_amplitude", "audio_band_hash", "decoded_samples", "spectrogram_path"]:
            if key in audio_row:
                row[key] = audio_row[key]
        return row

    def media_paths():
        if os.path.isfile(target_path) and target_path.lower().endswith((".wav", ".mp3", ".flac", ".ogg", ".m4a", ".mp4", ".mov", ".avi", ".mkv", ".webm")):
            yield target_path
            return
        if os.path.isdir(target_path):
            for root, _, files in os.walk(target_path):
                for name in files:
                    if name.lower().endswith((".wav", ".mp3", ".flac", ".ogg", ".m4a", ".mp4", ".mov", ".avi", ".mkv", ".webm")):
                        yield os.path.join(root, name)

    def analyze_av(max_av_files=80):
        seen_av = 0
        for path in media_paths():
            if seen_av >= max_av_files:
                break
            try:
                is_video = path.lower().endswith((".mp4", ".mov", ".avi", ".mkv", ".webm"))
                rows.append(video_features(path) if is_video else audio_features(path))
                seen_av += 1
            except Exception as exc:
                rows.append({"file": path, "error": str(exc)})
        return seen_av

    def bits_to_bytes(bits):
        output = bytearray()
        for index in range(0, len(bits) - 7, 8):
            value = 0
            for bit in bits[index:index + 8]:
                value = (value << 1) | bit
            output.append(value)
        return bytes(output)

    def recursive_text_candidates(payload, depth=0):
        import base64
        import binascii
        import zlib
        found = []
        if not payload or depth > 3:
            return found
        printable_count = sum(1 for byte in payload if byte in printable)
        if payload and printable_count / len(payload) > 0.82:
            text = payload.decode("utf-8", "replace").strip()
            if len(text) >= 4:
                found.append(text[:2000])
        try:
            inflated = zlib.decompress(payload)
            if inflated != payload:
                found.extend(recursive_text_candidates(inflated, depth + 1))
        except Exception:
            pass
        compact = bytes(payload).strip()
        try:
            if len(compact) >= 8 and len(compact) % 4 == 0:
                decoded = base64.b64decode(compact, validate=True)
                if decoded and decoded != payload:
                    found.extend(recursive_text_candidates(decoded, depth + 1))
        except Exception:
            pass
        try:
            upper = compact.upper()
            padded = upper + b"=" * ((8 - len(upper) % 8) % 8)
            if len(upper) >= 8:
                decoded = base64.b32decode(padded)
                if decoded and decoded != payload:
                    found.extend(recursive_text_candidates(decoded, depth + 1))
        except Exception:
            pass
        try:
            if len(compact) >= 8 and len(compact) % 2 == 0 and all(byte in b"0123456789abcdefABCDEF" for byte in compact):
                decoded = binascii.unhexlify(compact)
                if decoded and decoded != payload:
                    found.extend(recursive_text_candidates(decoded, depth + 1))
        except Exception:
            pass
        unique = []
        seen_text = set()
        for text in found:
            if text not in seen_text:
                seen_text.add(text)
                unique.append(text)
        return unique[:12]

    ocr_engine = {"value": None, "failed": False}

    def analyze_ocr(path, image):
        if image.width * image.height > 12_000_000 or min(image.width, image.height) < 12:
            return []
        if ocr_engine["failed"]:
            return []
        try:
            if ocr_engine["value"] is None:
                from rapidocr_onnxruntime import RapidOCR
                ocr_engine["value"] = RapidOCR()
            ocr_result, _elapsed = ocr_engine["value"](path)
            texts = []
            for item in ocr_result or []:
                if len(item) >= 3 and float(item[2] or 0) >= 0.45:
                    text = str(item[1]).strip()
                    if text and text not in texts:
                        texts.append(text)
                if len(texts) >= 30:
                    break
            return texts
        except Exception:
            ocr_engine["failed"] = True
            return []

    def analyze_lsb(path, image):
        rgb = image.convert("RGB")
        pixels = list(rgb.getdata())
        channels = list(zip(*pixels))
        row = {"file": path, "format": image.format, "width": image.width, "height": image.height, "pixel_count": len(pixels)}
        ocr_texts = analyze_ocr(path, image)
        if ocr_texts:
            row["ocr_text"] = ocr_texts
            row["ocr_text_joined"] = "\n".join(ocr_texts)[:4000]
        bits = []
        for channel_name, values in zip(["red", "green", "blue"], channels):
            lsb = [value & 1 for value in values]
            ones = sum(lsb)
            total = len(lsb)
            transitions = sum(1 for index in range(1, total) if lsb[index] != lsb[index - 1])
            row[f"{channel_name}_lsb_one_ratio"] = round(ones / total, 6) if total else 0
            row[f"{channel_name}_lsb_transition_ratio"] = round(transitions / max(1, total - 1), 6)
            if channel_name == "red":
                bits = lsb[:min(len(lsb), 32768)]
                plane = bytes(255 if bit else 0 for bit in lsb)
                plane_path = os.path.join(output_dir, f"bitplane_red_{os.path.basename(path)}.png".replace("/", "_"))
                plane_image = Image.frombytes("L", rgb.size, plane)
                plane_image.save(plane_path)
                row["red_lsb_bitplane"] = plane_path
        extracted = bytearray()
        for index in range(0, len(bits) - 7, 8):
            byte = 0
            for bit in bits[index:index + 8]:
                byte = (byte << 1) | bit
            extracted.append(byte)
        printable_count = sum(1 for byte in extracted if byte in printable)
        row["red_lsb_extracted_preview"] = bytes(extracted[:160]).decode("utf-8", "replace")
        row["red_lsb_printable_ratio"] = round(printable_count / len(extracted), 6) if extracted else 0
        interleaved = []
        for pixel in pixels:
            interleaved.extend([pixel[0] & 1, pixel[1] & 1, pixel[2] & 1])
        packed = bits_to_bytes(interleaved)
        for endian in ["big", "little"]:
            declared = int.from_bytes(packed[:4], endian)
            if 4 <= declared <= min(1024 * 1024, max(4, len(packed) - 4)):
                hidden = packed[4:4 + declared]
                if len(hidden) == declared:
                    candidates = recursive_text_candidates(hidden)
                    row[f"rgb_lsb_length_prefix_{endian}"] = declared
                    row["rgb_lsb_hidden_preview"] = hidden[:160].decode("utf-8", "replace")
                    if candidates:
                        row["rgb_lsb_decoded_candidates"] = candidates
                    safe_name = os.path.basename(path).replace("/", "_")
                    hidden_path = os.path.join(output_dir, f"rgb_lsb_{safe_name}.bin")
                    try:
                        with open(hidden_path, "wb") as handle:
                            handle.write(hidden)
                        row["rgb_lsb_payload_path"] = hidden_path
                    except Exception:
                        pass
                    break
        rows.append(row)

    def analyze_ocr_rows(path, image):
        row = {"file": path, "format": image.format, "width": image.width, "height": image.height, "mode": image.mode}
        exif = image.getexif()
        for tag_id, value in exif.items():
            if tag_id in {271, 272, 306, 36867, 36868}:
                try:
                    row[f"exif_{tag_id}"] = value if isinstance(value, (str, int, float)) else repr(value)
                except Exception:
                    pass
        texts = analyze_ocr(path, image)
        if texts:
            row["ocr_text"] = texts
            row["ocr_text_joined"] = "\n".join(texts)[:4000]
        rows.append(row)

    av_seen = 0
    if mode == "steg":
        av_seen = analyze_av()
    for path in image_paths():
        if seen >= max_files:
            break
        try:
            with Image.open(path) as image:
                if mode == "exif":
                    add_exif(path, image)
                elif mode == "ocr":
                    analyze_ocr_rows(path, image)
                else:
                    analyze_lsb(path, image)
                seen += 1
        except Exception as exc:
            rows.append({"file": path, "error": str(exc)})
    with open(rows_output, "w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    result["files"] = seen + av_seen
    result["rows"] = len(rows)
    result["ok"] = True
except Exception as exc:
    result["error"] = str(exc)
    result["traceback"] = traceback.format_exc()
print(json.dumps(result, ensure_ascii=False))
'''


def run_media_analysis(case_path: str, evidence_id: int, mode: str = "exif", timeout: int = 1200, max_files: int = 1000, target_path: str = "") -> dict[str, Any]:
    if mode not in {"exif", "steg", "ocr"}:
        raise ValueError("mode 必须是 exif、ocr 或 steg")
    evidence = get_evidence(case_path, evidence_id)
    target = Path(target_path).expanduser().resolve() if target_path else Path(evidence["path"]).expanduser().resolve()
    python = tool_python("media-tools")
    if not python:
        raise RuntimeError("Media Analysis Tools 未安装，请先在环境中心安装")
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, f"media:{mode}", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    rows_path = output_dir / "rows.jsonl"
    update_job(conn, job_id, status="running", progress=10, message=f"执行媒体 {mode} 分析")
    runner = output_dir / "media_runner.py"
    source = (
        RUNNER_TEMPLATE
        .replace("__TARGET_PATH__", repr(str(target)))
        .replace("__ROWS_OUTPUT__", repr(str(rows_path)))
        .replace("__OUTPUT_DIR__", repr(str(output_dir)))
        .replace("__MODE__", repr(mode))
        .replace("__MAX_FILES__", repr(int(max_files)))
    )
    runner.write_text(source, encoding="utf-8")
    command = [str(python), str(runner)]
    (output_dir / "command.json").write_text(json.dumps(command, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        completed = subprocess.run(command, text=True, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        update_job(conn, job_id, status="failed", progress=100, message="执行超时", error=f"超过 {timeout} 秒")
        return {"job_id": job_id, "status": "failed", "error": f"超过 {timeout} 秒"}
    (output_dir / "stdout.txt").write_text(completed.stdout, encoding="utf-8", errors="replace")
    (output_dir / "stderr.txt").write_text(completed.stderr, encoding="utf-8", errors="replace")
    try:
        runner_result = json.loads(completed.stdout.strip().splitlines()[-1]) if completed.stdout.strip() else {}
    except json.JSONDecodeError:
        runner_result = {}
    if completed.returncode != 0 or not runner_result.get("ok"):
        error = runner_result.get("error") or completed.stderr.strip() or completed.stdout.strip() or f"退出码 {completed.returncode}"
        update_job(conn, job_id, status="failed", progress=100, message="媒体分析失败", error=error[-4000:])
        return {"job_id": job_id, "status": "failed", "error": error[-4000:]}
    row_count = int(runner_result.get("rows", 0))
    cur = conn.execute(
        """
        INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
        VALUES(?,?,?,?,?,?,?,?,?,?)
        """,
        (
            case_id,
            evidence_id,
            job_id,
            "media_analysis",
            "media-tools",
            {"exif": "EXIF", "ocr": "Image OCR", "steg": "LSB Steganography"}[mode],
            row_count,
            str(rows_path),
            utc_now(),
            json.dumps({"mode": mode, "files": runner_result.get("files", 0), "target_path": str(target)}, ensure_ascii=False),
        ),
    )
    conn.commit()
    result = {"artifact_id": int(cur.lastrowid), "row_count": row_count, "files": runner_result.get("files", 0)}
    update_job(conn, job_id, status="completed", progress=100, message=f"完成，{row_count} 行媒体分析结果", result=result)
    return {"job_id": job_id, "status": "completed", **result}
