from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

from .db import connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job
from .toolchain import tool_python, toolchain_root

RUNNER_TEMPLATE = r'''
import glob
import json
import os
import re
import string
import subprocess
import traceback
import struct
import zlib
import shutil
import hashlib
from collections import Counter

target_path = __TARGET_PATH__
rows_output = __ROWS_OUTPUT__
output_dir = __OUTPUT_DIR__
mode = __MODE__
max_files = int(__MAX_FILES__)
steghide_bin = __STEGHIDE_BIN__

result = {"ok": False, "error": "", "files": 0, "rows": 0}
try:
    from PIL import Image, ImageOps, ImageFilter, ImageDraw
    try:
        import pillow_heif
        pillow_heif.register_heif_opener()
    except Exception:
        pass
    rows = []
    seen = 0
    printable = set(bytes(string.printable, "ascii"))

    def image_paths():
        if os.path.isfile(target_path):
            # Evidence typing is content-aware; a disguised image may retain a
            # .dat/.bin name. When a single evidence file is passed, let PIL
            # decide instead of trusting the extension. Directory scans remain
            # extension-filtered for performance.
            yield target_path
            return
        paths = []
        for root, _, files in os.walk(target_path):
            for name in files:
                if name.lower().endswith((".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tif", ".tiff", ".webp", ".heic", ".heif", ".avif", ".jxl", ".astc", ".ktx")):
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
        if str(image.format or "").upper() == "PNG":
            try:
                chunks = png_text_chunks(open(path, "rb").read())
                if chunks:
                    row["png_text_chunks"] = chunks[:30]
                    text_values = [str(item.get("keyword") or "") + "=" + str(item.get("text") or "") for item in chunks if item.get("text")]
                    row["png_text_joined"] = "\n".join(text_values)[:12000]
                    flag_matches = re.findall(r"[A-Za-z0-9_]+\{[^}\r\n]{4,200}\}", row["png_text_joined"])
                    if flag_matches:
                        row["answer_candidate"] = flag_matches[0]
                    row["metadata_manual_next_step"] = "PNG ancillary text chunks were decoded from the repaired analysis copy. tEXt/zTXt/iTXt are metadata hypotheses: inspect chunk keyword/type/length and preserve the original file because repair may normalize CRCs, dimensions or scanline filters."
            except Exception:
                pass
        try:
            preview_dir = os.path.join(output_dir, "image_previews")
            os.makedirs(preview_dir, exist_ok=True)
            preview_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", os.path.basename(path))[:100] + ".png"
            preview_path = os.path.join(preview_dir, preview_name)
            if not os.path.exists(preview_path):
                preview = ImageOps.exif_transpose(image).convert("RGB")
                preview.thumbnail((1600, 1600))
                preview.save(preview_path)
            row["manual_preview_path"] = preview_path
            row["manual_next_step"] = "A normalized PNG preview is exported for direct analyst inspection even when the original uses HEIC/HEIF or another camera/container format; return to the original evidence file for exact pixels and metadata."
        except Exception:
            pass
        rows.append(row)

    def export_image_preview(path, image):
        preview_dir = os.path.join(output_dir, "image_previews")
        os.makedirs(preview_dir, exist_ok=True)
        preview_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", os.path.basename(path))[:100] + ".png"
        preview_path = os.path.join(preview_dir, preview_name)
        if not os.path.exists(preview_path):
            preview = ImageOps.exif_transpose(image).convert("RGB")
            preview.thumbnail((1600, 1600))
            preview.save(preview_path)
        return preview_path

    def ffprobe_info(path):
        try:
            completed = subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration,size,bit_rate:format_tags:stream=index,codec_type,codec_name,width,height,sample_rate,channels", "-of", "json", path], capture_output=True, text=True, timeout=8)
            return json.loads(completed.stdout or "{}") if completed.returncode == 0 else {}
        except Exception:
            return {}

    def apply_container_tag_candidates(row):
        tags = ((row.get("format") or {}).get("tags") or {}) if isinstance(row.get("format"), dict) else {}
        if not tags:
            return row
        normalized = {str(key): str(value) for key, value in tags.items()}
        row["format_tags"] = normalized
        flags = []
        for key, value in normalized.items():
            flags.extend(re.findall(r"[A-Za-z0-9_]{2,32}\{[^\r\n}]{3,160}\}", value))
        flags = list(dict.fromkeys(flags))[:8]
        if flags:
            row["metadata_flag_candidates"] = flags
            row["answer_candidate"] = row.get("answer_candidate") or flags[0]
            row["metadata_manual_next_step"] = "Container metadata is verbatim ffprobe evidence, not file-content proof. Inspect the tag name/value, muxer and timestamps in ffprobe/exiftool before attribution; metadata is trivially editable but often competition-intentional."
        return row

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

    def decode_dual_tone_nibbles(path):
        """Decode/export parallel low-nibble + high-nibble tone-byte intermediates.

        Some radio/modem CTF audio transmits one byte per symbol as two
        simultaneous tones: one of sixteen low-nibble frequencies and one of
        eight high-nibble frequencies. The decoder deliberately exports the
        timing grid and raw blocks instead of pretending that later compression
        or protocol layers are already understood.
        """
        import numpy as np
        rate = 48000
        try:
            streams = ffprobe_info(path).get("streams") or []
            for stream in streams:
                if stream.get("codec_type") == "audio" and int(stream.get("sample_rate") or 0) >= 24000:
                    rate = min(96000, int(stream.get("sample_rate") or rate))
                    break
        except Exception:
            pass
        pcm = decode_pcm(path, seconds=90, rate=rate)
        if len(pcm) < rate // 2:
            return {}
        samples = np.frombuffer(pcm, dtype=np.int16).astype(np.float32) / 32768.0
        frame = 1024
        while frame * 2 <= len(samples) and frame < 4096 and frame / rate < 0.018:
            frame *= 2
        if len(samples) < frame * 4:
            return {}
        hop = max(32, frame // 8)
        count = (len(samples) - frame) // hop + 1
        if count < 16:
            return {}
        frames = np.lib.stride_tricks.sliding_window_view(samples, frame)[:count * hop + frame - 1:hop]
        if len(frames) > count:
            frames = frames[:count]
        window = np.hanning(frame)
        spectrum = np.abs(np.fft.rfft(frames * window, axis=1))
        if spectrum.shape[1] < 48:
            return {}
        mean = spectrum.mean(axis=0)
        max_start = min(spectrum.shape[1] - 24, 180)
        if max_start <= 12:
            return {}
        # The active contiguous 24-bin modem block has much higher mean energy
        # than speech/noise. Scanning keeps the decoder independent of the
        # challenge author's exact base frequency.
        start_bin = max(range(12, max_start), key=lambda item: float(mean[item:item + 24].mean()))
        low_max = np.max(spectrum[:, start_bin:start_bin + 16], axis=1)
        high_max = np.max(spectrum[:, start_bin + 16:start_bin + 24], axis=1)
        low_threshold = max(1e-5, float(np.percentile(low_max, 90)) * 0.45)
        high_threshold = max(1e-5, float(np.percentile(high_max, 90)) * 0.45)
        states = []
        for row in spectrum:
            low_band = row[start_bin:start_bin + 16]
            high_band = row[start_bin + 16:start_bin + 24]
            low = int(np.argmax(low_band))
            high = int(np.argmax(high_band))
            active = float(low_band[low]) >= low_threshold and float(high_band[high]) >= high_threshold
            states.append((low, high) if active else None)
        runs = []
        current = states[0]
        run_start = 0
        for index, state in enumerate(states[1:], 1):
            if state != current:
                runs.append((current, run_start, index))
                current = state
                run_start = index
        runs.append((current, run_start, len(states)))
        symbols = []
        for state, first, last in runs:
            duration = (last - first) * hop / rate
            if state and 0.018 <= duration <= 0.15:
                low, high = state
                byte = high * 16 + low
                symbols.append({
                    "time_seconds": round((first + last) * hop / (2 * rate), 5),
                    "duration_seconds": round(duration, 5),
                    "low_nibble": low,
                    "high_nibble": high,
                    "byte": byte,
                    "ascii": chr(byte) if 32 <= byte < 127 else ".",
                })
        if len(symbols) < 6:
            return {}
        groups = []
        current_group = []
        previous_time = None
        for symbol in symbols:
            if previous_time is not None and symbol["time_seconds"] - previous_time > 0.25 and current_group:
                groups.append(current_group)
                current_group = []
            current_group.append(symbol)
            previous_time = symbol["time_seconds"]
        if current_group:
            groups.append(current_group)
        safe_name = os.path.basename(path).replace("/", "_")
        csv_path = os.path.join(output_dir, f"dual_tone_symbols_{safe_name}.csv")
        with open(csv_path, "w", encoding="utf-8") as handle:
            handle.write("time_seconds,duration_seconds,low_nibble,high_nibble,byte_hex,ascii\n")
            for symbol in symbols:
                handle.write(f"{symbol['time_seconds']},{symbol['duration_seconds']},{symbol['low_nibble']},{symbol['high_nibble']},{symbol['byte']:02x},{symbol['ascii']}\n")
        block_rows = []
        combined = bytearray()
        for group_index, group in enumerate(groups):
            data = bytes(symbol["byte"] for symbol in group)
            combined.extend(data)
            block_path = os.path.join(output_dir, f"dual_tone_block{group_index}_{safe_name}.bin")
            with open(block_path, "wb") as handle:
                handle.write(data)
            printable_ratio_value = sum(byte in printable for byte in data) / max(1, len(data))
            block_rows.append({
                "group_index": group_index,
                "start_seconds": group[0]["time_seconds"],
                "end_seconds": group[-1]["time_seconds"],
                "symbol_count": len(group),
                "path": block_path,
                "sha256": __import__("hashlib").sha256(data).hexdigest(),
                "hex": data.hex(),
                "ascii_preview": "".join(chr(byte) if 32 <= byte < 127 else "." for byte in data),
                "printable_ratio": round(printable_ratio_value, 4),
            })
        combined_path = os.path.join(output_dir, f"dual_tone_combined_{safe_name}.bin")
        with open(combined_path, "wb") as handle:
            handle.write(bytes(combined))
        return {
            "dual_tone_nibble_start_frequency_hz": round(start_bin * rate / frame, 3),
            "dual_tone_nibble_tone_spacing_hz": round(rate / frame, 3),
            "dual_tone_nibble_symbol_count": len(symbols),
            "dual_tone_nibble_group_count": len(groups),
            "dual_tone_nibble_symbols_csv": csv_path,
            "dual_tone_nibble_blocks": block_rows[:40],
            "dual_tone_nibble_combined_path": combined_path,
            "dual_tone_nibble_manual_next_step": "Inspect dual_tone_symbols.csv and the exported .bin blocks. The modem layer is decoded to raw bytes; synchronization bytes, compression, checksums, or higher-level text still require manual/protocol analysis rather than being guessed.",
        }

    def decode_two_tone_bitstream(path):
        """Decode alternating two-frequency binary audio into manual bitstream intermediates."""
        import numpy as np
        rate = 48000
        try:
            streams = ffprobe_info(path).get("streams") or []
            for stream in streams:
                if stream.get("codec_type") == "audio" and int(stream.get("sample_rate") or 0) >= 16000:
                    rate = min(48000, int(stream.get("sample_rate") or rate))
                    break
        except Exception:
            pass
        pcm = decode_pcm(path, seconds=180, rate=rate)
        if len(pcm) < rate:
            return {}
        samples = np.frombuffer(pcm, dtype=np.int16).astype(np.float32) / 32768.0
        frame = max(256, int(rate * 0.03))
        hop = max(64, int(rate * 0.01))
        count = (len(samples) - frame) // hop + 1
        if count < 32:
            return {}
        rms = np.empty(count, dtype=np.float32)
        for index in range(count):
            segment = samples[index * hop:index * hop + frame]
            rms[index] = np.sqrt(np.mean(segment * segment))
        noise = float(np.percentile(rms, 30))
        tone = float(np.percentile(rms, 90))
        if tone <= noise * 1.25:
            return {}
        threshold = noise + (tone - noise) * 0.35
        active = rms > threshold
        raw_groups = []
        start = None
        for index, is_active in enumerate(active):
            if is_active and start is None:
                start = index
            elif not is_active and start is not None:
                raw_groups.append((start, index))
                start = None
        if start is not None:
            raw_groups.append((start, len(active)))
        groups = []
        for group in raw_groups:
            if groups and group[0] - groups[-1][1] <= 3:
                groups[-1] = (groups[-1][0], group[1])
            else:
                groups.append(group)
        symbols = []
        for first, last in groups:
            duration = (last - first) * hop / rate
            if not 0.04 <= duration <= 0.8:
                continue
            start_sample = first * hop
            length = (last - first) * hop
            center_start = int(start_sample + length * 0.25)
            center_end = int(start_sample + length * 0.75)
            if center_end - center_start < 64:
                continue
            segment = samples[center_start:center_end] * np.hanning(center_end - center_start)
            spectrum = np.abs(np.fft.rfft(segment))
            frequencies = np.fft.rfftfreq(center_end - center_start, 1.0 / rate)
            order = np.argsort(spectrum)[::-1]
            frequency = None
            strongest = float(spectrum[order[0]]) if len(order) else 0.0
            for index in order[:40]:
                if 400 <= frequencies[index] <= 1100 and spectrum[index] >= strongest * 0.25:
                    frequency = float(frequencies[index])
                    break
            if frequency is None:
                mask = (frequencies > 300) & (frequencies < 3000)
                if not np.any(mask):
                    continue
                frequency = float(frequencies[mask][np.argmax(spectrum[mask])])
            symbols.append({"start_seconds": round(first * hop / rate, 5), "end_seconds": round(last * hop / rate, 5), "duration_seconds": round(duration, 5), "frequency_hz": round(frequency, 3)})
        if len(symbols) < 16:
            return {}
        frequencies = np.array([symbol["frequency_hz"] for symbol in symbols], dtype=np.float32)
        midpoint = float(np.median(frequencies))
        low_values = frequencies[frequencies <= midpoint]
        high_values = frequencies[frequencies > midpoint]
        if not len(low_values) or not len(high_values):
            return {}
        low_frequency = float(np.mean(low_values))
        high_frequency = float(np.mean(high_values))
        separation = high_frequency - low_frequency
        if separation < 40:
            return {}
        for symbol in symbols:
            symbol["bit_high_is_one"] = 1 if abs(symbol["frequency_hz"] - high_frequency) <= abs(symbol["frequency_hz"] - low_frequency) else 0
        bits = "".join(str(symbol["bit_high_is_one"]) for symbol in symbols)
        safe_name = os.path.basename(path).replace("/", "_")
        csv_path = os.path.join(output_dir, f"two_tone_bitstream_symbols_{safe_name}.csv")
        with open(csv_path, "w", encoding="utf-8") as handle:
            handle.write("start_seconds,end_seconds,duration_seconds,frequency_hz,bit_high_is_one\n")
            for symbol in symbols:
                handle.write(f"{symbol['start_seconds']},{symbol['end_seconds']},{symbol['duration_seconds']},{symbol['frequency_hz']},{symbol['bit_high_is_one']}\n")
        variants = []
        variant_specs = []
        for inverted in (False, True):
            variant_bits = "".join(str(1 - int(bit)) for bit in bits) if inverted else bits
            for bit_order in ("msb", "lsb"):
                data = bytearray()
                for offset in range(0, len(variant_bits) // 8 * 8, 8):
                    chunk = variant_bits[offset:offset + 8]
                    value = int(chunk, 2) if bit_order == "msb" else int(chunk[::-1], 2)
                    data.append(value)
                variant_specs.append((inverted, bit_order, bytes(data)))
        best_score = -1.0
        for variant_index, (inverted, bit_order, data) in enumerate(variant_specs, 1):
            variant_path = os.path.join(output_dir, f"two_tone_{'inverted' if inverted else 'normal'}_{bit_order}_{safe_name}.bin")
            with open(variant_path, "wb") as handle:
                handle.write(data)
            text = data.decode("utf-8", "replace")
            printable_count = sum(byte in printable for byte in data)
            ratio = printable_count / max(1, len(data))
            flags = list(dict.fromkeys(re.findall(r"[A-Za-z0-9_]{2,32}\{[^\r\n}]{3,160}\}", text)))[:8]
            score = ratio + len(flags) * 5
            best_score = max(best_score, score)
            variants.append({"variant_index": variant_index, "inverted": inverted, "bit_order": bit_order, "path": variant_path, "sha256": hashlib.sha256(data).hexdigest(), "payload_bytes": len(data), "printable_ratio": round(ratio, 4), "preview": text[:300], "flag_candidates": flags, "answer_candidate": flags[0] if flags else "", "score": round(score, 3)})
        variants.sort(key=lambda item: item["score"], reverse=True)
        best = variants[0] if variants else {}
        result = {"two_tone_bitstream_symbol_count": len(symbols), "two_tone_low_frequency_hz": round(low_frequency, 3), "two_tone_high_frequency_hz": round(high_frequency, 3), "two_tone_frequency_separation_hz": round(separation, 3), "two_tone_bit_count": len(bits), "two_tone_bitstream_symbols_csv": csv_path, "two_tone_bitstream_variants": variants[:4], "two_tone_mapping_hypothesis": "higher-frequency tone = 1 in normal variant; inverted variant is also exported because polarity is author-defined", "two_tone_manual_next_step": "Inspect the symbol CSV and all normal/inverted MSB/LSB byte exports. Tone polarity and bit order are hypotheses, not protocol facts; validate plaintext structure, synchronization, checksums and repeated symbols before accepting a decode."}
        if best.get("flag_candidates"):
            result["answer_candidate"] = best["flag_candidates"][0]
        elif best_score >= 0.75:
            result["two_tone_best_plaintext_preview"] = best.get("preview", "")
        return result

    def decode_dtmf(samples, rate):
        import numpy as np
        if len(samples) < int(rate * 0.15):
            return {}
        frame = max(256, int(rate * 0.04))
        hop = max(128, int(rate * 0.02))
        lows = [697, 770, 852, 941]
        highs = [1209, 1336, 1477, 1633]
        keys = [["1", "2", "3", "A"], ["4", "5", "6", "B"], ["7", "8", "9", "C"], ["*", "0", "#", "D"]]
        window = np.hanning(frame)
        rows = []
        for start in range(0, len(samples) - frame + 1, hop):
            segment = samples[start:start + frame] * window
            rms = float(np.sqrt(np.mean(segment * segment)))
            if rms < 0.008:
                rows.append("")
                continue
            spectrum = np.abs(np.fft.rfft(segment))
            freqs = np.fft.rfftfreq(frame, 1.0 / rate)
            def energy(target):
                width = max(1, int(round(18 * frame / rate)))
                center = int(np.argmin(np.abs(freqs - target)))
                lo = max(0, center - width)
                hi = min(len(spectrum), center + width + 1)
                return float(np.max(spectrum[lo:hi]))
            low_values = [energy(freq) for freq in lows]
            high_values = [energy(freq) for freq in highs]
            low_index = int(np.argmax(low_values))
            high_index = int(np.argmax(high_values))
            total = float(np.sum(spectrum)) + 1e-9
            low_ratio = low_values[low_index] / total
            high_ratio = high_values[high_index] / total
            if low_ratio < 0.015 or high_ratio < 0.015 or (low_ratio + high_ratio) < 0.08:
                rows.append("")
            else:
                rows.append(keys[low_index][high_index])
        compact = []
        previous = ""
        count = 0
        for value in rows + [""]:
            if value == previous:
                count += 1
                continue
            if previous and count >= 1:
                compact.append(previous)
            previous = value
            count = 1
        digits = "".join(compact)
        if len(digits) < 4:
            return {}
        output = {"dtmf_digits": digits, "dtmf_length": len(digits)}
        # Preserve burst timing as an analyst intermediate. Some phone-audio
        # challenges encode variable-length decimal ASCII by using short gaps
        # inside a character and long gaps between characters; the raw digit
        # sequence alone is ambiguous unless those pauses are retained.
        segments = []
        current_digit = ""
        segment_start_index = 0
        for index, value in enumerate(rows + [""]):
            if value == current_digit:
                continue
            if current_digit:
                segments.append({"digit": current_digit, "start_index": segment_start_index, "end_index": index})
            current_digit = value
            segment_start_index = index
        timed = []
        for item in segments:
            timed.append({"digit": item["digit"], "start_seconds": round(item["start_index"] * hop / rate, 4), "end_seconds": round(item["end_index"] * hop / rate, 4), "duration_seconds": round((item["end_index"] - item["start_index"]) * hop / rate, 4)})
        gaps = [timed[index + 1]["start_seconds"] - timed[index]["end_seconds"] for index in range(len(timed) - 1)]
        positive_gaps = sorted(gap for gap in gaps if gap > 0)
        ascii_groups = []
        ascii_text = ""
        if positive_gaps:
            median_gap = positive_gaps[len(positive_gaps) // 2]
            boundary_threshold = max(0.3, median_gap * 3.0)
            grouped = []
            current = timed[0]["digit"] if timed else ""
            for index, gap in enumerate(gaps):
                if gap >= boundary_threshold:
                    grouped.append(current)
                    current = ""
                current += timed[index + 1]["digit"]
            if current:
                grouped.append(current)
            for token in grouped:
                try:
                    value = int(token)
                except ValueError:
                    continue
                if 32 <= value <= 126:
                    ascii_groups.append(token)
                    ascii_text += chr(value)
                else:
                    ascii_groups.append(token)
                    ascii_text += "�"
            if timed:
                output["dtmf_segments"] = timed[:120]
                output["dtmf_gap_boundary_seconds"] = round(boundary_threshold, 4)
                output["dtmf_ascii_groups"] = ascii_groups[:120]
                if ascii_text and sum(char != "�" for char in ascii_text) / max(1, len(ascii_text)) >= 0.8:
                    output["dtmf_ascii_text"] = ascii_text[:500]
        candidates = []
        def add(kind, raw):
            try:
                text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
                text = text.strip("\x00\r\n ")
                if len(text) >= 3 and text not in candidates and sum(ch.isprintable() for ch in text) / len(text) > 0.8:
                    candidates.append(text[:240])
            except Exception:
                pass
        numeric = "".join(ch for ch in digits if ch.isdigit())
        if output.get("dtmf_ascii_text"):
            add("pause-delimited-decimal-ascii", output["dtmf_ascii_text"])
        if len(numeric) >= 4:
            add("hex", bytes.fromhex(numeric if len(numeric) % 2 == 0 else numeric[:-1]))
            add("decimal-pairs", bytes(int(numeric[index:index+2]) for index in range(0, len(numeric) - 1, 2) if int(numeric[index:index+2]) < 256))
            triplets = []
            for index in range(0, len(numeric) - 2, 3):
                value = int(numeric[index:index+3])
                if value > 255:
                    break
                triplets.append(value)
            if len(triplets) >= len(numeric) // 3:
                add("decimal-triplets", bytes(triplets))
        if candidates:
            output["dtmf_decoded_candidates"] = candidates[:8]
        return output

    def decode_morse_audio(samples, rate):
        import numpy as np
        if len(samples) < rate:
            return {}
        frame = max(64, int(rate * 0.01))
        count = len(samples) // frame
        if count < 100:
            return {}
        energy = np.array([float(np.sqrt(np.mean(samples[index*frame:(index+1)*frame] ** 2))) for index in range(count)])
        positive = energy[energy > 0]
        if len(positive) < 20:
            return {}
        threshold = max(float(np.percentile(positive, 70)) * 0.35, 0.003)
        active = energy > threshold
        runs = []
        current = bool(active[0])
        length = 1
        for value in active[1:]:
            value = bool(value)
            if value == current:
                length += 1
            else:
                runs.append((current, length))
                current = value
                length = 1
        runs.append((current, length))
        tone_lengths = [length for is_tone, length in runs if is_tone]
        if len(tone_lengths) < 5:
            return {}
        unit = max(1, int(round(float(np.percentile(tone_lengths, 25)))))
        morse = []
        for is_tone, length in runs:
            if is_tone:
                morse.append("." if length <= unit * 1.8 else "-")
            elif length >= unit * 5.5:
                morse.append(" / ")
            elif length >= unit * 2.2:
                morse.append(" ")
        code = "".join(morse).strip()
        table = {
            ".-":"A","-...":"B","-.-.":"C","-..":"D",".":"E","..-.":"F","--.":"G","....":"H","..":"I",".---":"J","-.-":"K",".-..":"L","--":"M","-.":"N","---":"O",".--.":"P","--.-":"Q",".-.":"R","...":"S","-":"T","..-":"U","...-":"V",".--":"W","-..-":"X","-.--":"Y","--..":"Z",
            "-----":"0",".----":"1","..---":"2","...--":"3","....-":"4",".....":"5","-....":"6","--...":"7","---..":"8","----.":"9",
        }
        words = []
        for word in code.split(" / "):
            letters = [table.get(letter, "?") for letter in word.split() if letter]
            if letters:
                words.append("".join(letters))
        text = " ".join(words).strip()
        if len(text) < 3 or text.count("?") > max(2, len(text) // 2):
            return {}
        return {"morse_code": code[:2000], "morse_text": text[:2000]}

    def parse_xlsx_frequency_reference(path):
        import xml.etree.ElementTree as ET
        import zipfile
        try:
            zf = zipfile.ZipFile(path)
            ns = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
            shared = []
            if "xl/sharedStrings.xml" in zf.namelist():
                root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
                for si in root.findall("m:si", ns):
                    shared.append("".join(node.text or "" for node in si.iter() if node.tag.endswith("}t")))
            sheet_names = sorted(name for name in zf.namelist() if re.fullmatch(r"xl/worksheets/sheet\d+\.xml", name))
            if not sheet_names:
                return [], {"error": "no worksheet xml"}
            root = ET.fromstring(zf.read(sheet_names[0]))
            table_rows = []
            for xml_row in root.findall(".//m:row", ns):
                values = {}
                for cell in xml_row.findall("m:c", ns):
                    ref = str(cell.attrib.get("r") or "")
                    col_match = re.match(r"[A-Z]+", ref)
                    if not col_match:
                        continue
                    value_node = cell.find("m:v", ns)
                    value = "" if value_node is None or value_node.text is None else value_node.text
                    if cell.attrib.get("t") == "s" and value:
                        try:
                            value = shared[int(value)]
                        except Exception:
                            pass
                    elif cell.attrib.get("t") == "inlineStr":
                        value = "".join(node.text or "" for node in cell.iter() if node.tag.endswith("}t"))
                    values[col_match.group(0)] = value
                if values:
                    table_rows.append(values)
            if len(table_rows) < 2:
                return [], {"error": "not enough worksheet rows"}
            header = table_rows[0]
            time_col = ""
            freq_col = ""
            for col, name in header.items():
                lowered = str(name).lower()
                if not time_col and re.search(r"unix|epoch|time|timestamp", lowered):
                    time_col = col
                elif not freq_col and col != time_col:
                    freq_col = col
            if not time_col:
                time_col = sorted(header)[0]
            if not freq_col:
                freq_col = next((col for col in sorted(header) if col != time_col), "")
            points = []
            for row in table_rows[1:]:
                try:
                    timestamp = float(row.get(time_col, ""))
                    frequency = float(row.get(freq_col, ""))
                except (TypeError, ValueError):
                    continue
                if 20 <= frequency <= 80 and timestamp > 0:
                    points.append((timestamp, frequency))
            return points, {"time_column": time_col, "frequency_column": freq_col, "frequency_column_name": str(header.get(freq_col, "")), "rows": len(points)}
        except Exception as exc:
            return [], {"error": str(exc)[:240]}

    def correlate_enf_references(path, peak_frequency):
        import datetime
        search_roots = []
        if os.path.isdir(target_path):
            search_roots.append(target_path)
        search_roots.append(os.path.dirname(path))
        spreadsheets = []
        seen_paths = set()
        for root in search_roots:
            for candidate in glob.glob(os.path.join(root, "**", "*.xlsx"), recursive=True)[:80]:
                if candidate not in seen_paths and os.path.getsize(candidate) < 32 * 1024 * 1024:
                    seen_paths.add(candidate)
                    spreadsheets.append(candidate)
                if len(spreadsheets) >= 8:
                    break
        matches = []
        reference_rows = []
        for spreadsheet in spreadsheets:
            points, metadata = parse_xlsx_frequency_reference(spreadsheet)
            if len(points) < 2:
                continue
            crossings = []
            for (t1, f1), (t2, f2) in zip(points, points[1:]):
                if f1 == f2:
                    continue
                if (f1 - peak_frequency) * (f2 - peak_frequency) <= 0:
                    ratio = (peak_frequency - f1) / (f2 - f1)
                    timestamp = t1 + ratio * (t2 - t1)
                    rounded_timestamp = int(round(timestamp))
                    crossings.append({
                        "timestamp": rounded_timestamp,
                        "timestamp_utc": datetime.datetime.fromtimestamp(rounded_timestamp, datetime.timezone.utc).isoformat(),
                        "trend": "decreasing" if f2 < f1 else "increasing",
                        "frequency_before": round(f1, 8),
                        "frequency_after": round(f2, 8),
                    })
            steps = [points[index + 1][0] - points[index][0] for index in range(min(len(points) - 1, 200)) if points[index + 1][0] > points[index][0]]
            median_step = sorted(steps)[len(steps) // 2] if steps else 0
            reference_rows.append({"reference_file": spreadsheet, **metadata, "median_step_seconds": median_step, "crossing_count": len(crossings)})
            for crossing in crossings[:12]:
                matches.append({"reference_file": spreadsheet, "reference_median_step_seconds": median_step, **crossing})
        matches.sort(key=lambda row: (row.get("reference_median_step_seconds") or 999999, row.get("timestamp") or 0))
        return matches[:24], reference_rows

    def analyze_enf(samples, rate, path):
        import numpy as np
        if len(samples) < rate * 2:
            return {}
        window = np.hanning(len(samples))
        spectrum = np.abs(np.fft.rfft(samples * window))
        frequencies = np.fft.rfftfreq(len(samples), 1.0 / rate)
        maximum = float(np.max(spectrum)) + 1e-12
        candidates = []
        for nominal in (50.0, 60.0):
            mask = (frequencies >= nominal - 5.0) & (frequencies <= nominal + 5.0)
            if not np.any(mask):
                continue
            band_freqs = frequencies[mask]
            band_power = spectrum[mask]
            order = np.argsort(band_power)[-5:][::-1]
            peaks = [{"frequency_hz": round(float(band_freqs[index]), 5), "relative_power": round(float(band_power[index] / maximum), 5)} for index in order]
            candidates.append({"nominal_hz": nominal, "peaks": peaks, "peak_frequency_hz": peaks[0]["frequency_hz"], "peak_relative_power": peaks[0]["relative_power"]})
        if not candidates:
            return {}
        best = max(candidates, key=lambda row: row.get("peak_relative_power") or 0)
        peak_frequency = float(best.get("peak_frequency_hz") or 0)
        series = []
        window_seconds = 2.0
        width = int(rate * window_seconds)
        if width >= 256 and len(samples) >= width:
            nominal = float(best.get("nominal_hz") or 50.0)
            low = nominal - 1.5
            high = nominal + 1.5
            for start in range(0, min(len(samples) - width + 1, int(rate * 360)), width):
                segment = samples[start:start + width] * np.hanning(width)
                segment_spectrum = np.abs(np.fft.rfft(segment))
                segment_freqs = np.fft.rfftfreq(width, 1.0 / rate)
                mask = (segment_freqs >= low) & (segment_freqs <= high)
                if not np.any(mask):
                    continue
                local_freqs = segment_freqs[mask]
                local_power = segment_spectrum[mask]
                index = int(np.argmax(local_power))
                series.append({"offset_seconds": round(start / rate, 3), "frequency_hz": round(float(local_freqs[index]), 4), "relative_power": round(float(local_power[index] / (float(np.max(segment_spectrum)) + 1e-12)), 4)})
        csv_path = ""
        if series:
            csv_path = os.path.join(output_dir, f"enf_series_{os.path.basename(path)}.csv".replace("/", "_"))
            with open(csv_path, "w", encoding="utf-8") as handle:
                handle.write("offset_seconds,frequency_hz,relative_power\n")
                for item in series:
                    handle.write(f"{item['offset_seconds']},{item['frequency_hz']},{item['relative_power']}\n")
        matches, references = correlate_enf_references(path, peak_frequency)
        return {
            "enf_nominal_hz": best.get("nominal_hz"),
            "enf_peak_frequency_hz": peak_frequency,
            "enf_peak_relative_power": best.get("peak_relative_power"),
            "enf_peak_candidates": candidates,
            "enf_frequency_series": series[:180],
            "enf_series_csv": csv_path,
            "enf_timestamp_candidates": matches,
            "enf_frequency_references": references,
            "enf_manual_next_step": "Electric Network Frequency analysis recovered the dominant mains-frequency trace. Compare enf_series_csv or the precise whole-file peak with a reference grid-frequency dataset; when a sibling XLSX reference is present, interpolated timestamp candidates are already supplied with trend and before/after frequencies.",
        }

    def export_audio_activity_segments(path, samples, rate):
        """Export bounded activity regions so analysts can listen without scrubbing noise."""
        import wave
        import numpy as np
        if len(samples) < rate // 2:
            return []
        frame = max(128, int(rate * 0.05))
        count = len(samples) // frame
        if count < 4:
            return []
        frames = samples[:count * frame].reshape(count, frame)
        rms = np.sqrt(np.mean(frames * frames, axis=1))
        noise = float(np.percentile(rms, 35))
        threshold = max(noise * 2.2, float(np.percentile(rms, 90)) * 0.18, 0.002)
        active = rms >= threshold
        segments = []
        start = None
        last_active = None
        max_gap = int(0.35 / 0.05)
        for index, is_active in enumerate(active):
            if is_active:
                if start is None:
                    start = index
                last_active = index
            elif start is not None and last_active is not None and index - last_active > max_gap:
                segments.append((start, last_active + 1))
                start = None
                last_active = None
        if start is not None and last_active is not None:
            segments.append((start, last_active + 1))
        rows = []
        safe_name = os.path.basename(path).replace("/", "_")
        window = np.hanning(frame)
        for segment_index, (first, last) in enumerate(segments[:30]):
            duration = (last - first) * frame / rate
            if duration < 0.25:
                continue
            pad = int(rate * 0.08)
            sample_start = max(0, first * frame - pad)
            sample_end = min(len(samples), last * frame + pad)
            segment = samples[sample_start:sample_end]
            output = os.path.join(output_dir, f"audio_segment{segment_index}_{safe_name}.wav")
            pcm = np.clip(segment * 32767.0, -32768, 32767).astype("<i2")
            with wave.open(output, "wb") as handle:
                handle.setnchannels(1)
                handle.setsampwidth(2)
                handle.setframerate(rate)
                handle.writeframes(pcm.tobytes())
            spectral_rows = []
            usable = len(segment) // frame
            if usable:
                spectrum = np.abs(np.fft.rfft(segment[:usable * frame].reshape(usable, frame) * window, axis=1)).mean(axis=0)
                freqs = np.fft.rfftfreq(frame, 1 / rate)
                total = float(spectrum.sum()) or 1.0
                low_ratio = float(spectrum[(freqs >= 80) & (freqs <= 1500)].sum() / total)
                mid_ratio = float(spectrum[(freqs >= 1500) & (freqs <= 7000)].sum() / total)
                peak_frequency = float(freqs[int(np.argmax(spectrum))]) if len(spectrum) else 0.0
            else:
                low_ratio = mid_ratio = peak_frequency = 0.0
            kind = "voice_or_wideband"
            if mid_ratio > low_ratio * 1.4 and peak_frequency > 1200:
                kind = "tone_or_modem_like"
            rows.append({
                "path": output,
                "segment_index": segment_index,
                "start_seconds": round(sample_start / rate, 4),
                "end_seconds": round(sample_end / rate, 4),
                "duration_seconds": round((sample_end - sample_start) / rate, 4),
                "kind": kind,
                "low_band_ratio": round(low_ratio, 4),
                "mid_band_ratio": round(mid_ratio, 4),
                "peak_frequency_hz": round(peak_frequency, 2),
            })
        return rows

    def export_xy_oscilloscope(path):
        """Render stereo L/R as XY oscilloscope tiles for visual manual reading."""
        info = ffprobe_info(path)
        streams = info.get("streams") or []
        audio_stream = next((item for item in streams if item.get("codec_type") == "audio"), {})
        if int(audio_stream.get("channels") or 0) < 2:
            return {}
        if shutil.which("ffmpeg") is None:
            return {}
        import numpy as np
        rate = 48000
        command = ["ffmpeg", "-v", "error", "-t", "90", "-i", path, "-vn", "-ac", "2", "-ar", str(rate), "-f", "s16le", "-"]
        completed = subprocess.run(command, capture_output=True, timeout=30)
        if completed.returncode != 0 or len(completed.stdout) < rate * 4:
            return {}
        data = np.frombuffer(completed.stdout, dtype=np.int16).astype(np.float32) / 32768.0
        if len(data) % 2:
            data = data[:-1]
        stereo = data.reshape((-1, 2))
        duration = len(stereo) / rate
        if duration < 0.5:
            return {}
        safe = os.path.basename(path).replace("/", "_")
        tile_dir = os.path.join(output_dir, f"xyscope_{safe}")
        os.makedirs(tile_dir, exist_ok=True)
        window = rate
        tile_count = min(40, int(np.ceil(len(stereo) / window)))
        tile_rows = []
        tile_size = 260
        for tile_index in range(tile_count):
            segment = stereo[tile_index * window:min(len(stereo), (tile_index + 1) * window)]
            if len(segment) < rate // 10:
                continue
            peak = float(np.max(np.abs(segment))) or 1.0
            if peak < 0.01:
                continue
            stride = max(1, len(segment) // 2200)
            points = segment[::stride]
            image = Image.new("RGB", (tile_size, tile_size), (2, 8, 4))
            draw = ImageDraw.Draw(image)
            margin = 12
            scale = (tile_size - margin * 2) / 2.2
            center = tile_size / 2
            xy = []
            for left, right in points:
                x = center + float(left) * scale
                y = center - float(right) * scale
                xy.append((x, y))
            if len(xy) > 1:
                draw.line(xy, fill=(70, 255, 130), width=1)
                if len(xy) < 1500:
                    draw.point(xy, fill=(150, 255, 180))
            draw.rectangle((0, 0, tile_size - 1, tile_size - 1), outline=(40, 120, 70))
            draw.text((6, 5), f"{tile_index}s", fill=(180, 255, 190))
            tile_path = os.path.join(tile_dir, f"xy_{tile_index:02d}.png")
            image.save(tile_path)
            tile_rows.append({"index": tile_index, "start_seconds": float(tile_index), "end_seconds": round(min(len(stereo), (tile_index + 1) * window) / rate, 3), "path": tile_path, "peak": round(peak, 4)})
        if not tile_rows:
            return {}
        columns = 5
        rows_count = int(np.ceil(len(tile_rows) / columns))
        sheet = Image.new("RGB", (columns * tile_size, rows_count * tile_size), (0, 0, 0))
        for index, item in enumerate(tile_rows):
            with Image.open(item["path"]) as tile:
                sheet.paste(tile, ((index % columns) * tile_size, (index // columns) * tile_size))
        sheet_path = os.path.join(output_dir, f"xyscope_contact_{safe}.png")
        sheet.save(sheet_path)
        return {
            "xy_oscilloscope_tiles": tile_rows[:80],
            "xy_oscilloscope_contact_sheet": sheet_path,
            "xy_oscilloscope_manual_next_step": "Open the XY oscilloscope contact sheet and individual one-second tiles visually. Stereo vector-scope writing is preserved as shapes rather than guessed by OCR; read characters tile by tile, using brightness/persistence as needed.",
        }

    def decode_radio_modes(path, samples, rate):
        """Run bundled multimon-ng/minimodem decoders and preserve raw outputs."""
        if len(samples) / max(1, rate) > 300:
            return {}
        root = os.environ.get("MACDFIR_TOOLCHAIN_ROOT", os.path.expanduser("~/.macdfir/toolchain"))
        multimon = os.path.join(root, "binaries", "radio-multimon", "multimon-ng")
        minimodem = os.path.join(root, "binaries", "minimodem", "minimodem")
        if not os.path.exists(multimon):
            multimon = shutil.which("multimon-ng") or ""
        if not os.path.exists(minimodem):
            minimodem = shutil.which("minimodem") or ""
        if not multimon and not minimodem:
            return {}
        import wave
        import numpy as np
        safe = os.path.basename(path).replace("/", "_")
        pcm_bytes = (np.clip(samples, -1.0, 1.0) * 32767).astype("<i2").tobytes()
        wav_path = os.path.join(output_dir, f"radio_input_{safe}.wav")
        try:
            with wave.open(wav_path, "wb") as handle:
                handle.setnchannels(1)
                handle.setsampwidth(2)
                handle.setframerate(rate)
                handle.writeframes(pcm_bytes)
        except Exception:
            return {}
        rows = []
        exported = []
        if multimon:
            modes = ["POCSAG512", "POCSAG1200", "POCSAG2400", "FLEX", "EAS", "UFSK1200", "CLIPFSK", "FMSFSK", "AFSK1200", "AFSK2400", "AFSK2400_2", "AFSK2400_3", "HAPN4800", "FSK9600", "ZVEI1", "ZVEI2", "ZVEI3", "DZVEI", "PZVEI", "EEA", "EIA", "CCIR"]
            command = [multimon]
            for mode_name in modes:
                command.extend(["-a", mode_name])
            command.append("-")
            try:
                completed = subprocess.run(command, input=pcm_bytes, capture_output=True, timeout=45)
                output_text = completed.stdout.decode("utf-8", "replace")
                output_path = os.path.join(output_dir, f"multimon_{safe}.txt")
                with open(output_path, "w", encoding="utf-8", errors="replace") as handle:
                    handle.write(output_text)
                    if completed.stderr:
                        handle.write("\nSTDERR\n" + completed.stderr.decode("utf-8", "replace")[:2000])
                exported.append(output_path)
                meaningful = []
                for line in output_text.splitlines():
                    stripped = line.strip()
                    if not stripped or stripped.startswith("Enabled demodulators") or stripped.startswith("multimon-ng "):
                        continue
                    if ":" in stripped and len(stripped) > 8:
                        meaningful.append(stripped)
                rows.append({"decoder": "multimon-ng", "modes": modes, "meaningful_lines": meaningful[:80], "meaningful_line_count": len(meaningful), "output_path": output_path, "exit_code": completed.returncode})
            except Exception as exc:
                rows.append({"decoder": "multimon-ng", "error": str(exc)[:200]})
        if minimodem:
            for baud in ("300", "600", "1200", "2400", "4800", "9600", "rtty", "tdd"):
                try:
                    completed = subprocess.run([minimodem, "--rx", "-q", "-f", wav_path, str(baud)], capture_output=True, timeout=25)
                    payload = completed.stdout or b""
                    if not payload:
                        continue
                    printable_count = sum(1 for byte in payload[:4096] if byte in printable)
                    printable_ratio = printable_count / max(1, min(len(payload), 4096))
                    strings_found = [match.group(0).decode("utf-8", "replace") for match in re.finditer(rb"[ -~]{6,}", payload[:1024 * 1024])]
                    output_path = os.path.join(output_dir, f"minimodem_{baud}_{safe}.bin")
                    with open(output_path, "wb") as handle:
                        handle.write(payload)
                    exported.append(output_path)
                    rows.append({
                        "decoder": "minimodem",
                        "baud_mode": baud,
                        "byte_count": len(payload),
                        "sha256": __import__("hashlib").sha256(payload).hexdigest(),
                        "printable_ratio": round(printable_ratio, 4),
                        "ascii_strings": strings_found[:20],
                        "output_path": output_path,
                        "exit_code": completed.returncode,
                        "plausible": bool((printable_ratio > 0.75 and len(payload) >= 8) or any("{" in item and "}" in item for item in strings_found)),
                    })
                except Exception as exc:
                    rows.append({"decoder": "minimodem", "baud_mode": baud, "error": str(exc)[:200]})
        if not rows:
            return {}
        return {
            "radio_decode_input_wav": wav_path,
            "radio_decode_results": rows[:80],
            "radio_decode_exports": exported[:80],
            "radio_decode_manual_next_step": "Inspect multimon text output and minimodem raw .bin exports. Raw demodulator output is preserved even when noisy; compare printable ratio, strings, checksums and baud-rate variants before treating decoded bytes as meaningful.",
        }

    def audio_features(path):
        import numpy as np
        pcm = decode_pcm(path)
        row = {"file": path, "media_kind": "audio", **ffprobe_info(path)}
        apply_container_tag_candidates(row)
        if len(pcm) < 2048:
            row["error"] = row.get("error") or "无法解码足够音频样本"
            return row
        samples = np.frombuffer(pcm, dtype=np.int16).astype(np.float32) / 32768.0
        row["decoded_samples"] = int(len(samples))
        row["rms_energy"] = round(float(np.sqrt(np.mean(samples * samples))), 8)
        row["peak_amplitude"] = round(float(np.max(np.abs(samples))), 8)
        try:
            activity_rows = export_audio_activity_segments(path, samples, 22050)
            if activity_rows:
                row["audio_activity_segments"] = activity_rows
                row["audio_activity_manual_next_step"] = "Listen to exported audio_activity segment WAV files in order; they isolate voice/modem-like activity from silence so manual transcription does not require scrubbing the full evidence audio."
        except Exception as exc:
            row["audio_activity_error"] = str(exc)[:300]
        try:
            row.update(export_xy_oscilloscope(path))
        except Exception as exc:
            row["xy_oscilloscope_error"] = str(exc)[:300]
        try:
            row.update(decode_radio_modes(path, samples, 22050))
        except Exception as exc:
            row["radio_decode_error"] = str(exc)[:300]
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
            try:
                with Image.open(spec_path) as spectrogram_image:
                    spectrogram_texts = analyze_ocr(spec_path, spectrogram_image)
                if spectrogram_texts:
                    row["spectrogram_ocr_text"] = spectrogram_texts
                    row["spectrogram_ocr_text_joined"] = "\n".join(spectrogram_texts)[:4000]
                enhanced = analyze_spectrogram_text(spec_path)
                if enhanced:
                    row["spectrogram_ocr_enhanced"] = enhanced
                    row["spectrogram_ocr_corrected_candidates"] = sorted({candidate for item in enhanced for candidate in item.get("corrected_candidates", [])})[:40]
            except Exception:
                pass
            bands = np.array_split(np.mean(spectrum, axis=0), 32)
            band_means = np.array([float(np.mean(part)) for part in bands])
            band_hash = ''.join('1' if value >= float(np.mean(band_means)) else '0' for value in band_means)
            row["audio_band_hash"] = band_hash
        tone_rows = tone_nibble_candidates(samples, 22050)
        if tone_rows:
            row["tone_nibble_candidates"] = tone_rows
        try:
            row.update(decode_two_tone_bitstream(path))
        except Exception as exc:
            row["two_tone_bitstream_error"] = str(exc)[:300]
        try:
            row.update(decode_dual_tone_nibbles(path))
        except Exception as exc:
            row["dual_tone_nibble_error"] = str(exc)[:300]
        row.update(decode_dtmf(samples, 22050))
        row.update(decode_morse_audio(samples, 22050))
        try:
            row.update(analyze_enf(samples, 22050, path))
        except Exception as exc:
            row["enf_error"] = str(exc)[:300]
        try:
            sstv_rows = decode_sstv_images(path)
            if sstv_rows:
                row["sstv_images"] = sstv_rows
                row["sstv_manual_next_step"] = "Open each exported sstv_ PNG visually before trusting OCR. SSTV decoding often recovers the image correctly while OCR drops underscores, punctuation, or mixed-case distinctions."
        except Exception as exc:
            row["sstv_error"] = str(exc)[:300]
        try:
            bitplane_rows = analyze_audio_bitplanes(path)
            if bitplane_rows:
                row["audio_bitplane_candidates"] = bitplane_rows
        except Exception as exc:
            row["audio_bitplane_error"] = str(exc)[:300]
        try:
            row.update(analyze_steghide(path, None, []))
        except Exception as exc:
            row["steghide_error"] = str(exc)[:300]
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

    def analyze_mp4_atoms(path):
        """Inventory ISO-BMFF atoms and export hidden free/skip/uuid payloads."""
        if not path.lower().endswith((".mp4", ".mov", ".m4v", ".3gp", ".3gpp")):
            return {}
        try:
            data = open(path, "rb").read()
        except Exception:
            return {}
        if len(data) < 16 or data[4:8] != b"ftyp":
            return {}
        atoms = []
        offset = 0
        while offset + 8 <= len(data) and len(atoms) < 300:
            try:
                size32 = struct.unpack(">I", data[offset:offset + 4])[0]
                atom_type = data[offset + 4:offset + 8].decode("latin1", "replace")
                header = 8
                if size32 == 1:
                    if offset + 16 > len(data):
                        break
                    size = struct.unpack(">Q", data[offset + 8:offset + 16])[0]
                    header = 16
                elif size32 == 0:
                    size = len(data) - offset
                else:
                    size = size32
            except Exception:
                break
            if size < header or offset + size > len(data):
                atoms.append({"offset": offset, "type": atom_type, "size": size32, "invalid": True})
                break
            atoms.append({"offset": offset, "type": atom_type, "size": size, "header_size": header, "payload_size": size - header})
            offset += size
            if size32 == 0:
                break
        trailing_size = max(0, len(data) - offset)
        safe = os.path.basename(path).replace("/", "_")
        inventory_path = os.path.join(output_dir, f"mp4_atoms_{safe}.json")
        try:
            with open(inventory_path, "w", encoding="utf-8") as handle:
                json.dump({"atoms": atoms, "trailing_size": trailing_size, "file_size": len(data)}, handle, ensure_ascii=False, indent=2)
        except Exception:
            inventory_path = ""
        suspicious = []
        magic_signatures = [
            (b"\x7fELF", "elf"), (b"MZ", "pe"), (b"PK\x03\x04", "zip"), (b"\x1f\x8b\x08", "gzip"),
            (b"7z\xbc\xaf", "7z"), (b"Rar!\x1a\x07", "rar"), (b"%PDF-", "pdf"), (b"SQLite format 3\0", "sqlite"),
        ]
        for atom in atoms:
            atom_type = atom.get("type", "")
            if atom_type not in {"free", "skip", "uuid", "wide"} or atom.get("invalid"):
                continue
            start = int(atom["offset"]) + int(atom.get("header_size", 8))
            size = int(atom.get("payload_size", 0))
            if size <= 0 or size > 64 * 1024 * 1024:
                continue
            payload = data[start:start + size]
            nonzero = sum(1 for byte in payload[: min(len(payload), 1024 * 1024)] if byte)
            nonzero_ratio = nonzero / max(1, min(len(payload), 1024 * 1024))
            text_strings = [match.group(0).decode("utf-8", "replace") for match in re.finditer(rb"[ -~]{6,}", payload[: min(len(payload), 2 * 1024 * 1024)])]
            hits = []
            for signature, kind in magic_signatures:
                position = payload.find(signature)
                if position >= 0:
                    hits.append({"kind": kind, "offset_in_payload": position})
            item = {
                "atom_type": atom_type,
                "atom_offset": atom["offset"],
                "payload_size": size,
                "sha256": __import__("hashlib").sha256(payload).hexdigest(),
                "nonzero_ratio": round(nonzero_ratio, 5),
                "ascii_strings": text_strings[:20],
                "embedded_magic": hits[:10],
            }
            exported_any = False
            if nonzero_ratio > 0.005 or text_strings or hits:
                payload_path = os.path.join(output_dir, f"mp4_{atom_type}_{atom['offset']:x}_{safe}.bin")
                with open(payload_path, "wb") as handle:
                    handle.write(payload)
                item["payload_path"] = payload_path
                exported_any = True
            hex_rows = []
            for match in re.finditer(rb"(?<![0-9a-fA-F])([0-9a-fA-F]{32,4096})(?![0-9a-fA-F])", payload[:2 * 1024 * 1024]):
                hex_text = match.group(1)
                if len(hex_text) % 2:
                    hex_text = hex_text[:-1]
                if len(hex_text) < 32:
                    continue
                try:
                    decoded = __import__("binascii").unhexlify(hex_text)
                except Exception:
                    continue
                decoded_hits = []
                for signature, kind in magic_signatures:
                    position = decoded.find(signature)
                    if position >= 0:
                        decoded_hits.append({"kind": kind, "offset_in_decoded": position})
                printable_count = sum(1 for byte in decoded[:4096] if byte in printable)
                row = {
                    "offset_in_payload": match.start(1),
                    "hex_length": len(hex_text),
                    "decoded_size": len(decoded),
                    "decoded_sha256": __import__("hashlib").sha256(decoded).hexdigest(),
                    "decoded_magic": decoded_hits,
                    "decoded_printable_ratio": round(printable_count / max(1, min(len(decoded), 4096)), 4),
                }
                if decoded_hits or len(decoded) <= 4096 or row["decoded_printable_ratio"] > 0.7:
                    decoded_path = os.path.join(output_dir, f"mp4hex_{atom['offset']:x}_{match.start(1):x}_{safe}.bin")
                    with open(decoded_path, "wb") as handle:
                        handle.write(decoded)
                    row["decoded_path"] = decoded_path
                    exported_any = True
                hex_rows.append(row)
                if len(hex_rows) >= 12:
                    break
            if hex_rows:
                item["hex_payloads"] = hex_rows
            if exported_any or nonzero_ratio > 0.005:
                suspicious.append(item)
        result_row = {
            "mp4_atom_count": len(atoms),
            "mp4_atoms": atoms[:120],
            "mp4_atom_inventory": inventory_path,
            "mp4_trailing_bytes_after_atoms": trailing_size,
        }
        if trailing_size:
            trailing_path = os.path.join(output_dir, f"mp4_trailing_{safe}.bin")
            try:
                with open(trailing_path, "wb") as handle:
                    handle.write(data[offset:])
                result_row["mp4_trailing_path"] = trailing_path
            except Exception:
                pass
        if suspicious:
            result_row["mp4_hidden_atom_payloads"] = suspicious[:40]
            result_row["mp4_atom_manual_next_step"] = "Inspect mp4 atom inventory and exported free/skip/uuid payloads. Nonzero filler atoms and trailing bytes are preserved as manual intermediates; validate embedded text, hex-decoded ELF/PE/archive headers, and payload offsets before executing anything."
        return result_row

    def video_features(path):
        row = {"file": path, "media_kind": "video", **ffprobe_info(path)}
        apply_container_tag_candidates(row)
        try:
            row.update(analyze_mp4_atoms(path))
        except Exception as exc:
            row["mp4_atom_error"] = str(exc)[:300]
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

    def complex_iq_features(path):
        """Demodulate simple complex64 FSK IQ captures and preserve RF intermediates."""
        import numpy as np
        row = {"file": path, "media_kind": "complex_iq"}
        try:
            stat = os.stat(path)
            row["size_bytes"] = stat.st_size
            with open(path, "rb") as handle:
                row["sha256"] = hashlib.sha256(handle.read()).hexdigest()
            if stat.st_size < 8192 or stat.st_size % 8:
                row["error"] = "complex64 IQ size must be a multiple of 8 bytes"
                return row
            max_samples = min(stat.st_size // 8, 12_000_000)
            iq = np.fromfile(path, dtype=np.complex64, count=max_samples)
            if len(iq) < 2048:
                row["error"] = "too few complex IQ samples"
                return row
            magnitude = np.abs(iq)
            row["complex64_samples"] = int(len(iq))
            row["mean_magnitude"] = round(float(np.mean(magnitude)), 6)
            row["peak_magnitude"] = round(float(np.max(magnitude)), 6)
            phase_delta = np.angle(iq[1:] * np.conj(iq[:-1]))
            signs = np.sign(phase_delta)
            transitions = np.flatnonzero(signs[1:] != signs[:-1])
            if len(transitions) < 8:
                row["error"] = "too few frequency transitions for FSK demodulation"
                return row
            diffs = np.diff(transitions)
            usable_diffs = diffs[(diffs >= 16) & (diffs <= 8000)]
            if len(usable_diffs) < 4:
                row["error"] = "no stable symbol transition spacing"
                return row
            histogram = np.bincount(usable_diffs, minlength=8001)
            ordered = sorted([(int(count), period) for period, count in enumerate(histogram) if count], reverse=True)[:16]
            best_count, samples_per_symbol = ordered[0]
            for count, period in ordered[:6]:
                for divisor in (2, 3, 4, 5):
                    smaller = period // divisor
                    if period % divisor == 0 and smaller >= 16 and histogram[smaller] >= max(3, int(count * 0.35)):
                        if smaller < samples_per_symbol:
                            samples_per_symbol = smaller
                            best_count = int(histogram[smaller])
            if samples_per_symbol < 16:
                row["error"] = "invalid symbol period"
                return row
            usable_symbols = min(600, (len(phase_delta) - samples_per_symbol) // samples_per_symbol)
            if usable_symbols < 8:
                row["error"] = "capture too short for symbol alignment"
                return row
            offset_scores = []
            offset_step = max(1, samples_per_symbol // 250)
            for offset in range(0, samples_per_symbol, offset_step):
                count = min(usable_symbols, (len(phase_delta) - offset) // samples_per_symbol)
                if count < 8:
                    continue
                framed = phase_delta[offset:offset + count * samples_per_symbol].reshape(count, samples_per_symbol)
                center = framed[:, samples_per_symbol // 4:(samples_per_symbol * 3) // 4].mean(axis=1)
                offset_scores.append((float(np.mean(np.abs(center))), offset))
            if not offset_scores:
                row["error"] = "could not align FSK symbols"
                return row
            alignment_score, symbol_offset = max(offset_scores)
            symbol_count = (len(phase_delta) - symbol_offset) // samples_per_symbol
            symbol_count = min(symbol_count, 200_000)
            framed = phase_delta[symbol_offset:symbol_offset + symbol_count * samples_per_symbol].reshape(symbol_count, samples_per_symbol)
            center_phase = framed[:, samples_per_symbol // 4:(samples_per_symbol * 3) // 4].mean(axis=1)
            bits = (center_phase > 0).astype(np.uint8)
            safe = os.path.basename(path).replace("/", "_")
            candidate_rows = []
            best_candidate = None
            for bit_drop in range(8):
                shifted = bits[bit_drop:]
                padding = (-len(shifted)) % 8
                packed_bits = np.concatenate([shifted, np.zeros(padding, dtype=np.uint8)]) if padding else shifted
                candidate_payload = np.packbits(packed_bits).tobytes()
                marker_hits = sum(candidate_payload.find(marker) >= 0 for marker in (b"---DATA_START---", b"DATA_START", b"<START>"))
                preamble_hits = sum(1 for byte in candidate_payload[:64] if byte == 0x55)
                preview = candidate_payload[:512]
                printable_ratio = sum(32 <= byte <= 126 or byte in (9, 10, 13) for byte in preview) / max(1, len(preview))
                score = printable_ratio + marker_hits * 2.0 + (preamble_hits / 64.0) * 0.3
                candidate_path = os.path.join(output_dir, f"iqfsk_payload_shift{bit_drop}_{safe}.bin")
                with open(candidate_path, "wb") as handle:
                    handle.write(candidate_payload)
                candidate_row = {
                    "bit_drop": bit_drop,
                    "path": candidate_path,
                    "sha256": hashlib.sha256(candidate_payload).hexdigest(),
                    "printable_ratio_first512": round(printable_ratio, 4),
                    "marker_hits": marker_hits,
                    "preamble_0x55_first64": preamble_hits,
                    "score": round(score, 4),
                }
                candidate_rows.append(candidate_row)
                if best_candidate is None or score > best_candidate[0]:
                    best_candidate = (score, bit_drop, candidate_payload, candidate_path)
            payload = best_candidate[2]
            payload_path = os.path.join(output_dir, f"iqfsk_payload_{safe}.bin")
            bits_path = os.path.join(output_dir, f"iqfsk_bits_{safe}.txt")
            with open(payload_path, "wb") as handle:
                handle.write(payload)
            with open(bits_path, "w", encoding="ascii") as handle:
                handle.write("".join(str(int(bit)) for bit in bits[:200000]))
            extracted_rows = []
            marker_pairs = [(b"---DATA_START---", b"---DATA_END---"), (b"DATA_START", b"DATA_END"), (b"<START>", b"<END>")]
            for start_marker, end_marker in marker_pairs:
                start = payload.find(start_marker)
                end = payload.find(end_marker, start + len(start_marker)) if start >= 0 else -1
                if start >= 0 and end > start:
                    extracted = payload[start + len(start_marker):end]
                    extracted_path = os.path.join(output_dir, f"iqfsk_extracted_{safe}.txt")
                    with open(extracted_path, "wb") as handle:
                        handle.write(extracted + b"\n")
                    frequencies = Counter(chr(byte) for byte in extracted if 32 <= byte <= 126)
                    extracted_rows.append({
                        "start_marker": start_marker.decode("ascii", "replace"),
                        "end_marker": end_marker.decode("ascii", "replace"),
                        "byte_offset": int(start),
                        "length": len(extracted),
                        "sha256": hashlib.sha256(extracted).hexdigest(),
                        "path": extracted_path,
                        "printable_preview": extracted[:500].decode("utf-8", "replace"),
                        "character_frequency_sorted": "".join(char for char, _ in frequencies.most_common()),
                        "character_frequency": dict(frequencies.most_common(80)),
                    })
                    break
            printable_count = sum(32 <= byte <= 126 or byte in (9, 10, 13) for byte in payload[:4096])
            row.update({
                "iq_format_assumed": "complex64 interleaved float32 little-endian",
                "fsk_samples_per_symbol": int(samples_per_symbol),
                "fsk_transition_peak_count": int(best_count),
                "fsk_symbol_offset": int(symbol_offset),
                "fsk_alignment_score": round(alignment_score, 6),
                "fsk_symbol_count": int(symbol_count),
                "fsk_bit_alignment_shift": int(best_candidate[1]),
                "fsk_bit_alignment_candidates": candidate_rows,
                "fsk_printable_ratio_first4k": round(printable_count / max(1, min(4096, len(payload))), 4),
                "iqfsk_payload_path": payload_path,
                "iqfsk_payload_sha256": hashlib.sha256(payload).hexdigest(),
                "iqfsk_bits_path": bits_path,
                "iqfsk_ascii_strings": [match.group(0).decode("ascii", "replace") for match in re.finditer(rb"[ -~]{6,}", payload)][:40],
                "iqfsk_marker_payloads": extracted_rows,
                "iqfsk_manual_next_step": "Inspect iqfsk_payload .bin, bit stream .txt and any marker-delimited extracted text. The complex64 sample rate is not encoded in the file, so samples-per-symbol and phase-sign decisions are reported rather than absolute baud/Hz; use character frequencies and marker content as manual hypotheses, not automatic plaintext truth.",
            })
            return row
        except Exception as exc:
            row["error"] = str(exc)[:500]
            return row

    def media_paths():
        if os.path.isfile(target_path):
            if target_path.lower().endswith((".complex", ".cf32", ".cfile", ".wav", ".mp3", ".flac", ".ogg", ".m4a", ".caf", ".aac", ".amr", ".wma", ".3gp", ".3gpp", ".wem", ".mp4", ".mov", ".avi", ".mkv", ".webm")):
                yield target_path
                return
            try:
                with open(target_path, "rb") as handle:
                    magic_kind = detect_magic_bytes(handle.read(4096))
                if magic_kind in {"wav", "mp3", "flac", "ogg", "mp4", "avi", "mkv", "webm"}:
                    yield target_path
                    return
            except Exception:
                pass
            return
        if os.path.isdir(target_path):
            for root, _, files in os.walk(target_path):
                for name in files:
                    if name.lower().endswith((".complex", ".cf32", ".cfile", ".wav", ".mp3", ".flac", ".ogg", ".m4a", ".caf", ".aac", ".amr", ".wma", ".3gp", ".3gpp", ".wem", ".mp4", ".mov", ".avi", ".mkv", ".webm")):
                        yield os.path.join(root, name)

    def detect_magic_bytes(data):
        signatures = [
            (b"\x89PNG\r\n\x1a\n", "png"), (b"\xff\xd8\xff", "jpeg"), (b"RIFF", "riff"),
            (b"ftyp", "mp4"), (b"GIF8", "gif"), (b"BM", "bmp"), (b"PK\x03\x04", "zip"),
            (b"%PDF-", "pdf"), (b"OggS", "ogg"), (b"fLaC", "flac"), (b"ID3", "mp3"),
        ]
        if len(data) >= 8 and data[4:8] == b"ftyp":
            return "mp4"
        for signature, kind in signatures:
            if data.startswith(signature):
                return kind
        if len(data) >= 12 and data[:4] == b"RIFF":
            return {"WAVE": "wav", "WEBP": "webp", "AVI ": "avi"}.get(data[8:12].decode("latin1", "replace"), "riff")
        return "unknown"

    def extension_media_kind(path):
        ext = os.path.splitext(path)[1].lower().lstrip(".")
        return {"jpg": "jpeg", "jpeg": "jpeg", "png": "png", "gif": "gif", "bmp": "bmp", "webp": "webp", "wav": "wav", "mp3": "mp3", "flac": "flac", "ogg": "ogg", "mp4": "mp4", "mov": "mp4", "avi": "avi", "mkv": "mkv", "webm": "webm", "zip": "zip", "pdf": "pdf"}.get(ext, ext or "unknown")

    def export_png_idat_stream(data, source_path, output_dir):
        if not data.startswith(b"\x89PNG\r\n\x1a\n"):
            return {}
        parts = []
        offset = 8
        chunk_count = 0
        while offset + 12 <= len(data) and chunk_count < 2000:
            try:
                length = struct.unpack(">I", data[offset:offset + 4])[0]
                ctype = data[offset + 4:offset + 8]
            except Exception:
                break
            payload = data[offset + 8:offset + 8 + length]
            if len(payload) != length:
                break
            if ctype == b"IDAT":
                parts.append(payload)
            offset += 12 + length
            chunk_count += 1
            if ctype == b"IEND":
                break
        if not parts:
            return {}
        joined = b"".join(parts)
        export_dir = os.path.join(output_dir, "png_compression_intermediates")
        os.makedirs(export_dir, exist_ok=True)
        export = os.path.join(export_dir, os.path.splitext(os.path.basename(str(source_path)))[0] + ".idat.zlib")
        with open(export, "wb") as export_handle:
            export_handle.write(joined)
        result = {"png_idat_parts": len(parts), "png_idat_compressed_size": len(joined), "png_idat_export": export, "png_idat_sha256": hashlib.sha256(joined).hexdigest()}
        try:
            decompressed = zlib.decompress(joined)
            result["png_idat_decompressed_size"] = len(decompressed)
        except Exception as exc:
            result["png_idat_decompress_error"] = str(exc)[:200]
        return result

    def png_text_chunks(data):
        import struct
        import zlib
        chunks = []
        if not data.startswith(b"\x89PNG\r\n\x1a\n"):
            return chunks
        offset = 8
        while offset + 12 <= len(data) and len(chunks) < 100:
            try:
                length = struct.unpack(">I", data[offset:offset + 4])[0]
                ctype = data[offset + 4:offset + 8]
            except Exception:
                break
            payload = data[offset + 8:offset + 8 + length]
            if len(payload) != length or length > 32 * 1024 * 1024:
                break
            item = {"type": ctype.decode("latin1", "replace"), "length": length}
            try:
                if ctype == b"tEXt" and b"\x00" in payload:
                    key, value = payload.split(b"\x00", 1)
                    item["keyword"] = key.decode("utf-8", "replace")
                    item["text"] = value.decode("utf-8", "replace")[:20000]
                elif ctype == b"zTXt" and b"\x00" in payload:
                    key, rest = payload.split(b"\x00", 1)
                    item["keyword"] = key.decode("utf-8", "replace")
                    if rest[:1] == b"\x00":
                        item["text"] = zlib.decompress(rest[1:]).decode("utf-8", "replace")[:20000]
                elif ctype == b"iTXt" and b"\x00" in payload:
                    parts = payload.split(b"\x00", 5)
                    item["keyword"] = parts[0].decode("utf-8", "replace")
                    compressed = len(parts) > 1 and parts[1] == b"\x01"
                    value = parts[-1]
                    if compressed:
                        value = zlib.decompress(value)
                    item["text"] = value.decode("utf-8", "replace")[:20000]
            except Exception as exc:
                item["decode_error"] = str(exc)[:200]
            chunks.append(item)
            offset += 12 + length
            if ctype == b"IEND":
                break
        return chunks

    def extract_generation_metadata(text):
        import re
        output = {}
        for pattern, key in [
            (r"(?:^|[\s,\\\"'])seed[\"']?\s*[:=]\s*(\d{1,20})", "seed"),
            (r"Steps:\s*(\d+)", "steps"),
            (r"Sampler:\s*([^,\n]+)", "sampler"),
            (r"CFG scale:\s*([0-9.]+)", "cfg_scale"),
            (r"Model:\s*([^,\n]+)", "model"),
            (r"Denoising strength:\s*([0-9.]+)", "denoising_strength"),
            (r"\\\"steps\\\":\s*(\d+)", "steps"),
            (r"\\\"cfg\\\":\s*([0-9.]+)", "cfg_scale"),
            (r"\\\"sampler_name\\\":\s*\\\"([^\\\"]+)", "sampler"),
        ]:
            match = re.search(pattern, text, re.I)
            if match and key not in output:
                output[key] = match.group(1)[:200]
        return output

    def byte_marker_hits(data):
        markers = [
            b"ContentProducer", b"c2pa", b"C2PA", b"jumbf", b"JUMBF", b"Stable Diffusion", b"stable diffusion",
            b"ComfyUI", b"comfyui", b"parameters", b"workflow", b"prompt", b"seed", b"Denoising strength",
            b"XIAOMI_CUSTOMIZE", b"ALGO_COMMON", b"hdrgm", b"adobe:ns:meta", b"xmp", b"photoshop", b"IPTC",
            b"AI-generated", b"AIGC", b"Generated by", b"DALL", b"Midjourney",
        ]
        hits = []
        lowered = data.lower()
        for marker in markers:
            needle = marker.lower()
            index = lowered.find(needle)
            if index >= 0:
                hits.append({"marker": marker.decode("utf-8", "replace"), "offset": index, "context": data[max(0, index - 80):index + 240].decode("utf-8", "replace")})
        return hits

    def visual_forensic_features(path, output_dir):
        features = {}
        try:
            import numpy as np
            with Image.open(path) as source:
                image = source.convert("RGB")
                width, height = image.size
                max_dimension = max(width, height)
                scale = 1.0
                if max_dimension > 1400:
                    scale = 1400.0 / max_dimension
                    image = image.resize((max(1, int(width * scale)), max(1, int(height * scale))))
                arr = np.asarray(image, dtype=np.uint8)
                gray = np.asarray(image.convert("L"), dtype=np.float32)
                # Error-level analysis: resave at a fixed JPEG quality and amplify local deltas.
                try:
                    import io
                    buffer = io.BytesIO()
                    image.save(buffer, "JPEG", quality=92)
                    buffer.seek(0)
                    resaved = Image.open(buffer).convert("RGB")
                    delta = np.abs(np.asarray(image, dtype=np.int16) - np.asarray(resaved, dtype=np.int16)).max(axis=2)
                    amplified = np.clip(delta * 10, 0, 255).astype(np.uint8)
                    safe = os.path.basename(path).replace("/", "_")
                    ela_path = os.path.join(output_dir, f"ela_{safe}.png")
                    Image.fromarray(amplified, "L").save(ela_path)
                    features["ela_path"] = ela_path
                    features["ela_mean_delta"] = round(float(np.mean(delta)), 4)
                    features["ela_p99_delta"] = round(float(np.percentile(delta, 99)), 4)
                except Exception as exc:
                    features["ela_error"] = str(exc)[:200]
                # Grid statistics expose local compression/texture anomalies for review.
                grid_rows, grid_cols = 8, 8
                cell_h = max(1, gray.shape[0] // grid_rows)
                cell_w = max(1, gray.shape[1] // grid_cols)
                stats = []
                for gy in range(grid_rows):
                    for gx in range(grid_cols):
                        cell = gray[gy * cell_h:(gy + 1) * cell_h, gx * cell_w:(gx + 1) * cell_w]
                        if cell.size == 0:
                            continue
                        hist = np.histogram(cell, bins=16, range=(0, 256))[0].astype(np.float32) / cell.size
                        entropy = float(-np.sum(hist[hist > 0] * np.log2(hist[hist > 0])))
                        stats.append({"cell": gy * grid_cols + gx, "std": float(np.std(cell)), "entropy": entropy, "mean": float(np.mean(cell))})
                if stats:
                    std_values = np.array([item["std"] for item in stats])
                    entropy_values = np.array([item["entropy"] for item in stats])
                    for item in stats:
                        item["std_z"] = float((item["std"] - std_values.mean()) / (std_values.std() + 1e-6))
                        item["entropy_z"] = float((item["entropy"] - entropy_values.mean()) / (entropy_values.std() + 1e-6))
                        item["std"] = round(item["std"], 3)
                        item["entropy"] = round(item["entropy"], 3)
                        item["mean"] = round(item["mean"], 3)
                        item["std_z"] = round(item["std_z"], 3)
                        item["entropy_z"] = round(item["entropy_z"], 3)
                    review = sorted(stats, key=lambda item: max(abs(item["std_z"]), abs(item["entropy_z"])), reverse=True)[:8]
                    features["block_grid"] = {"rows": grid_rows, "cols": grid_cols, "method": "8x8 grayscale std/entropy z-score", "review_cells": review}
                # Detect repeated non-flat 16x16 tiles using an 8x8 average hash.
                tile = 16
                step = 8
                if gray.shape[0] >= tile * 4 and gray.shape[1] >= tile * 4:
                    exact_groups = {}
                    for y in range(0, gray.shape[0] - tile + 1, step):
                        for x in range(0, gray.shape[1] - tile + 1, step):
                            block = arr[y:y + tile, x:x + tile]
                            std = float(np.std(block))
                            if std < 8:
                                continue
                            exact_groups.setdefault(block.tobytes(), []).append((x, y, std))
                    exact_candidates = []
                    for positions in exact_groups.values():
                        filtered = []
                        for x, y, std in positions:
                            if not any(abs(x - ox) < tile and abs(y - oy) < tile for ox, oy, _ in filtered):
                                filtered.append((x, y, std))
                        if len(filtered) >= 2:
                            spread = max(pos[0] for pos in filtered) - min(pos[0] for pos in filtered) + max(pos[1] for pos in filtered) - min(pos[1] for pos in filtered)
                            if spread >= tile * 2:
                                exact_candidates.append({"occurrences": [{"x": x / scale, "y": y / scale, "std": round(std, 2)} for x, y, std in filtered[:8]], "occurrence_count": len(filtered), "spread_px": round(spread / scale, 1)})
                    exact_candidates.sort(key=lambda item: (item["occurrence_count"], item["spread_px"]), reverse=True)
                    if exact_candidates:
                        features["exact_duplicate_region_candidates"] = exact_candidates[:8]
                        features["exact_duplicate_region_note"] = "byte-identical non-flat image tiles are strong copy-move review evidence"
                    groups = {}
                    for y in range(0, gray.shape[0] - tile + 1, step):
                        for x in range(0, gray.shape[1] - tile + 1, step):
                            block = gray[y:y + tile, x:x + tile]
                            std = float(np.std(block))
                            if std < 8:
                                continue
                            small = np.asarray(Image.fromarray(block.astype(np.uint8)).resize((8, 8)), dtype=np.float32)
                            bits = small >= float(small.mean())
                            key = 0
                            for bit in bits.reshape(-1):
                                key = (key << 1) | int(bit)
                            groups.setdefault(key, []).append((x, y, std))
                    candidates = []
                    for key, positions in groups.items():
                        filtered = []
                        for x, y, std in positions:
                            if not any(abs(x - ox) < tile and abs(y - oy) < tile for ox, oy, _ in filtered):
                                filtered.append((x, y, std))
                        if len(filtered) >= 2:
                            spread = max(pos[0] for pos in filtered) - min(pos[0] for pos in filtered) + max(pos[1] for pos in filtered) - min(pos[1] for pos in filtered)
                            if spread >= tile * 2:
                                candidates.append({"hash": f"{key:016x}", "occurrences": [{"x": x / scale, "y": y / scale, "std": round(std, 2)} for x, y, std in filtered[:8]], "occurrence_count": len(filtered), "spread_px": round(spread / scale, 1)})
                    candidates.sort(key=lambda item: (item["occurrence_count"], item["spread_px"]), reverse=True)
                    if candidates:
                        features["duplicate_region_candidates"] = candidates[:8]
                        features["duplicate_region_note"] = "perceptual tile matches are review candidates, not standalone proof of cloning"
        except Exception as exc:
            features["visual_analysis_error"] = str(exc)[:300]
        return features

    def mp4_stco_forensics(path, data):
        import struct
        if detect_magic_bytes(data[:4096]) != "mp4" or len(data) > 512 * 1024 * 1024:
            return {}
        positions = []
        start = 0
        while True:
            index = data.find(b"stco", start)
            if index < 0:
                break
            positions.append(index)
            start = index + 4
            if len(positions) >= 12:
                break
        if not positions:
            return {}
        best = None
        tables = []
        for index in positions:
            if index + 12 > len(data):
                continue
            try:
                count = struct.unpack(">I", data[index + 8:index + 12])[0]
            except Exception:
                continue
            if not 0 < count <= 200000 or index + 12 + count * 4 > len(data):
                continue
            offsets = [struct.unpack(">I", data[index + 12 + item * 4:index + 16 + item * 4])[0] for item in range(count)]
            valid = sum(0 < value < len(data) for value in offsets)
            monotonic = sum(1 for pos in range(1, len(offsets)) if offsets[pos] >= offsets[pos - 1])
            score = valid / count * 2 + monotonic / max(1, count - 1)
            tables.append({"table_offset": index, "entry_count": count, "valid_offsets": valid, "monotonic_ratio": round(monotonic / max(1, count - 1), 4), "original_score": round(score, 4), "first_offsets": offsets[:5]})
            candidate_keys = {1337, 0x539, 1000, 1024, 4096, 8192, 65536, 0x10000}
            first = offsets[0]
            if first > len(data):
                candidate_keys.add(first - len(data) + 1)
            for key in sorted(candidate_keys):
                if key <= 0 or key > 32 * 1024 * 1024:
                    continue
                repaired = [value - key for value in offsets]
                valid2 = sum(0 < value < len(data) for value in repaired)
                monotonic2 = sum(1 for pos in range(1, len(repaired)) if repaired[pos] >= repaired[pos - 1])
                score2 = valid2 / count * 2 + monotonic2 / max(1, count - 1) + (0.01 if key == 1337 else 0)
                if best is None or score2 > best["score"]:
                    best = {"key": key, "score": round(score2, 4), "valid_offsets": valid2, "entry_count": count, "table_offset": index, "monotonic_ratio": round(monotonic2 / max(1, count - 1), 4)}
        output = {"stco_tables": tables[:8]}
        original_best_score = max((item.get("original_score") or 0 for item in tables), default=0)
        if best and best["score"] > original_best_score + 0.15 and best["valid_offsets"] >= max(1, int(best["entry_count"] * 0.7)):
            repaired_data = bytearray(data)
            index = int(best["table_offset"])
            count = int(best["entry_count"])
            for item in range(count):
                pos = index + 12 + item * 4
                old = struct.unpack(">I", repaired_data[pos:pos + 4])[0]
                new = old - int(best["key"])
                if new < 0:
                    continue
                repaired_data[pos:pos + 4] = struct.pack(">I", new)
            safe = os.path.basename(path).replace("/", "_")
            repaired_path = os.path.join(output_dir, f"stco_repaired_{safe}.mp4")
            try:
                with open(repaired_path, "wb") as handle:
                    handle.write(repaired_data)
                output["stco_repair"] = {**best, "repaired_path": repaired_path, "method": "subtract constant from every big-endian stco chunk offset"}
            except Exception as exc:
                output["stco_repair_error"] = str(exc)[:200]
        return output

    def analyze_ai_forensics_file(path):
        import os as _os
        row = {"file": path, "analysis_type": "ai_media_forensics"}
        try:
            size = _os.path.getsize(path)
        except OSError:
            return row
        row["size_bytes"] = size
        if size > 128 * 1024 * 1024:
            row["skipped"] = "file too large for ai metadata scan"
            return row
        try:
            with open(path, "rb") as handle:
                data = handle.read()
        except OSError as exc:
            row["error"] = str(exc)[:200]
            return row
        magic = detect_magic_bytes(data[:4096])
        extension_kind = extension_media_kind(path)
        row["detected_format"] = magic
        row["extension_implied_format"] = extension_kind
        compatible = magic == extension_kind or (magic == "jpeg" and extension_kind in {"mpo"}) or (magic == "riff" and extension_kind in {"wav", "webp", "avi"}) or magic in {"unknown", extension_kind}
        row["extension_mismatch"] = not compatible
        if not compatible:
            row["mismatch_explanation"] = f"extension implies {extension_kind} but file magic is {magic}"
        if magic == "mp4":
            row.update(mp4_stco_forensics(path, data))
            if row.get("stco_repair"):
                row["stco_offset_tampering"] = True
        hits = byte_marker_hits(data[:64 * 1024 * 1024])
        if hits:
            row["metadata_markers"] = hits[:30]
            row["content_producer_present"] = any(hit["marker"] == "ContentProducer" for hit in hits)
            row["c2pa_or_jumbf_present"] = any(hit["marker"].lower() in {"c2pa", "jumbf"} for hit in hits)
        strong_generated = []
        weak_generated = []
        camera_chain = []
        combined_texts = []
        if magic == "png":
            chunks = png_text_chunks(data)
            row["png_chunk_count"] = len(chunks)
            text_chunks = []
            for chunk in chunks:
                if chunk.get("text"):
                    text_chunks.append({"type": chunk.get("type"), "keyword": chunk.get("keyword"), "length": len(chunk.get("text") or ""), "text": (chunk.get("text") or "")[:4000]})
                    combined_texts.append(chunk.get("text") or "")
            if text_chunks:
                row["png_text_chunks"] = text_chunks[:20]
            try:
                row.update(export_png_idat_stream(data, path, output_dir))
                software_text = "\n".join(str(item.get("text") or "") for item in text_chunks if str(item.get("keyword") or "").lower() == "software")
                if "dfl-stitch" in software_text.lower() or "equivalent-match" in software_text.lower():
                    row["png_deflate_covert_channel_lead"] = True
                    row["manual_next_step"] = "PNG metadata names a custom DEFLATE compressor/equivalent-match mode. The concatenated IDAT zlib stream has been exported byte-for-byte; inspect LZ77 match-distance parity and sync-flush padding bits manually because normal decoders discard those representational choices."
            except Exception:
                pass
        try:
            with Image.open(path) as image:
                row["width"] = image.width
                row["height"] = image.height
                row["pil_format"] = image.format
                row["image_mode"] = image.mode
                row.update(visual_forensic_features(path, output_dir))
                for key, value in (image.info or {}).items():
                    if isinstance(value, str) and len(value) < 200000 and key.lower() in {"xmp", "xml", "parameters", "workflow", "prompt", "comment", "description", "software", "exif"}:
                        combined_texts.append(value)
                        row.setdefault("pil_metadata", {})[str(key)] = value[:4000]
                exif = image.getexif()
                exif_values = {}
                for tag_id, value in exif.items():
                    if tag_id in {271, 272, 305, 306, 36867, 36868, 282, 283, 296}:
                        exif_values[str(tag_id)] = value if isinstance(value, (str, int, float)) else repr(value)
                if exif_values:
                    row["exif_selected"] = exif_values
                    datetime_value = str(exif_values.get("306") or "")
                    if "/" in datetime_value[:10]:
                        strong_generated.append("EXIF DateTime uses slash separators instead of the required yyyy:MM:dd format, indicating post-processing metadata injection")
                    if str(exif_values.get("272") or "").lower().find("canoscan") >= 0:
                        try:
                            xres = float(exif_values.get("282", 0) or 0)
                            if xres and xres < 100:
                                weak_generated.append("scanner resolution below 100dpi is inconsistent with normal document scanning")
                        except Exception:
                            pass
                    if any(token in str(exif_values).lower() for token in ["xiaomi", "canon", "apple", "iphone"]):
                        camera_chain.append("vendor/scanner EXIF chain present")
        except Exception:
            pass
        if magic == "jpeg":
            eoi = data.rfind(b"\xff\xd9")
            if eoi >= 0 and len(data) - (eoi + 2) > 1024:
                row["trailing_bytes_after_eoi"] = len(data) - (eoi + 2)
                trailer = data[eoi + 2:eoi + 2042]
                trailer_magic = detect_magic_bytes(trailer)
                row["trailing_format"] = trailer_magic
                if trailer_magic in {"mp4", "zip"} or b"ftyp" in trailer[:64]:
                    camera_chain.append("trailing dynamic-photo/video segment consistent with vendor motion photo format")
        combined = "\n".join(combined_texts) + "\n" + "\n".join(hit.get("context", "") for hit in hits[:10])
        generation = extract_generation_metadata(combined)
        if generation:
            row["generation_parameters"] = generation
            strong_generated.append("embedded generation workflow/parameters present")
        lowered_combined = combined.lower()
        if "comfyui" in lowered_combined:
            row["generation_tool"] = "ComfyUI"
            strong_generated.append("ComfyUI workflow metadata present")
        elif "stable diffusion" in lowered_combined or "denoising strength" in lowered_combined:
            row["generation_tool"] = "Stable Diffusion/WebUI"
            strong_generated.append("Stable Diffusion/WebUI parameter metadata present")
        if "xiaomi_customize" in lowered_combined or "algo_common" in lowered_combined or "hdrgm" in lowered_combined:
            camera_chain.append("vendor proprietary imaging metadata chain present")
        if row.get("content_producer_present"):
            strong_generated.append("ContentProducer content-provenance marker present")
        if row.get("extension_mismatch"):
            strong_generated.append("extension and container magic mismatch")
        if row.get("stco_offset_tampering"):
            strong_generated.append("MP4 stco chunk-offset tampering detected and a repaired copy was generated")
        row["strong_edit_or_generation_evidence"] = strong_generated
        row["weak_context_evidence"] = weak_generated
        row["original_capture_evidence"] = camera_chain
        if strong_generated:
            row["authenticity_assessment"] = "generated_edited_or_format_anomaly"
        elif camera_chain:
            row["authenticity_assessment"] = "capture_chain_present_review_visual_content"
        else:
            row["authenticity_assessment"] = "inconclusive_metadata_sparse"
        return row

    def ai_candidate_paths():
        media_exts = (".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tif", ".tiff", ".webp", ".wav", ".mp3", ".flac", ".ogg", ".m4a", ".mp4", ".mov", ".avi", ".mkv", ".webm")
        if os.path.isfile(target_path):
            yield target_path
            return
        paths = []
        for root, _, files in os.walk(target_path):
            for name in files:
                path = os.path.join(root, name)
                if name.lower().endswith(media_exts):
                    paths.append(path)
        try:
            paths.sort(key=lambda value: os.path.getsize(value), reverse=True)
        except OSError:
            paths.sort(reverse=True)
        for path in paths:
            yield path

    def natural_media_key(path):
        import re
        name = os.path.basename(path).lower()
        return [int(part) if part.isdigit() else part for part in re.split(r"(\d+)", name)]

    def analyze_ai_forensics(max_scan_files=500):
        count = 0
        for path in ai_candidate_paths():
            if count >= max_scan_files:
                break
            rows.append(analyze_ai_forensics_file(path))
            count += 1
        groups = {}
        for row in rows:
            path = str(row.get("file") or "")
            if not path:
                continue
            groups.setdefault(os.path.dirname(path), []).append(row)
        for directory, group in groups.items():
            if len(group) > 26:
                continue
            group_sorted = sorted(group, key=lambda item: natural_media_key(str(item.get("file") or "")))
            letters = []
            filenames = []
            for index, item in enumerate(group_sorted):
                if item.get("content_producer_present"):
                    letters.append(chr(ord("A") + index))
                    filenames.append(os.path.basename(str(item.get("file") or "")))
            if letters:
                rows.append({
                    "file": directory,
                    "analysis_type": "content_producer_sequence",
                    "content_producer_option_sequence": "".join(letters),
                    "content_producer_files": filenames,
                    "interpretation": "letters assigned in natural filename order across this directory",
                })
        return count

    def word_grid_paths():
        candidates = []
        if os.path.isfile(target_path):
            candidates = [target_path] if target_path.lower().endswith((".txt", ".text")) else []
        elif os.path.isdir(target_path):
            for root, _, files in os.walk(target_path):
                for name in files:
                    if name.lower().endswith((".txt", ".text")):
                        candidates.append(os.path.join(root, name))
        for path in sorted(candidates, key=lambda value: os.path.getsize(value) if os.path.exists(value) else 0)[:40]:
            try:
                if os.path.getsize(path) <= 8 * 1024 * 1024:
                    yield path
            except OSError:
                continue

    def analyze_word_grid_text(path):
        import numpy as np
        try:
            text = open(path, "r", encoding="utf-8", errors="replace").read(8 * 1024 * 1024)
        except OSError as exc:
            return {"file": path, "error": str(exc)[:200]}
        words = text.split()
        count = len(words)
        if count < 256 or count > 1000000:
            return None
        side = int(math.isqrt(count)) if "math" in globals() else int(count ** 0.5)
        if side * side != count:
            return None
        unique = sorted(set(words))
        if not 2 <= len(unique) <= 160:
            return None
        token_to_index = {word: index for index, word in enumerate(unique)}
        grid = np.array([token_to_index[word] for word in words], dtype=np.int32).reshape((side, side))
        n = len(unique)
        adjacency = np.zeros((n, n), dtype=np.float32)
        for left, right in ((grid[:, :-1], grid[:, 1:]), (grid[:-1, :], grid[1:, :])):
            np.add.at(adjacency, (left.ravel(), right.ravel()), 1)
            np.add.at(adjacency, (right.ravel(), left.ravel()), 1)
        np.fill_diagonal(adjacency, 0)
        degree = adjacency.sum(axis=1)
        inverse_sqrt_degree = np.diag(1.0 / np.sqrt(degree + 1e-9))
        laplacian = np.eye(n) - inverse_sqrt_degree @ adjacency @ inverse_sqrt_degree
        try:
            _, eigenvectors = np.linalg.eigh(laplacian)
            fiedler = eigenvectors[:, 1]
        except Exception as exc:
            return {"file": path, "analysis_type": "word_grid_reconstruction", "error": str(exc)[:240], "word_count": count, "unique_tokens": len(unique)}
        normalized = (fiedler - fiedler.min()) / (fiedler.max() - fiedler.min() + 1e-9)
        gray = (normalized[grid] * 255).astype(np.uint8)
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", os.path.basename(path))[:80]
        normal_path = os.path.join(output_dir, f"wordgrid_{safe}.png")
        inverted_path = os.path.join(output_dir, f"wordgrid_{safe}_inverted.png")
        Image.fromarray(gray, "L").save(normal_path)
        Image.fromarray(255 - gray, "L").save(inverted_path)
        qr_texts = []
        try:
            import cv2  # type: ignore
            detector = cv2.QRCodeDetector()
            for label, image_array in (("normal", gray), ("inverted", 255 - gray)):
                enlarged = cv2.resize(image_array, None, fx=4, fy=4, interpolation=cv2.INTER_NEAREST)
                decoded, points, _ = detector.detectAndDecode(enlarged)
                if decoded:
                    qr_texts.append({"polarity": label, "text": decoded, "points": points.tolist() if points is not None else []})
        except Exception:
            pass
        return {
            "file": path,
            "analysis_type": "word_grid_reconstruction",
            "word_count": count,
            "grid_width": side,
            "grid_height": side,
            "unique_tokens": len(unique),
            "token_preview": unique[:80],
            "spectral_embedding": "normalized Laplacian Fiedler vector using horizontal/vertical token adjacency",
            "wordgrid_image": normal_path,
            "wordgrid_inverted_image": inverted_path,
            "wordgrid_qr_codes": qr_texts,
            "manual_next_step": "Open the normal and inverted reconstructed PNGs. Text mosaics often encode QR codes or pictures whose palette is unknown; compare both polarities, crop suspicious square regions, and repair QR finder/timing/alignment patterns before scanning.",
        }

    def analyze_word_grids(max_files=12):
        count = 0
        for path in word_grid_paths():
            if count >= max_files:
                break
            row = analyze_word_grid_text(path)
            if row:
                rows.append(row)
                count += 1
        return count

    def analyze_av(max_av_files=80):
        seen_av = 0
        for path in media_paths():
            if seen_av >= max_av_files:
                break
            try:
                is_video = path.lower().endswith((".mp4", ".mov", ".avi", ".mkv", ".webm"))
                rows.append(complex_iq_features(path) if path.lower().endswith((".complex", ".cf32", ".cfile")) else (video_features(path) if is_video else audio_features(path)))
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
            text_payload = payload.decode("utf-8", "ignore")
            for token in re.findall(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{16,}={0,2})(?![A-Za-z0-9+/=])", text_payload)[:12]:
                if len(token) % 4:
                    continue
                try:
                    decoded = base64.b64decode(token, validate=True)
                    if decoded and decoded != payload:
                        found.extend(recursive_text_candidates(decoded, depth + 1))
                except Exception:
                    pass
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
    ocr_detail_cache = {}

    def analyze_ocr_details(path, image):
        if image.width * image.height > 12_000_000 or min(image.width, image.height) < 12:
            return []
        if ocr_engine["failed"]:
            return []
        cache_key = (path, image.width, image.height)
        if cache_key in ocr_detail_cache:
            return ocr_detail_cache[cache_key]
        try:
            if ocr_engine["value"] is None:
                from rapidocr_onnxruntime import RapidOCR
                ocr_engine["value"] = RapidOCR()
            variants = [(1, path)]
            # Very large camera photos make OCR dominate whole-case triage and
            # can consume gigabytes through ONNX worker threads. A bounded
            # downscaled copy preserves document/signage text while keeping OCR
            # interactive; small scans still get the lossless original.
            if image.width * image.height > 4_000_000:
                scale = min(1.0, (2_500_000 / max(1, image.width * image.height)) ** 0.5)
                try:
                    variant_path = os.path.join(output_dir, "ocr_downscaled_" + os.path.basename(path).replace("/", "_") + ".png")
                    if not os.path.exists(variant_path):
                        width = max(1, int(image.width * scale))
                        height = max(1, int(image.height * scale))
                        image.convert("RGB").resize((width, height), Image.Resampling.LANCZOS).save(variant_path)
                    variants = [(round(scale, 4), variant_path)]
                except Exception:
                    pass
            # Small scan/card images often use one-bit bitmap fonts. OCR engines
            # regularly split or miss underscores at native resolution; modest
            # upscaling materially improves line segmentation.
            if image.width * image.height <= 4_000_000:
                for scale in (2, 3):
                    try:
                        variant_path = os.path.join(output_dir, f"ocr_upscaled_{scale}x_" + os.path.basename(path).replace("/", "_") + ".png")
                        if not os.path.exists(variant_path):
                            image.convert("L").resize((image.width * scale, image.height * scale), Image.Resampling.LANCZOS).save(variant_path)
                        variants.append((scale, variant_path))
                    except Exception:
                        pass
            all_entries = []
            for scale, variant_path in variants:
                try:
                    ocr_result, _elapsed = ocr_engine["value"](variant_path)
                except Exception:
                    continue
                entries = []
                for item in ocr_result or []:
                    if len(item) >= 3 and float(item[2] or 0) >= 0.45:
                        text = str(item[1]).strip()
                        if text:
                            entries.append({"text": text, "confidence": round(float(item[2] or 0), 4), "bbox": item[0], "scale": scale, "variant": variant_path})
                if entries:
                    all_entries.append((scale, entries))
            # Prefer the variant with the most high-confidence character coverage;
            # retain scale metadata so consumers can distinguish raw and reconstructed text.
            if all_entries:
                def score(item):
                    scale, entries = item
                    return sum(len(entry["text"]) for entry in entries) + sum(entry["confidence"] for entry in entries) * 2 + (2 if scale == 2 else 0)
                entries = max(all_entries, key=score)[1]
            else:
                entries = []
            ocr_detail_cache[cache_key] = entries[:40]
            return ocr_detail_cache[cache_key]
        except Exception:
            ocr_engine["failed"] = True
            return []

    def analyze_ocr(path, image):
        texts = []
        for entry in analyze_ocr_details(path, image):
            text = entry["text"]
            if text not in texts:
                texts.append(text)
            if len(texts) >= 30:
                break
        return texts

    def normalize_wrapped_ocr_flags(text):
        normalized_rows = []
        for match in re.finditer(r"\b([\w]{2,32})\{([^{}\r\n]{1,140}(?:\r?\n[^{}\r\n]{1,140}){1,8})\}", text or "", re.UNICODE):
            prefix, payload = match.groups()
            pieces = [piece.strip("_") for piece in re.split(r"\s+", payload.strip())]
            candidate = prefix + "{" + "_".join(piece for piece in pieces if piece) + "}"
            if candidate != match.group(0) and candidate not in normalized_rows:
                normalized_rows.append(candidate)
        return normalized_rows[:8]

    def corrected_ocr_flag_candidates(text):
        """Normalize common bitmap/spectrogram OCR confusions inside flags.

        OCR frequently reads braces as brackets or punctuation, confuses narrow
        letters in the prefix, and drops the closing brace at the image edge.
        Generate a bounded set of ambiguity variants instead of choosing one.
        """
        normalized = (text or "").replace("θ", "0").replace("ϑ", "0").replace("Θ", "0")
        candidates = []

        def add_variants(base_prefix, base_payload):
            base = base_prefix + "{" + base_payload + "}"
            full = re.fullmatch(r"([^\s{}]{2,40})\{([^\s{}]{4,160})\}", base)
            if not full:
                return
            base_prefix, base_payload = full.groups()
            positions = [index for index, char in enumerate(base_payload) if char in {"l", "I", "1"}][:4]
            variants = [base]
            for mask in range(1, 1 << len(positions)):
                changed = list(base_payload)
                for bit, position in enumerate(positions):
                    if mask & (1 << bit):
                        changed[position] = "1" if base_payload[position] in {"l", "I"} else "l"
                variants.append(base_prefix + "{" + "".join(changed) + "}")

            # Narrow-prefix OCR substitutions: in rendered bitmap text, T/l/I/1/!
            # are visually close. Limit branching to the first two ambiguous slots.
            prefix_variants = [base_prefix]
            ambiguous = [index for index, char in enumerate(base_prefix) if char in {"1", "!", "|", "I", "l", "T"}][:2]
            substitution_sets = {
                "1": ["1", "l", "I", "T"],
                "!": ["l", "I", "1"],
                "|": ["l", "I", "1"],
                "I": ["I", "l", "1"],
                "l": ["l", "I", "1"],
                "T": ["T", "1"],
            }
            for position in ambiguous:
                grown = []
                for prefix_variant in prefix_variants[:12]:
                    for replacement in substitution_sets.get(base_prefix[position], [base_prefix[position]]):
                        changed = prefix_variant[:position] + replacement + prefix_variant[position + 1:]
                        if changed not in grown:
                            grown.append(changed)
                prefix_variants = (prefix_variants + grown)[:96]
            swapped_prefixes = list(prefix_variants)
            for prefix_variant in prefix_variants[:72]:
                for swap_index in range(max(0, len(prefix_variant) - 1)):
                    if prefix_variant[swap_index] == prefix_variant[swap_index + 1]:
                        continue
                    swapped = prefix_variant[:swap_index] + prefix_variant[swap_index + 1] + prefix_variant[swap_index] + prefix_variant[swap_index + 2:]
                    if swapped not in swapped_prefixes:
                        swapped_prefixes.append(swapped)
            prefix_variants = swapped_prefixes[:240]
            for prefix_variant in prefix_variants:
                if prefix_variant != base_prefix:
                    variants.append(prefix_variant + "{" + base_payload + "}")

            variants.sort(key=lambda item: (sum(char.isdigit() for char in item), "_" in item), reverse=True)
            for candidate in variants[:96]:
                lowered = candidate.split("{", 1)[0].lower()
                if ("ctf" in lowered or "flag" in lowered or re.fullmatch(r"[A-Z0-9]{2,12}", lowered)) and candidate not in candidates:
                    candidates.append(candidate)

        pattern = r"\b([\w]{2,32})([\{\[\(])([^{}\[\]\(\)\r\n]{1,140}(?:\r?\n[^{}\[\]\(\)\r\n]{1,140}){0,8})([\}\]\)])"
        for match in re.finditer(pattern, normalized, re.UNICODE):
            prefix, _opener, payload, _closer = match.groups()
            pieces = [piece.strip("_") for piece in re.split(r"\s+", payload.strip())]
            add_variants(prefix, "_".join(piece for piece in pieces if piece))

        # Edge-cropped spectrogram text often loses the closing brace entirely or
        # recognizes it as y/3/?. Treat an opener followed by a token at a line or
        # string boundary as a truncated flag candidate.
        open_pattern = r"\b([\w]{2,32})([\{\[\(])([A-Za-z0-9_$-]{4,160})(?=$|\s|[yY3?\]\)\}])"
        for match in re.finditer(open_pattern, normalized, re.UNICODE):
            prefix, _opener, payload = match.groups()
            end = match.end(3)
            closer = normalized[end:end + 1]
            if closer in {"}", "]", ")"}:
                continue
            if closer in {"y", "Y", "3", "?"}:
                closer = ""
            elif closer:
                continue
            elif payload and payload[-1] in {"y", "Y", "3", "?"}:
                payload = payload[:-1]
            pieces = [piece.strip("_") for piece in re.split(r"\s+", payload.strip())]
            add_variants(prefix, "_".join(piece for piece in pieces if piece))
        return candidates[:128]

    def reconstruct_ocr_flag_candidates(entries):
        positioned = []
        for entry in entries:
            try:
                xs = [float(point[0]) for point in entry.get("bbox") or []]
                ys = [float(point[1]) for point in entry.get("bbox") or []]
                if xs and ys:
                    positioned.append({**entry, "x0": min(xs), "x1": max(xs), "yc": sum(ys) / len(ys), "height": max(ys) - min(ys)})
            except Exception:
                pass
        candidates = []
        if not positioned:
            return candidates
        median_height = sorted(item["height"] for item in positioned)[len(positioned) // 2] or 1
        lines = []
        for item in sorted(positioned, key=lambda row: (row["yc"], row["x0"])):
            for line in lines:
                if abs(item["yc"] - line["yc"]) <= max(8, median_height * 0.65):
                    line["items"].append(item)
                    line["yc"] = (line["yc"] * (len(line["items"]) - 1) + item["yc"]) / len(line["items"])
                    break
            else:
                lines.append({"yc": item["yc"], "items": [item]})
        for line in lines:
            items = sorted(line["items"], key=lambda row: row["x0"])
            if not any("{" in item["text"] or "}" in item["text"] for item in items):
                continue
            candidate = ""
            previous_end = None
            gaps = []
            for item in items:
                text = item["text"].strip()
                if not text:
                    continue
                if candidate and previous_end is not None:
                    gap = item["x0"] - previous_end
                    separator = ""
                    # Bitmap underscores are frequently below the recognizer's
                    # detection threshold. In a flag-like line, adjacent token
                    # pieces separated by a small visual gap are very often
                    # underscore-separated.
                    if "{" in candidate and "}" not in candidate and candidate[-1].isalnum() and text[0].isalnum() and 12 <= gap <= max(120, median_height * 2.8):
                        separator = "_"
                        gaps.append(round(gap, 2))
                    candidate += separator + text
                else:
                    candidate += text
                previous_end = item["x1"]
            if "{" in candidate and "}" in candidate and candidate not in candidates:
                candidates.append(candidate)
        return candidates[:8]

    def analyze_spectrogram_text(spec_path):
        """OCR low-frequency spectrogram captions with transient-click suppression.

        Audio steganography challenges often render text into the bottom frequency
        band while clicks appear as narrow vertical stripes. A horizontal median
        filter suppresses those stripes without erasing the much wider glyphs.
        """
        rows = []
        try:
            import numpy as np
            with Image.open(spec_path) as source:
                base = source.convert("L")
                arr = np.array(base, dtype=np.uint8)
            if arr.shape[0] < 40 or arr.shape[1] < 80:
                return rows
            crop_height = max(36, min(110, int(arr.shape[0] * 0.10)))
            crop = arr[-crop_height:, :]
            if crop.shape[1] >= 5:
                padded = np.pad(crop, ((0, 0), (2, 2)), mode="edge")
                windows = np.lib.stride_tricks.sliding_window_view(padded, 5, axis=1)
                crop = np.median(windows, axis=2).astype(np.uint8)
            width = min(2200, crop.shape[1] * 4)
            height = min(280, crop.shape[0] * 4)
            filtered = Image.fromarray(crop, mode="L").resize((width, height), Image.Resampling.LANCZOS)
            try:
                analyze_ocr_details(spec_path, base)
            except Exception:
                pass
            engine = ocr_engine.get("value")
            if engine is None:
                return rows
            safe_name = os.path.basename(spec_path).replace("/", "_")
            for threshold in (220, 230):
                variant = ImageOps.autocontrast(filtered).point(lambda value: 255 if value > threshold else 0)
                variant = ImageOps.expand(variant, fill=0, border=60)
                variant_path = os.path.join(output_dir, f"spectrogram_ocr_t{threshold}_{safe_name}")
                variant.save(variant_path)
                try:
                    ocr_result, _elapsed = engine(variant_path)
                except Exception:
                    continue
                entries = []
                for item in ocr_result or []:
                    if len(item) >= 3 and float(item[2] or 0) >= 0.40:
                        text = str(item[1]).strip()
                        if text:
                            entries.append({"text": text, "confidence": round(float(item[2] or 0), 4), "bbox": item[0], "variant": variant_path})
                if entries:
                    joined = " ".join(entry["text"] for entry in entries)
                    rows.append({"threshold": threshold, "path": variant_path, "texts": [entry["text"] for entry in entries][:20], "text_joined": joined[:2000], "corrected_candidates": corrected_ocr_flag_candidates(joined)})
            return rows[:8]
        except Exception as exc:
            return [{"error": str(exc)[:300]}]

    png_repair_cache = {}

    def png_bytes_per_pixel(bit_depth, color_type):
        channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(color_type, 1)
        return max(1, (channels * bit_depth + 7) // 8)

    def png_scanline_stride(width, bit_depth, color_type):
        channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(color_type, 1)
        return (int(width) * channels * int(bit_depth) + 7) // 8 + 1

    def prepare_png(path):
        if not path.lower().endswith(".png"):
            return path, {}
        if path in png_repair_cache:
            return png_repair_cache[path]
        try:
            data = open(path, "rb").read()
            magic_fixed = False
            if not data.startswith(b"\x89PNG\r\n\x1a\n"):
                first_chunk_looks_valid = len(data) >= 30 and data[12:16] == b"IHDR" and 1 <= struct.unpack(">I", data[8:12])[0] <= 1024
                if (len(data) >= 8 and data[0] == 0x89 and data[1] == 0x50 and data[4:8] == b"\r\n\x1a\n") or first_chunk_looks_valid:
                    data = b"\x89PNG\r\n\x1a\n" + data[8:]
                    magic_fixed = True
                else:
                    return path, {}
            offset = 8
            chunks = []
            bad_crc = []
            ihdr = None
            idat = bytearray()
            truncated = False
            while offset + 12 <= len(data) and len(chunks) < 10000:
                length = struct.unpack(">I", data[offset:offset + 4])[0]
                ctype = data[offset + 4:offset + 8]
                payload = data[offset + 8:offset + 8 + length]
                crc_bytes = data[offset + 8 + length:offset + 12 + length]
                if len(payload) != length or len(crc_bytes) != 4:
                    truncated = True
                    break
                stored = struct.unpack(">I", crc_bytes)[0]
                calculated = zlib.crc32(ctype + payload) & 0xffffffff
                if stored != calculated:
                    bad_crc.append(ctype.decode("latin1", "replace"))
                if ctype == b"IHDR":
                    ihdr = bytearray(payload)
                if ctype == b"IDAT":
                    idat.extend(payload)
                chunks.append((ctype, bytes(payload)))
                offset += 12 + length
                if ctype == b"IEND":
                    break
            dimension_fix = None
            filter_fixes = 0
            if ihdr and idat:
                width, height, bit_depth, color_type = struct.unpack(">IIBB", bytes(ihdr[:10]))
                try:
                    raw = zlib.decompress(bytes(idat))
                except Exception:
                    raw = b""
                bpp = png_bytes_per_pixel(bit_depth, color_type)
                expected = height * png_scanline_stride(width, bit_depth, color_type)
                valid_filters = set(range(5))
                if raw and len(raw) != expected:
                    candidates = []
                    for candidate_width in range(1, 4096):
                        stride = png_scanline_stride(candidate_width, bit_depth, color_type)
                        if len(raw) % stride:
                            continue
                        candidate_height = len(raw) // stride
                        if not (1 <= candidate_height <= 4096):
                            continue
                        filters = [raw[index * stride] for index in range(candidate_height)]
                        valid_count = sum(value in valid_filters for value in filters)
                        score = valid_count / candidate_height
                        if candidate_height == height:
                            score += 0.5
                        if candidate_width == width:
                            score += 0.25
                        if candidate_width >= candidate_height:
                            score += 0.05
                        candidates.append((score, candidate_width, candidate_height, valid_count, stride))
                    if candidates:
                        candidates.sort(reverse=True)
                        score, new_width, new_height, valid_count, stride = candidates[0]
                        if valid_count == new_height and (new_width, new_height) != (width, height):
                            struct.pack_into(">II", ihdr, 0, new_width, new_height)
                            chunks = [(ctype, bytes(ihdr) if ctype == b"IHDR" else payload) for ctype, payload in chunks]
                            dimension_fix = {"original": [width, height], "repaired": [new_width, new_height], "decompressed_bytes": len(raw)}
                            width, height = new_width, new_height
                if raw:
                    stride = png_scanline_stride(width, bit_depth, color_type)
                    if len(raw) % stride == 0:
                        rows_count = len(raw) // stride
                        invalid = [index for index in range(rows_count) if raw[index * stride] not in valid_filters]
                        if invalid and len(invalid) <= rows_count // 3:
                            raw = bytearray(raw)
                            for index in invalid:
                                raw[index * stride] = 0
                                filter_fixes += 1
                            # Rebuild IDAT payload if filters were normalized.
                            compressed = zlib.compress(bytes(raw))
                            new_chunks = []
                            inserted = False
                            for ctype, payload in chunks:
                                if ctype == b"IDAT" and not inserted:
                                    new_chunks.append((ctype, compressed))
                                    inserted = True
                                elif ctype != b"IDAT":
                                    new_chunks.append((ctype, payload))
                            chunks = new_chunks
            if bad_crc or dimension_fix or filter_fixes or truncated or magic_fixed:
                repaired = bytearray(data[:8])
                for ctype, payload in chunks:
                    repaired.extend(struct.pack(">I", len(payload)))
                    repaired.extend(ctype)
                    repaired.extend(payload)
                    repaired.extend(struct.pack(">I", zlib.crc32(ctype + payload) & 0xffffffff))
                safe = os.path.basename(path).replace("/", "_")
                repaired_path = os.path.join(output_dir, f"png_repaired_{safe}")
                with open(repaired_path, "wb") as handle:
                    handle.write(bytes(repaired))
                info = {"png_repaired_path": repaired_path, "png_magic_fixed": magic_fixed, "png_bad_crc_chunks": bad_crc, "png_dimension_fix": dimension_fix, "png_filter_bytes_normalized": filter_fixes, "png_truncated": truncated}
                png_repair_cache[path] = (repaired_path, info)
                return repaired_path, info
        except Exception:
            pass
        png_repair_cache[path] = (path, {})
        return path, {}

    qr_detector = {"value": None, "failed": False}

    def rot13_text(value):
        import codecs
        try:
            return codecs.decode(str(value or ""), "rot13")
        except Exception:
            return ""

    def qr_rot13_candidate(value):
        decoded = rot13_text(value)
        if decoded and decoded != value and re.fullmatch(r"[A-Za-z0-9_]{2,32}\{[^\s{}]{4,160}\}", decoded):
            return decoded
        return ""

    def analyze_qr(path):
        if qr_detector["failed"]:
            return []
        try:
            import cv2
            import numpy as np
            if qr_detector["value"] is None:
                qr_detector["value"] = cv2.QRCodeDetector()
            source = cv2.imread(path)
            if source is None:
                return []
            variants = [("original", source)]
            gray = cv2.cvtColor(source, cv2.COLOR_BGR2GRAY)
            variants.append(("grayscale", gray))
            variants.append(("inverted", cv2.bitwise_not(gray)))
            if min(source.shape[:2]) < 300:
                variants.append(("upscaled", cv2.resize(source, None, fx=2.0, fy=2.0, interpolation=cv2.INTER_CUBIC)))
            decoded = []
            seen_texts = set()
            for label, image in variants:
                try:
                    ok, values, points, _straight = qr_detector["value"].detectAndDecodeMulti(image)
                    candidates = list(values) if ok else []
                    if not candidates:
                        single, single_points, _ = qr_detector["value"].detectAndDecode(image)
                        candidates = [single] if single else []
                    for index, text in enumerate(candidates):
                        text = str(text or "").strip()
                        if not text or text in seen_texts:
                            continue
                        seen_texts.add(text)
                        qr_row = {"text": text[:4000], "length": len(text), "variant": label, "index": index}
                        rot13_decoded = qr_rot13_candidate(text)
                        if rot13_decoded:
                            qr_row["rot13_decoded"] = rot13_decoded[:4000]
                        decoded.append(qr_row)
                except Exception:
                    continue
                if decoded:
                    break
            if not decoded:
                try:
                    import shutil
                    import subprocess
                    zbarimg = shutil.which("zbarimg")
                    if zbarimg:
                        proc = subprocess.run([zbarimg, "--quiet", "--raw", path], capture_output=True, text=True, timeout=5)
                        for index, line in enumerate((proc.stdout or "").splitlines()):
                            text = line.strip()
                            if not text or text in seen_texts:
                                continue
                            seen_texts.add(text)
                            qr_row = {"text": text[:4000], "length": len(text), "variant": "zbarimg", "index": index, "decoder": "zbarimg"}
                            rot13_decoded = qr_rot13_candidate(text)
                            if rot13_decoded:
                                qr_row["rot13_decoded"] = rot13_decoded[:4000]
                            decoded.append(qr_row)
                except Exception:
                    pass
            return decoded
        except Exception:
            qr_detector["failed"] = True
            return []

    def steghide_candidates(path, image, ocr_texts):
        candidates = []
        sources = {}

        def add(value, source="generic"):
            value = str(value or "").strip().strip("'\"`")
            if len(value) <= 120 and value not in candidates:
                candidates.append(value)
                sources[value] = source

        add("", "empty")
        combined = []
        try:
            combined.extend(str(value) for value in image.info.values() if isinstance(value, (str, bytes)))
            exif = image.getexif()
            combined.extend(str(value) for value in exif.values())
        except Exception:
            pass
        try:
            raw_strings = re.findall(rb"[\x20-\x7e]{5,200}", open(path, "rb").read(2 * 1024 * 1024))
            combined.extend(item.decode("utf-8", "replace") for item in raw_strings[:200])
        except Exception:
            pass
        try:
            clue_files = []
            roots = []
            parent = os.path.dirname(path)
            for candidate_root in [parent, os.path.dirname(parent)]:
                if candidate_root and candidate_root not in roots:
                    roots.append(candidate_root)
            for candidate_root in roots:
                try:
                    for name in sorted(os.listdir(candidate_root)):
                        clue_path = os.path.join(candidate_root, name)
                        if len(clue_files) >= 30:
                            break
                        if os.path.isfile(clue_path) and os.path.splitext(name)[1].lower() in {".txt", ".md", ".json"} and os.path.getsize(clue_path) <= 1024 * 1024:
                            clue_files.append(clue_path)
                        elif os.path.isfile(clue_path) and os.path.dirname(clue_path) == parent and os.path.getsize(clue_path) <= 10 * 1024 * 1024:
                            try:
                                raw_clue = open(clue_path, "rb").read(2 * 1024 * 1024)
                                strings = b"\n".join(re.findall(rb"[\x20-\x7e]{8,240}", raw_clue)[:200])
                                if strings:
                                    combined.append(strings.decode("utf-8", "replace"))
                            except OSError:
                                pass
                except OSError:
                    continue
            for clue_path in clue_files:
                try:
                    clue_text = open(clue_path, "r", encoding="utf-8", errors="replace").read(300000)
                    combined.append(clue_text)
                except OSError:
                    pass
        except Exception:
            pass
        import re as local_re
        for text in combined:
            for match in local_re.finditer(r"(?:password|passphrase|secret(?:\s+key)?)\s*(?:is|:|=)\s*([^\s\x00-\x1f,;)\]]+)", str(text), local_re.I):
                add(match.group(1), "explicit-clue")
            for match in local_re.finditer(r"(?:--)?[A-Za-z0-9_.-]*(?:pass|passwd|pwd|password)[A-Za-z0-9_.-]*\s*[=:]\s*([^\s\x00-\x1f,;)\]]+)", str(text), local_re.I):
                add(match.group(1), "explicit-clue")
        for text in ocr_texts or []:
            for match in local_re.finditer(r"\b[A-Za-z][A-Za-z0-9_@#%^+=.-]{2,40}\b", str(text)):
                token = match.group(0).strip("._-")
                if token.lower() not in {"password", "secret", "flag", "the", "and", "image"}:
                    add(token, "ocr")
        stem = os.path.splitext(os.path.basename(path))[0]
        for token in local_re.split(r"[^A-Za-z0-9]+", stem):
            if len(token) >= 3:
                add(token, "filename")
                add(token.lower(), "filename")
        for value in ["password", "123456", "pass123", "password123", "flag", "secret", "admin", "test", "ctf", "steg", "steghide"]:
            add(value, "dictionary")
        return [(value, sources.get(value, "generic")) for value in candidates[:40]]

    def analyze_steghide(path, image, ocr_texts):
        if not steghide_bin or not os.path.exists(steghide_bin):
            return {}
        if str((image.format if image else "") or "").upper() not in {"JPEG", "PNG", "BMP"} and not path.lower().endswith((".jpg", ".jpeg", ".wav", ".bmp", ".au")):
            return {}
        # Steghide supports JPEG/BMP/WAV/AU. PNG is not supported, but keeping
        # the extension gate permissive costs only one fast probe on malformed files.
        output_base = os.path.join(output_dir, f"steghide_{os.path.basename(path)}.bin".replace("/", "_"))
        attempts = []
        candidate_entries = steghide_candidates(path, image, ocr_texts)
        try:
            carrier_size = os.path.getsize(path)
        except OSError:
            carrier_size = 0
        if carrier_size > 4 * 1024 * 1024:
            # Large JPEG/WAV carriers make every wrong steghide attempt expensive.
            # Do not burn minutes brute-forcing generic dictionary words when no
            # local clue exists; explicit puzzle clues and OCR/filename hints are
            # still attempted.
            candidate_entries = [item for item in candidate_entries if item[1] in {"empty", "explicit-clue", "ocr", "filename"}][:10]
        else:
            candidate_entries = candidate_entries[:16]
        for password, _password_source in candidate_entries:
            try:
                if os.path.exists(output_base):
                    os.unlink(output_base)
                completed = subprocess.run([steghide_bin, "extract", "-sf", path, "-xf", output_base, "-p", password, "-f"], capture_output=True, text=True, timeout=5)
                attempts.append({"password_supplied": bool(password), "returncode": completed.returncode})
                if completed.returncode == 0 and os.path.exists(output_base) and os.path.getsize(output_base) > 0:
                    payload = open(output_base, "rb").read(10 * 1024 * 1024)
                    printable_count = sum(byte in printable for byte in payload[:4096])
                    row = {
                        "steghide_extracted": True,
                        "steghide_password_supplied": bool(password),
                        "steghide_payload_path": output_base,
                        "steghide_payload_size": os.path.getsize(output_base),
                        "steghide_payload_preview": payload[:240].decode("utf-8", "replace"),
                        "steghide_payload_printable_ratio": round(printable_count / max(1, min(len(payload), 4096)), 4),
                    }
                    candidates = recursive_text_candidates(payload[:1024 * 1024])
                    if candidates:
                        row["steghide_decoded_candidates"] = candidates
                    return row
            except Exception as exc:
                attempts.append({"password_supplied": bool(password), "error": str(exc)[:160]})
        return {"steghide_extracted": False, "steghide_attempts": len(attempts)} if attempts else {}

    def interesting_encoded_text(text):
        if len(text) < 8:
            return False
        if re.search(r"(?:[A-Za-z0-9_]*(?:ctf|flag)[A-Za-z0-9_]*|[A-Z0-9_]{2,32})\{[^\s}]{4,160}\}", text):
            return True
        compact = re.sub(r"\s+", "", text)
        if len(compact) >= 12 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact) and len(compact) % 4 in (0, 1):
            return True
        if len(compact) >= 16 and re.fullmatch(r"[0-9a-fA-F]+", compact):
            return True
        return False

    def analyze_png_bitplanes(path, image):
        if str(image.format or "").upper() != "PNG":
            return {}
        try:
            import numpy as np
            rgba = np.asarray(image.convert("RGBA"), dtype=np.uint8)
            total_pixels = int(rgba.shape[0] * rgba.shape[1])
            if total_pixels > 4_000_000:
                return {"png_zsteg_skipped": "image too large for exhaustive bitplane scan"}
            results = []
            stop_scan = False
            zsteg_export_index = 0
            channel_orders = {
                "rgb": [0, 1, 2], "bgr": [2, 1, 0], "rgba": [0, 1, 2, 3], "abgr": [3, 2, 1, 0],
            }
            scan_orders = {"xy": rgba, "yx": np.transpose(rgba, (1, 0, 2))}
            interesting_magic = [(b"PK\x03\x04", "zip"), (b"7z\xbc\xaf", "7z"), (b"\x89PNG", "png"), (b"\xff\xd8\xff", "jpeg"), (b"flag{", "flag"), (b"CTF{", "flag"), (b"SQLite format 3", "sqlite")]
            for scan_name, arr in scan_orders.items():
                flat = arr.reshape(-1, 4)
                for channels_name, channels in channel_orders.items():
                    values = flat[:, channels]
                    for bit_count in (1, 2, 3, 4):
                        if total_pixels * len(channels) * bit_count < 64:
                            continue
                        masks = []
                        for bit in range(bit_count):
                            masks.append(((values >> bit) & 1).reshape(-1))
                        bits = np.concatenate(masks) if bit_count == 1 else np.stack(masks, axis=1).reshape(-1)
                        for bit_order in ("msb", "lsb"):
                            usable = len(bits) // 8 * 8
                            packed_bits = bits[:usable].reshape(-1, 8)
                            if bit_order == "msb":
                                weights = np.array([128, 64, 32, 16, 8, 4, 2, 1], dtype=np.uint8)
                            else:
                                weights = np.array([1, 2, 4, 8, 16, 32, 64, 128], dtype=np.uint8)
                            payload = np.packbits(packed_bits, axis=1, bitorder="little" if bit_order == "lsb" else "big")
                            # np.packbits already implements MSB ordering; use weighted sum for exact LSB control.
                            if bit_order == "lsb":
                                data = np.sum(packed_bits * weights, axis=1).astype(np.uint8).tobytes()
                            else:
                                data = payload.tobytes()
                            if not data:
                                continue
                            strings = re.findall(rb"[\x20-\x7e]{8,240}", data[:1024 * 1024])
                            magic_hits = []
                            for magic, kind in interesting_magic:
                                pos = data.find(magic)
                                if pos >= 0:
                                    magic_hits.append({"type": kind, "offset": pos})
                            texts = []
                            for item in strings[:80]:
                                text = item.decode("utf-8", "replace")
                                if interesting_encoded_text(text) or re.search(r"(?:flag|ctf|key|pass|secret)", text, re.I):
                                    texts.append(text[:240])
                            xor_candidates = []
                            strong_plaintext_hit = bool(magic_hits) or any(re.search(r"[A-Za-z0-9_]{2,32}\{[^\r\n}]{3,160}\}", text) for text in texts)
                            if not strong_plaintext_hit:
                                try:
                                    try:
                                        from macdfir_sidecar.xor_encoding import xor_embedded_string_candidates
                                    except ImportError:
                                        from xor_encoding import xor_embedded_string_candidates
                                    for xor_key, plaintext, used_rot13, xor_score, fragment_offset in xor_embedded_string_candidates(data):
                                        xor_candidates.append({"xor_key": xor_key, "xor_key_hex": f"0x{xor_key:02x}", "used_rot13": used_rot13, "score": round(xor_score, 3), "fragment_offset": fragment_offset, "plaintext": plaintext.decode("utf-8", "replace")[:1000], "flag_candidates": re.findall(r"[A-Za-z0-9_]{2,32}\{[^\r\n}]{3,160}\}", plaintext.decode("utf-8", "replace"))})
                                except Exception:
                                    pass
                            if not texts and not magic_hits and not xor_candidates:
                                continue
                            score = len(magic_hits) * 10 + sum(2 if re.search(r"(?:flag|ctf)\{", text, re.I) else 1 for text in texts) + len(xor_candidates) * 8
                            flag_candidates = []
                            for text in texts:
                                flag_candidates.extend(re.findall(r"[A-Za-z0-9_]{2,32}\{[^\r\n}]{3,160}\}", text))
                            for xor_candidate in xor_candidates:
                                flag_candidates.extend(xor_candidate.get("flag_candidates") or [])
                            flag_candidates = list(dict.fromkeys(flag_candidates))[:8]
                            payload_path = ""
                            if len(data) <= 4 * 1024 * 1024:
                                try:
                                    zsteg_export_index += 1
                                    export_dir = os.path.join(output_dir, "png_bitplane_payloads")
                                    os.makedirs(export_dir, exist_ok=True)
                                    payload_path = os.path.join(export_dir, f"zsteg_{zsteg_export_index:02d}_{scan_name}_{channels_name}_{bit_count}bit_{bit_order}.bin")
                                    with open(payload_path, "wb") as handle:
                                        handle.write(data)
                                except OSError:
                                    payload_path = ""
                            results.append({
                                "xor_decoded_candidates": xor_candidates[:4],
                                "scan_order": scan_name,
                                "channels": channels_name,
                                "bits": bit_count,
                                "bit_order": bit_order,
                                "payload_size": len(data),
                                "score": score,
                                "magic_hits": magic_hits[:8],
                                "text_candidates": texts[:8],
                                "flag_candidates": flag_candidates,
                                "answer_candidate": flag_candidates[0] if flag_candidates else "",
                                "payload_path": payload_path,
                                "payload_sha256": hashlib.sha256(data).hexdigest() if payload_path else "",
                                "payload_preview": data[:160].decode("utf-8", "replace"),
                            })
                            if flag_candidates:
                                stop_scan = True
                        if stop_scan:
                            break
                    if stop_scan:
                        break
                if stop_scan:
                    break
            results.sort(key=lambda row: (row["score"], len(row.get("text_candidates") or [])), reverse=True)
            if results:
                best_flags = list(dict.fromkeys(flag for row in results for flag in (row.get("flag_candidates") or [])))
                return {"png_bitplane_zsteg_candidates": results[:10], "png_zsteg_flag_candidates": best_flags[:8], "answer_candidate": best_flags[0] if best_flags else ""}
        except Exception as exc:
            return {"png_bitplane_zsteg_error": str(exc)[:240]}
        return {}

    def analyze_arnold_cat(path, image):
        """Detect and invert Arnold cat-map scrambling in square grayscale CTF images.

        The detector is intentionally conservative: natural photos usually have
        color saturation or already-low spatial discontinuity, while cat-map
        scrambled text/QR images are square, near-grayscale and extremely noisy.
        Single-file scans search a broad 1..30 parameter space; directory scans
        use the smaller high-value 20..29 range to keep batch work bounded.
        """
        if image.width != image.height or image.width < 64 or image.width > 1024:
            return {}
        try:
            import cv2
            import numpy as np
        except Exception:
            return {}
        rgb = np.asarray(image.convert("RGB"))
        saturation = float(np.mean(np.max(rgb, axis=2) - np.min(rgb, axis=2))) if rgb.size else 0.0
        if saturation > 12.0:
            return {}
        gray = np.asarray(image.convert("L"))

        def continuity_score(matrix):
            values = matrix.astype(np.int16)
            return float(np.mean(np.abs(np.diff(values, axis=0))) + np.mean(np.abs(np.diff(values, axis=1))))

        original_score = continuity_score(gray)
        if original_score < 20.0:
            return {}
        side = int(image.width)
        yy, xx = np.mgrid[0:side, 0:side]
        if os.path.isfile(target_path):
            parameter_range = range(1, 31)
        else:
            parameter_range = range(20, 30)
        best = {"score": original_score}
        for a in parameter_range:
            for b in parameter_range:
                map_x = ((b * yy + (a * b + 1) * xx) % side).astype(np.float32)
                map_y = ((yy + a * xx) % side).astype(np.float32)
                candidate = gray.copy()
                max_iteration = max(parameter_range)
                min_iteration = min(parameter_range)
                for application_count in range(1, max_iteration + 1):
                    candidate = cv2.remap(candidate, map_x, map_y, interpolation=cv2.INTER_NEAREST)
                    if application_count < min_iteration:
                        continue
                    score = continuity_score(candidate)
                    if score < float(best.get("score", original_score)):
                        best = {"score": score, "a": a, "b": b, "iterations": application_count, "gray": candidate.copy(), "map_x": map_x, "map_y": map_y}
        if "a" not in best or float(best["score"]) > original_score * 0.55:
            return {}
        output_rgb = rgb.copy()
        for _ in range(int(best["iterations"])):
            output_rgb = cv2.remap(output_rgb, best["map_x"], best["map_y"], interpolation=cv2.INTER_NEAREST)
        output_path = os.path.join(output_dir, "arnold_cat_a{}_b{}_i{}_{}".format(best["a"], best["b"], best["iterations"], os.path.basename(path).replace("/", "_") + ".png"))
        output_image = Image.fromarray(output_rgb)
        output_image.save(output_path)
        texts = analyze_ocr(output_path, output_image)
        row = {
            "arnold_cat_detected": True,
            "arnold_cat_a": int(best["a"]),
            "arnold_cat_b": int(best["b"]),
            "arnold_cat_iterations": int(best["iterations"]),
            "arnold_cat_original_continuity": round(original_score, 4),
            "arnold_cat_descrambled_continuity": round(float(best["score"]), 4),
            "arnold_cat_output": output_path,
        }
        if texts:
            joined = "\n".join(texts)[:4000]
            row["arnold_cat_ocr_text"] = texts
            row["arnold_cat_ocr_joined"] = joined
            compact = re.sub(r"\s+", "", joined)
            candidates = []
            match = re.search(r"flag\{([0-9a-zA-Z-]{20,80})\}?", compact, re.I)
            if match:
                payload = match.group(1).rstrip("}")
                base = "flag{" + payload + "}"
                candidates.append(base)
                # Bitmap OCR often renders a closing brace as an extra trailing
                # digit. UUID-shaped flags have a canonical 36-character payload;
                # keep both the raw and length-normalized forms.
                if len(payload) > 36 and payload[:35].count("-") >= 4:
                    payload = payload[:36]
                    candidates.append("flag{" + payload + "}")
                if len(payload) == 36 and payload.count("-") == 4:
                    substitutions = {"2": "e", "0": "o", "1": "l", "5": "s", "8": "b"}
                    for position, char in enumerate(payload):
                        replacement = substitutions.get(char)
                        if not replacement:
                            continue
                        changed = payload[:position] + replacement + payload[position + 1:]
                        candidates.append("flag{" + changed + "}")
            deduped = []
            for candidate in candidates:
                if candidate not in deduped:
                    deduped.append(candidate)
            if deduped:
                row["arnold_cat_flag_candidates"] = deduped[:40]
        return row

    def analyze_animated_gif(path, image):
        if str(getattr(image, "format", "") or "").upper() != "GIF":
            return {}
        try:
            frame_count = int(getattr(image, "n_frames", 1) or 1)
        except Exception:
            frame_count = 1
        if frame_count <= 1:
            return {}
        result = {"gif_frame_count": frame_count}
        frame_dir = os.path.join(output_dir, "gif_frames_" + os.path.basename(path).replace("/", "_").replace(" ", "_"))
        os.makedirs(frame_dir, exist_ok=True)
        frame_paths = []
        qr_rows = []
        seen_frame_qr = set()
        try:
            from PIL import ImageSequence
            for frame_index, frame in enumerate(ImageSequence.Iterator(image)):
                if frame_index >= 160:
                    break
                frame_path = os.path.join(frame_dir, f"frame_{frame_index:04d}.png")
                frame.convert("RGB").save(frame_path)
                frame_paths.append(frame_path)
                for qr_row in analyze_qr(frame_path):
                    key = (qr_row.get("text", ""), qr_row.get("rot13_decoded", ""))
                    if key in seen_frame_qr:
                        continue
                    seen_frame_qr.add(key)
                    enriched = dict(qr_row)
                    enriched["frame_index"] = frame_index
                    enriched["frame_path"] = frame_path
                    qr_rows.append(enriched)
        except Exception as exc:
            result["gif_frame_error"] = str(exc)[:300]
        result["gif_frame_paths"] = frame_paths[:160]
        if qr_rows:
            result["gif_qr_codes"] = qr_rows[:120]
            texts = []
            for qr_row in qr_rows:
                for value in (qr_row.get("rot13_decoded", ""), qr_row.get("text", "")):
                    if value and value not in texts:
                        texts.append(value)
            result["gif_qr_text_joined"] = "\n".join(texts)[:8000]
        return result

    def extract_appended_payloads(path):
        """Export bytes appended after the logical end of PNG/JPEG/GIF containers."""
        result = {}
        try:
            data = open(path, "rb").read()
        except Exception:
            return result
        end_offset = 0
        container = ""
        if data.startswith(b"\x89PNG\r\n\x1a\n"):
            container = "png"
            offset = 8
            while offset + 12 <= len(data):
                length = struct.unpack(">I", data[offset:offset + 4])[0]
                chunk_type = data[offset + 4:offset + 8]
                end = offset + 12 + length
                if end > len(data):
                    break
                if chunk_type == b"IEND":
                    end_offset = end
                    break
                offset = end
        elif data.startswith(b"\xff\xd8"):
            container = "jpeg"
            position = data.find(b"\xff\xd9", 2)
            if position >= 0:
                end_offset = position + 2
        elif data.startswith((b"GIF87a", b"GIF89a")):
            container = "gif"
            position = data.rfind(b"\x3b")
            if position >= 0:
                end_offset = position + 1
        if not end_offset or end_offset >= len(data):
            return result
        trailing = data[end_offset:]
        if len(trailing) < 4:
            return result
        safe = os.path.basename(path).replace("/", "_")
        raw_path = os.path.join(output_dir, f"appended_{safe}.bin")
        with open(raw_path, "wb") as handle:
            handle.write(trailing)
        row = {
            "container": container,
            "logical_end_offset": end_offset,
            "appended_offset": end_offset,
            "appended_size": len(trailing),
            "appended_sha256": hashlib.sha256(trailing).hexdigest(),
            "raw_path": raw_path,
        }
        signatures = []
        for signature, label in [(b"PK\x03\x04", "zip"), (b"PK\x05\x06", "empty-zip-end"), (b"\x1f\x8b", "gzip"), (b"7z\xbc\xaf\x27\x1c", "7z"), (b"Rar!\x1a\x07", "rar"), (b"%PDF-", "pdf"), (b"MZ", "pe"), (b"\x7fELF", "elf")]:
            position = trailing.find(signature)
            if position >= 0:
                signatures.append({"type": label, "relative_offset": position, "absolute_offset": end_offset + position})
        row["embedded_signatures"] = signatures
        zip_position = trailing.find(b"PK\x03\x04")
        if zip_position >= 0:
            import io
            import zipfile
            zip_bytes = trailing[zip_position:]
            zip_path = os.path.join(output_dir, f"appended_zip_{safe}.zip")
            with open(zip_path, "wb") as handle:
                handle.write(zip_bytes)
            row["zip_export_path"] = zip_path
            try:
                with zipfile.ZipFile(io.BytesIO(zip_bytes)) as archive:
                    members = []
                    extract_dir = os.path.join(output_dir, f"appended_zip_extract_{safe}")
                    os.makedirs(extract_dir, exist_ok=True)
                    total_written = 0
                    for info in archive.infolist()[:40]:
                        member_row = {"name": info.filename, "compressed_size": info.compress_size, "size": info.file_size, "crc": hex(info.CRC)}
                        if not info.is_dir() and info.file_size <= 32 * 1024 * 1024 and total_written + info.file_size <= 96 * 1024 * 1024:
                            payload = archive.read(info)
                            safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", info.filename).strip("_") or "member.bin"
                            member_path = os.path.join(extract_dir, safe_name)
                            with open(member_path, "wb") as handle:
                                handle.write(payload)
                            total_written += len(payload)
                            member_row["exported_path"] = member_path
                            member_row["sha256"] = hashlib.sha256(payload).hexdigest()
                        members.append(member_row)
                    row["zip_valid"] = True
                    row["zip_members"] = members
                    row["zip_extract_dir"] = extract_dir
            except Exception as exc:
                row["zip_valid"] = False
                row["zip_error"] = str(exc)[:300]
        result["appended_payloads"] = [row]
        result["appended_payload_manual_next_step"] = "Inspect appended_* raw payload and appended_zip_extract exports. The offsets are relative to the logical end of the image container; identify/extract embedded members manually before trusting decoded content."
        return result


    def analyze_symbol_grid(path, image):
        """Segment pigpen/semaphore-like horizontal symbol ciphers for manual decoding."""
        result = {}
        try:
            width, height = image.size
            if width < 60 or height < 12 or height > 180 or width / max(1, height) < 2.3:
                return result
            gray = image.convert("L")
            pixels = gray.load()
            dark_count = sum(1 for y in range(height) for x in range(width) if pixels[x, y] < 128)
            ratio = dark_count / float(width * height)
            if ratio < 0.005 or ratio > 0.92:
                return result
            foreground_dark = ratio < 0.5
            def ink(x, y):
                value = pixels[x, y]
                return value < 128 if foreground_dark else value >= 128
            column_ink = [sum(1 for y in range(height) if ink(x, y)) for x in range(width)]
            runs = []
            start = None
            for x, count in enumerate(column_ink + [0]):
                if count and start is None:
                    start = x
                if not count and start is not None:
                    runs.append((start, x - 1))
                    start = None
            # Tiny one-column gaps are usually antialiasing inside a glyph;
            # larger repeated gaps are the actual symbol separators.
            merged = []
            for run in runs:
                if merged and run[0] - merged[-1][1] <= 2:
                    merged[-1] = (merged[-1][0], run[1])
                else:
                    merged.append(run)
            runs = merged
            if len(runs) < 3 or len(runs) > 90:
                return result
            widths = [end - start + 1 for start, end in runs]
            gaps = [runs[index + 1][0] - runs[index][1] - 1 for index in range(len(runs) - 1)]
            if not widths or max(widths) > 180 or min(widths) < 3:
                return result
            median_gap = sorted(gaps)[len(gaps) // 2] if gaps else 0
            if median_gap < 1 or median_gap > 30:
                return result
            base = re.sub(r"[^A-Za-z0-9_.-]+", "_", os.path.basename(path))[:80]
            grid_dir = os.path.join(output_dir, "symbol_grids", base)
            os.makedirs(grid_dir, exist_ok=True)
            glyph_rows = []
            normalized = []
            ascii_blocks = []
            for index, (x0, x1) in enumerate(runs, 1):
                crop = gray.crop((max(0, x0 - 1), 0, min(width, x1 + 2), height))
                cpixels = crop.load()
                ys = []
                for yy in range(crop.height):
                    if any((cpixels[xx, yy] < 128) == foreground_dark for xx in range(crop.width)):
                        ys.append(yy)
                if ys:
                    crop = crop.crop((0, max(0, min(ys) - 1), crop.width, min(crop.height, max(ys) + 2)))
                glyph_path = os.path.join(grid_dir, f"glyph_{index:02d}.png")
                scale = max(2, min(10, 160 // max(1, crop.height)))
                enlarged = crop.resize((crop.width * scale, crop.height * scale), Image.Resampling.NEAREST)
                enlarged.save(glyph_path)
                normalized.append((index, crop))
                ink_pixels = sum(1 for yy in range(crop.height) for xx in range(crop.width) if (crop.getpixel((xx, yy)) < 128) == foreground_dark)
                ascii_width = min(58, crop.width)
                ascii_image = crop.resize((ascii_width, max(1, round(crop.height * ascii_width / max(1, crop.width) * 0.52))), Image.Resampling.NEAREST) if crop.width > ascii_width else crop
                lines = []
                for yy in range(ascii_image.height):
                    line = "".join("#" if (ascii_image.getpixel((xx, yy)) < 128) == foreground_dark else " " for xx in range(ascii_image.width)).rstrip()
                    lines.append(line)
                ascii_art = "\n".join(lines).strip("\n")
                ascii_blocks.append(f"### glyph {index}\n```text\n{ascii_art}\n```")
                glyph_rows.append({"index": index, "source_x0": x0, "source_x1": x1, "width": crop.width, "height": crop.height, "ink_pixels": ink_pixels, "export_path": glyph_path, "ascii_art": ascii_art[:5000]})
            cell_w, cell_h = 100, 128
            sheet = Image.new("RGB", (cell_w * len(normalized), cell_h + 22), "white")
            draw = ImageDraw.Draw(sheet)
            for position, (index, crop) in enumerate(normalized):
                thumb = crop.convert("RGB")
                thumb.thumbnail((cell_w - 10, cell_h - 10), Image.Resampling.NEAREST)
                x = position * cell_w + (cell_w - thumb.width) // 2
                y = 20 + (cell_h - 10 - thumb.height) // 2
                sheet.paste(thumb, (x, y))
                draw.text((position * cell_w + 4, 3), str(index), fill="red")
            sheet_path = os.path.join(grid_dir, "indexed_contact_sheet.png")
            sheet.save(sheet_path)
            symbol_handoff_path = os.path.join(grid_dir, "symbol_grid_manual_decode.md")
            with open(symbol_handoff_path, "w", encoding="utf-8") as handle:
                handle.write("# Symbol Grid Manual Decode Handoff\n\n")
                handle.write(f"source: `{path}`\n\n")
                handle.write(f"Detected {len(glyph_rows)} glyph-like horizontal segments. The glyph numbering is positional only; no alphabet mapping is asserted. Compare against pigpen/semaphore/variant cipher keys manually because rotation, mirrored grids, dots and custom alphabets change the plaintext.\n\n")
                handle.write(f"indexed contact sheet: `{sheet_path}`\n\n")
                handle.write("\n\n".join(ascii_blocks[:100]))
                handle.write("\n")
            result["symbol_grid"] = {
                "glyph_count": len(glyph_rows),
                "glyphs": glyph_rows,
                "indexed_contact_sheet": sheet_path,
                "manual_decode_handoff": symbol_handoff_path,
                "median_separator_gap": median_gap,
                "foreground": "dark" if foreground_dark else "light",
            }
            result["symbol_grid_manual_next_step"] = "Open the indexed contact sheet and per-glyph crops. The ASCII blocks in symbol_grid_manual_decode.md preserve glyph order but not an alphabet mapping; decode manually against pigpen/semaphore/custom keys and treat any plaintext as unverified until cross-checked."
        except Exception as exc:
            result["symbol_grid_error"] = str(exc)[:300]
        return result

    def analyze_lsb(path, image):
        import numpy as np
        rgb = image.convert("RGB")
        arr = np.asarray(rgb, dtype=np.uint8)
        total_pixels = int(arr.shape[0] * arr.shape[1])
        channels = [arr[:, :, index].reshape(-1) for index in range(3)]
        row = {"file": path, "format": image.format, "width": image.width, "height": image.height, "pixel_count": total_pixels}
        ocr_texts = analyze_ocr(path, image)
        if ocr_texts:
            row["ocr_text"] = ocr_texts
            row["ocr_text_joined"] = "\n".join(ocr_texts)[:4000]
        qr_rows = analyze_qr(path)
        if qr_rows:
            row["qr_codes"] = qr_rows
            qr_texts = []
            for item in qr_rows:
                for value in (item.get("rot13_decoded", ""), item.get("text", "")):
                    if value and value not in qr_texts:
                        qr_texts.append(value)
            row["qr_text_joined"] = "\n".join(qr_texts)[:4000]
        row.update(analyze_animated_gif(path, image))
        try:
            row.update(extract_appended_payloads(path))
        except Exception as exc:
            row["appended_payload_error"] = str(exc)[:300]
        try:
            row.update(analyze_symbol_grid(path, image))
        except Exception as exc:
            row["symbol_grid_error"] = str(exc)[:300]
        try:
            row.update(analyze_arnold_cat(path, image))
        except Exception as exc:
            row["arnold_cat_error"] = str(exc)[:300]
        metadata_values = []
        try:
            for key, value in image.info.items():
                if isinstance(value, bytes):
                    value = value.decode("utf-8", "replace")
                if isinstance(value, (str, int, float)):
                    text_value = str(value)
                    metadata_values.append((str(key), text_value))
            exif = image.getexif()
            for tag_id, value in exif.items():
                text_value = str(value if isinstance(value, (str, int, float)) else repr(value))
                metadata_values.append((f"exif_{tag_id}", text_value))
        except Exception:
            pass
        decoded_metadata = []
        for key, value in metadata_values[:80]:
            if len(value) > 200000:
                continue
            candidates = recursive_text_candidates(value.encode("utf-8", "replace"))
            if candidates:
                decoded_metadata.append({"field": key, "candidates": candidates[:8]})
        if metadata_values:
            row["media_metadata_fields"] = {key: value[:1000] for key, value in metadata_values[:40]}
        if decoded_metadata:
            row["metadata_decoded_candidates"] = decoded_metadata
        row.update(analyze_steghide(path, image, ocr_texts))
        row.update(analyze_png_bitplanes(path, image))
        bits = np.array([], dtype=np.uint8)
        # Spatial bitplanes are authoritative for PNG/BMP lossless images. On
        # large JPEGs they are mostly compression noise and cost gigabytes of
        # RAM plus repeated full-image QR scans, so only scan small JPEGs.
        scan_spatial_bitplanes = str(image.format or "").upper() in {"PNG", "BMP"} or total_pixels <= 1_000_000
        for channel_name, values in zip(["red", "green", "blue"], channels):
            lsb = (values & 1).astype(np.uint8)
            ones = int(np.sum(lsb))
            total = int(len(lsb))
            transitions = int(np.sum(lsb[1:] != lsb[:-1])) if total > 1 else 0
            row[f"{channel_name}_lsb_one_ratio"] = round(ones / total, 6) if total else 0
            row[f"{channel_name}_lsb_transition_ratio"] = round(transitions / max(1, total - 1), 6)
            if channel_name == "red":
                bits = lsb[:min(len(lsb), 32768)]
            if not scan_spatial_bitplanes:
                continue
            channel_index = {"red": 0, "green": 1, "blue": 2}[channel_name]
            bitplane_qr_rows = []
            bitplane_paths = []
            for bit_index in range(4):
                try:
                    plane = ((values >> bit_index) & 1).astype(np.uint8) * np.uint8(255)
                    plane_path = os.path.join(output_dir, f"bitplane_{channel_name}{bit_index}_{os.path.basename(path)}.png".replace("/", "_"))
                    plane_image = Image.frombytes("L", rgb.size, plane.tobytes())
                    plane_image.save(plane_path)
                    bitplane_paths.append(plane_path)
                    qr_rows = analyze_qr(plane_path)
                    for qr_row in qr_rows:
                        qr_row["bitplane_channel"] = channel_name
                        qr_row["bitplane_bit"] = bit_index
                        qr_row["bitplane_path"] = plane_path
                        bitplane_qr_rows.append(qr_row)
                except Exception:
                    pass
            if channel_name == "red":
                row["red_lsb_bitplane"] = bitplane_paths[0] if bitplane_paths else ""
            if bitplane_paths:
                row[f"{channel_name}_bitplanes"] = bitplane_paths
            if bitplane_qr_rows:
                row[f"{channel_name}_bitplane_qr_codes"] = bitplane_qr_rows
        usable = len(bits) // 8 * 8
        extracted = np.packbits(bits[:usable]) if usable else np.array([], dtype=np.uint8)
        printable_count = sum(1 for byte in extracted[:4096] if int(byte) in printable)
        row["red_lsb_extracted_preview"] = bytes(extracted[:160]).decode("utf-8", "replace")
        row["red_lsb_printable_ratio"] = round(printable_count / max(1, min(len(extracted), 4096)), 6) if len(extracted) else 0
        if scan_spatial_bitplanes and total_pixels <= 250_000:
            bitplane_ocr_rows = []
            try:
                from PIL import ImageOps
                for bit_index in (0, 1):
                    rgb_planes = []
                    for channel_index in range(3):
                        rgb_planes.append(((arr[:, :, channel_index] >> bit_index) & 1).astype(np.uint8) * np.uint8(255))
                    stacked = np.stack(rgb_planes)
                    composites = {"rgb_min": stacked.min(axis=0).astype(np.uint8), "rgb_max": stacked.max(axis=0).astype(np.uint8)}
                    for composite_name, plane_array in composites.items():
                        for inverted in (False, True):
                            plane_image = Image.fromarray(plane_array, mode="L")
                            if inverted:
                                plane_image = ImageOps.invert(plane_image)
                            safe_name = os.path.basename(path).replace("/", "_")
                            plane_path = os.path.join(output_dir, f"bitplane_ocr_{composite_name}{bit_index}{'_inv' if inverted else ''}_{safe_name}.png")
                            plane_image.save(plane_path)
                            entries = analyze_ocr_details(plane_path, plane_image)
                            if not entries:
                                continue
                            texts = []
                            for entry in entries:
                                if entry["text"] not in texts:
                                    texts.append(entry["text"])
                            joined = "\n".join(texts)[:4000]
                            reconstructed = reconstruct_ocr_flag_candidates(entries)
                            for wrapped in normalize_wrapped_ocr_flags(joined) + corrected_ocr_flag_candidates(joined):
                                if wrapped not in reconstructed:
                                    reconstructed.append(wrapped)
                            bitplane_ocr_rows.append({"bit": bit_index, "composite": composite_name, "inverted": inverted, "path": plane_path, "texts": texts[:20], "text_joined": joined, "reconstructed_candidates": reconstructed[:8]})
            except Exception as exc:
                row["bitplane_ocr_error"] = str(exc)[:240]
            if bitplane_ocr_rows:
                row["bitplane_ocr"] = bitplane_ocr_rows[:12]
                row["bitplane_ocr_text_joined"] = "\n".join(item["text_joined"] for item in bitplane_ocr_rows if item.get("text_joined"))[:4000]
        channel_lsb_candidates = []
        for channel_name, values in zip(["red", "green", "blue"], channels):
            channel_bits = (values[:32768] & 1).astype(np.uint8)
            bit_variants = {"msb_first": channel_bits}
            grouped = channel_bits[:len(channel_bits) // 8 * 8].reshape(-1, 8)
            bit_variants["lsb_first"] = grouped[:, ::-1].reshape(-1)
            for bit_order, variant_bits in bit_variants.items():
                packed_variant = np.packbits(variant_bits[:len(variant_bits) // 8 * 8]).tobytes()
                ascii_hits = [match.group(0).decode("ascii", "replace") for match in re.finditer(rb"[A-Za-z0-9][A-Za-z0-9 _.,:;!?{}()<>|@#$%^&*+=/'\\\"-]{7,}", packed_variant[:2048])]
                ascii_hits = [hit.strip() for hit in ascii_hits if len(hit.strip()) >= 8]
                xor_candidates = []
                try:
                    try:
                        from macdfir_sidecar.xor_encoding import xor_embedded_string_candidates
                    except ImportError:
                        from xor_encoding import xor_embedded_string_candidates
                    for xor_key, plaintext, used_rot13, xor_score, fragment_offset in xor_embedded_string_candidates(packed_variant):
                        xor_candidates.append({"xor_key": xor_key, "xor_key_hex": f"0x{xor_key:02x}", "used_rot13": used_rot13, "score": round(xor_score, 3), "fragment_offset": fragment_offset, "plaintext": plaintext.decode("utf-8", "replace")[:1000], "flag_candidates": re.findall(r"[A-Za-z0-9_]{2,32}\{[^\r\n}]{3,160}\}", plaintext.decode("utf-8", "replace")), "manual_next_step": "Single-channel LSB payload decoded by one-byte XOR brute force over embedded printable strings. Validate payload boundaries/key manually because trailing pixel noise is not part of the message."})
                except Exception:
                    pass
                if not ascii_hits and not xor_candidates:
                    continue
                candidate = {"channel": channel_name, "bit_order": bit_order, "strings": ascii_hits[:12], "xor_decoded_candidates": xor_candidates[:4]}
                meaningful = [hit for hit in ascii_hits if re.search(r"[A-Za-z]{4,}", hit)]
                if meaningful or xor_candidates:
                    safe_name = os.path.basename(path).replace("/", "_")
                    candidate_path = os.path.join(output_dir, f"lsb_{channel_name}_{bit_order}_{safe_name}.bin")
                    with open(candidate_path, "wb") as handle:
                        handle.write(packed_variant)
                    candidate["payload_path"] = candidate_path
                    candidate["sha256"] = hashlib.sha256(packed_variant).hexdigest()
                    candidate_lsb_score = sum(32 <= byte <= 126 or byte in (9, 10, 13) for byte in packed_variant[:512]) / max(1, min(512, len(packed_variant)))
                    candidate["printable_ratio_first512"] = round(candidate_lsb_score, 4)
                    channel_lsb_candidates.append(candidate)
        if channel_lsb_candidates:
            row["channel_lsb_text_candidates"] = channel_lsb_candidates[:12]
        if total_pixels <= 4_000_000:
            interleaved = (arr.reshape(-1, 3) & 1).astype(np.uint8).reshape(-1)
            packed = np.packbits(interleaved[:len(interleaved) // 8 * 8]).tobytes()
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

    def export_image_restoration_variants(path, image):
        """Export conservative deblur/sharpen variants for manual visual接手."""
        try:
            import numpy as np
        except Exception:
            return [], []
        if image.width * image.height > 700_000 or min(image.width, image.height) < 8:
            return [], []
        rgb = image.convert("RGB")
        arr = np.array(rgb, dtype=np.float32) / 255.0
        height, width = arr.shape[:2]
        safe_name = os.path.basename(path).replace("/", "_")
        restore_dir = os.path.join(output_dir, "image_restoration")
        os.makedirs(restore_dir, exist_ok=True)
        variants = []

        def normalized(array):
            return Image.fromarray((np.clip(array, 0, 1) * 255).astype(np.uint8), mode="RGB")

        def kernel_image(kernel):
            psf = np.zeros((height, width), dtype=np.float32)
            kh, kw = kernel.shape
            y0 = height // 2 - kh // 2
            x0 = width // 2 - kw // 2
            psf[y0:y0 + kh, x0:x0 + kw] = kernel
            return np.roll(np.roll(psf, -height // 2, axis=0), -width // 2, axis=1)

        def wiener(source, kernel, nsr):
            psf = kernel_image(kernel)
            transfer = np.fft.fft2(psf)
            denominator = np.abs(transfer) ** 2 + nsr
            channels = []
            for channel in range(3):
                observed = np.fft.fft2(source[:, :, channel])
                estimate = np.real(np.fft.ifft2(np.conj(transfer) * observed / denominator))
                channels.append(estimate)
            return np.stack(channels, axis=2)

        def gaussian_kernel(size, sigma):
            axis = np.arange(size, dtype=np.float32) - size // 2
            xx, yy = np.meshgrid(axis, axis)
            kernel = np.exp(-(xx * xx + yy * yy) / (2 * sigma * sigma))
            return (kernel / kernel.sum()).astype(np.float32)

        basic = [
            ("nearest4x", rgb.resize((width * 4, height * 4), Image.Resampling.NEAREST)),
            ("lanczos4x_unsharp", rgb.resize((width * 4, height * 4), Image.Resampling.LANCZOS).filter(ImageFilter.UnsharpMask(radius=2, percent=220, threshold=1))),
            ("grayscale_autocontrast", ImageOps.autocontrast(rgb.convert("L")).resize((width * 4, height * 4), Image.Resampling.NEAREST).convert("RGB")),
        ]
        for name, variant in basic:
            output = os.path.join(restore_dir, f"{name}_{safe_name}.png")
            variant.save(output)
            variants.append({"kind": name, "path": output})
        for size, sigma in ((5, 0.8), (7, 1.2), (9, 1.7)):
            kernel = gaussian_kernel(size, sigma)
            for nsr in (0.01, 0.03):
                try:
                    estimate = wiener(arr, kernel, nsr)
                    estimate_image = normalized(estimate).resize((width * 4, height * 4), Image.Resampling.NEAREST)
                    output = os.path.join(restore_dir, f"wiener_g{sigma}_nsr{nsr}_{safe_name}.png")
                    estimate_image.save(output)
                    variants.append({"kind": f"wiener_gaussian{sigma}_nsr{nsr}", "path": output})
                except Exception:
                    pass
        ocr_rows = []
        for item in variants[:12]:
            try:
                with Image.open(item["path"]) as variant_image:
                    entries = analyze_ocr_details(item["path"], variant_image)
                texts = []
                for entry in entries:
                    if entry["text"] not in texts:
                        texts.append(entry["text"])
                if texts:
                    joined = "\n".join(texts)[:3000]
                    reconstructed = reconstruct_ocr_flag_candidates(entries)
                    for wrapped in normalize_wrapped_ocr_flags(joined) + corrected_ocr_flag_candidates(joined):
                        if wrapped not in reconstructed:
                            reconstructed.append(wrapped)
                    ocr_rows.append({"kind": item["kind"], "path": item["path"], "texts": texts[:12], "text_joined": joined, "reconstructed_candidates": reconstructed[:8]})
            except Exception:
                pass
        return variants, ocr_rows

    def analyze_ocr_rows(path, image):
        row = {"file": path, "format": image.format, "width": image.width, "height": image.height, "mode": image.mode}
        exif = image.getexif()
        for tag_id, value in exif.items():
            if tag_id in {271, 272, 306, 36867, 36868}:
                try:
                    row[f"exif_{tag_id}"] = value if isinstance(value, (str, int, float)) else repr(value)
                except Exception:
                    pass
        ocr_details = analyze_ocr_details(path, image)
        texts = []
        for entry in ocr_details:
            if entry["text"] not in texts:
                texts.append(entry["text"])
        if texts:
            row["ocr_text"] = texts
            row["ocr_text_joined"] = "\n".join(texts)[:4000]
            row["ocr_entries"] = ocr_details[:30]
            reconstructed = reconstruct_ocr_flag_candidates(ocr_details)
            for wrapped in normalize_wrapped_ocr_flags(row["ocr_text_joined"]) + corrected_ocr_flag_candidates(row["ocr_text_joined"]):
                if wrapped not in reconstructed:
                    reconstructed.append(wrapped)
            if reconstructed:
                row["ocr_reconstructed_candidates"] = reconstructed
        qr_rows = analyze_qr(path)
        if qr_rows:
            row["qr_codes"] = qr_rows
            qr_texts = []
            for item in qr_rows:
                for value in (item.get("rot13_decoded", ""), item.get("text", "")):
                    if value and value not in qr_texts:
                        qr_texts.append(value)
            row["qr_text_joined"] = "\n".join(qr_texts)[:4000]
        row.update(analyze_animated_gif(path, image))
        stem = os.path.splitext(os.path.basename(path))[0]
        copy_key = re.sub(r"\d+", "#", stem)
        sibling_copy_count = 0
        try:
            for sibling in os.listdir(os.path.dirname(path) or "."):
                sibling_stem = os.path.splitext(sibling)[0]
                if re.sub(r"\d+", "#", sibling_stem) == copy_key and sibling.lower().endswith((".png", ".jpg", ".jpeg", ".bmp")):
                    sibling_copy_count += 1
        except Exception:
            sibling_copy_count = 0
        if sibling_copy_count < 3 and (not texts or len(row.get("ocr_text_joined", "")) < 24):
            restoration_variants, restoration_ocr = export_image_restoration_variants(path, image)
            if restoration_variants:
                row["image_restoration_exports"] = restoration_variants
                row["restoration_manual_next_step"] = "Inspect the exported sharpening and Wiener-deconvolution variants visually. They are conservative enhancement hypotheses, not proof of the original pixels; compare multiple variants before transcribing blurred text."
            if restoration_ocr:
                row["image_restoration_ocr"] = restoration_ocr[:12]
                row["restoration_ocr_text_joined"] = "\n".join(item["text_joined"] for item in restoration_ocr if item.get("text_joined"))[:4000]
        rows.append(row)

    av_seen = 0
    wordgrid_seen = 0
    if mode == "aiforensics":
        av_seen = analyze_ai_forensics(max_files)
    elif mode == "steg":
        av_seen = analyze_av()
        wordgrid_seen = analyze_word_grids()
    for path in ([] if mode == "aiforensics" else image_paths()):
        if seen >= max_files:
            break
        try:
            analysis_path, repair_info = prepare_png(path)
            before_rows = len(rows)
            with Image.open(analysis_path) as image:
                try:
                    preview_path = export_image_preview(analysis_path, image)
                except Exception:
                    preview_path = ""
                if mode == "exif":
                    add_exif(analysis_path, image)
                elif mode == "ocr":
                    analyze_ocr_rows(analysis_path, image)
                else:
                    analyze_lsb(analysis_path, image)
                seen += 1
            if len(rows) > before_rows:
                rows[-1]["file"] = path
                if preview_path:
                    rows[-1]["manual_preview_path"] = preview_path
                    rows[-1]["manual_next_step"] = "A normalized PNG preview is exported for direct analyst inspection even when the original uses HEIC/HEIF or another camera/container format; return to the original evidence file for exact pixels and metadata."
                rows[-1].update(repair_info)
        except Exception as exc:
            rows.append({"file": path, "error": str(exc)})
    def analyze_pixelshift_image_sets():
        """Export manual super-resolution/combination intermediates for copy sets."""
        if not os.path.isdir(target_path):
            return 0
        try:
            import numpy as np
        except Exception:
            return 0
        grouped = {}
        for root, _dirs, files in os.walk(target_path):
            for name in files:
                if not name.lower().endswith((".png", ".jpg", ".jpeg", ".bmp")):
                    continue
                path = os.path.join(root, name)
                try:
                    with Image.open(path) as probe:
                        key = (root, probe.size, probe.mode, probe.format)
                except Exception:
                    continue
                stem = os.path.splitext(name)[0]
                copyish = re.sub(r"\d+", "#", stem)
                grouped.setdefault((key, copyish), []).append(path)
        made = 0
        for (_key, copyish), paths in sorted(grouped.items(), key=lambda item: len(item[1]), reverse=True):
            paths = sorted(paths)
            if made >= 4 or len(paths) < 3 or len(paths) > 32:
                continue
            if "#" not in copyish and len(paths) < 5:
                continue
            try:
                images = []
                for path in paths:
                    with Image.open(path) as source:
                        images.append((path, source.convert("RGB").copy()))
                width, height = images[0][1].size
                if width * height > 2_000_000 or width < 16 or height < 8:
                    continue
                gray = [np.array(image.convert("L"), dtype=np.float32) for _path, image in images]
                base = gray[0]
                shifts = [(0, 0)]
                for candidate in gray[1:]:
                    best = (0.0, 0, 0)
                    max_shift = min(12, max(2, min(width, height) // 3))
                    for dy in range(-max_shift, max_shift + 1):
                        for dx in range(-max_shift, max_shift + 1):
                            ys = slice(max(0, dy), min(height, height + dy))
                            xs = slice(max(0, dx), min(width, width + dx))
                            bys = slice(max(0, -dy), min(height, height - dy))
                            bxs = slice(max(0, -dx), min(width, width - dx))
                            aa = candidate[ys, xs]
                            bb = base[bys, bxs]
                            if aa.size < 64 or np.std(aa) < 1e-6 or np.std(bb) < 1e-6:
                                continue
                            corr = float(np.corrcoef(aa.ravel(), bb.ravel())[0, 1])
                            if corr > best[0]:
                                best = (corr, dx, dy)
                    shifts.append((best[1], best[2], round(best[0], 5)))
                def shifted(array, dx, dy):
                    out = np.full_like(array, np.nan, dtype=np.float32)
                    ys = slice(max(0, dy), min(height, height + dy))
                    xs = slice(max(0, dx), min(width, width + dx))
                    sy = slice(max(0, -dy), min(height, height - dy))
                    sx = slice(max(0, -dx), min(width, width - dx))
                    out[ys, xs] = array[sy, sx]
                    return out
                aligned = []
                for (_path, image), shift_row in zip(images, shifts):
                    dx, dy = shift_row[0], shift_row[1]
                    aligned.append(shifted(np.array(image, dtype=np.float32), -dx, -dy))
                stack = np.stack(aligned)
                set_dir = os.path.join(output_dir, "pixelshift_sets")
                os.makedirs(set_dir, exist_ok=True)
                safe_group = re.sub(r"[^A-Za-z0-9_.-]+", "_", os.path.basename(os.path.dirname(paths[0])) + "_" + copyish)[:100]
                exported = []
                composites = {}
                with np.errstate(invalid="ignore"):
                    composites["registered_mean"] = np.nanmean(stack, axis=0)
                    composites["registered_median"] = np.nanmedian(stack, axis=0)
                    composites["registered_min"] = np.nanmin(stack, axis=0)
                    composites["registered_max"] = np.nanmax(stack, axis=0)
                composite_paths = []
                for name, array in composites.items():
                    array = np.nan_to_num(array, nan=255.0).clip(0, 255).astype(np.uint8)
                    composite = Image.fromarray(array, mode="RGB")
                    scale = 3 if width >= 300 else 4
                    nearest = composite.resize((width * scale, height * scale), Image.Resampling.NEAREST)
                    sharpened = composite.resize((width * scale, height * scale), Image.Resampling.LANCZOS).filter(ImageFilter.UnsharpMask(radius=2, percent=180, threshold=2))
                    nearest_path = os.path.join(set_dir, f"{safe_group}_{name}_nearest.png")
                    sharpened_path = os.path.join(set_dir, f"{safe_group}_{name}_sharpened.png")
                    nearest.save(nearest_path)
                    sharpened.save(sharpened_path)
                    exported.extend([nearest_path, sharpened_path])
                    composite_paths.append({"kind": name, "nearest": nearest_path, "sharpened": sharpened_path})
                label_height = 18
                sheet_scale = 2 if width >= 300 else 3
                sheet = Image.new("RGB", (width * sheet_scale, (height * sheet_scale + label_height) * len(images)), "white")
                draw = ImageDraw.Draw(sheet)
                for index, (path, image) in enumerate(images):
                    y = index * (height * sheet_scale + label_height)
                    sheet.paste(image.resize((width * sheet_scale, height * sheet_scale), Image.Resampling.NEAREST), (0, y + label_height))
                    draw.text((3, y + 2), f"{index}: {os.path.basename(path)} shift={shifts[index]}", fill=(0, 0, 0))
                contact_path = os.path.join(set_dir, f"{safe_group}_contact_sheet.png")
                sheet.save(contact_path)
                exported.append(contact_path)
                ocr_rows = []
                for item in composite_paths:
                    for variant in ("nearest", "sharpened"):
                        composite_path = item[variant]
                        try:
                            with Image.open(composite_path) as composite_image:
                                entries = analyze_ocr_details(composite_path, composite_image)
                            texts = []
                            for entry in entries:
                                if entry["text"] not in texts:
                                    texts.append(entry["text"])
                            if texts:
                                reconstructed = reconstruct_ocr_flag_candidates(entries)
                                joined = "\n".join(texts)[:3000]
                                for wrapped in normalize_wrapped_ocr_flags(joined) + corrected_ocr_flag_candidates(joined):
                                    if wrapped not in reconstructed:
                                        reconstructed.append(wrapped)
                                ocr_rows.append({"kind": item["kind"], "variant": variant, "path": composite_path, "texts": texts[:12], "text_joined": joined, "reconstructed_candidates": reconstructed[:8]})
                        except Exception:
                            pass
                rows.append({
                    "file": os.path.dirname(paths[0]),
                    "record_type": "pixelshift_image_set",
                    "image_count": len(images),
                    "width": width,
                    "height": height,
                    "copy_key": copyish,
                    "estimated_integer_shifts": shifts,
                    "composite_exports": composite_paths,
                    "contact_sheet": contact_path,
                    "exported_intermediates": exported,
                    "ocr_results": ocr_rows[:12],
                    "ocr_text_joined": "\n".join(item["text_joined"] for item in ocr_rows if item.get("text_joined"))[:4000],
                    "manual_next_step": "Open the contact sheet and registered min/median/mean/max composites visually. These copies are aligned using estimated integer translations; no unique inverse is assumed, so inspect multiple composites before transcribing obscured text.",
                })
                made += 1
            except Exception:
                continue
        return made

    pixelshift_sets = analyze_pixelshift_image_sets()
    with open(rows_output, "w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    result["files"] = seen + av_seen + wordgrid_seen
    result["rows"] = len(rows)
    result["ok"] = True
except Exception as exc:
    result["error"] = str(exc)
    result["traceback"] = traceback.format_exc()
print(json.dumps(result, ensure_ascii=False))
'''


def steghide_binary() -> str:
    bundled = toolchain_root() / "binaries" / "steghide" / "steghide"
    if bundled.exists():
        return str(bundled)
    found = shutil.which("steghide")
    return found or ""


def write_media_analyst_handoff(output_dir: Path, rows_path: Path, mode: str, target: Path) -> dict[str, int]:
    """Write a manual-analysis handoff for exported media intermediates."""
    rows = []
    try:
        for line in rows_path.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(row, dict):
                rows.append(row)
    except OSError:
        rows = []

    def rel(value: str) -> str:
        try:
            path = Path(value)
            if path.is_absolute() and path.exists():
                return os.path.relpath(path, output_dir)
        except Exception:
            pass
        return ""

    def collect_paths(value, output):
        if isinstance(value, str):
            relative = rel(value)
            if relative:
                output.append(relative)
        elif isinstance(value, list):
            for item in value:
                collect_paths(item, output)
        elif isinstance(value, dict):
            for item in value.values():
                collect_paths(item, output)

    handoff_rows = []
    for row in rows:
        exported = []
        collect_paths(row, exported)
        exported = sorted(set(exported))
        text_bits = []
        for key in ("authenticity_assessment", "generation_tool", "mismatch_explanation", "ocr_text_joined", "restoration_ocr_text_joined", "qr_text_joined", "bitplane_ocr_text_joined", "arnold_cat_ocr_joined", "red_lsb_extracted_preview", "rgb_lsb_hidden_preview", "dtmf_digits", "dtmf_ascii_text", "morse_text"):
            value = row.get(key)
            if value:
                text_bits.append(f"{key}={str(value)[:600]}")
        for key in ("qr_codes", "gif_qr_codes", "arnold_cat_flag_candidates", "ocr_reconstructed_candidates", "rgb_lsb_decoded_candidates", "steghide_decoded_candidates"):
            value = row.get(key)
            if value:
                text_bits.append(f"{key}={json.dumps(value, ensure_ascii=False)[:900]}")
        next_steps = []
        for step_key in ("manual_next_step", "restoration_manual_next_step", "dual_tone_nibble_manual_next_step", "audio_activity_manual_next_step", "xy_oscilloscope_manual_next_step", "sstv_manual_next_step", "iqfsk_manual_next_step", "appended_payload_manual_next_step", "radio_decode_manual_next_step", "mp4_atom_manual_next_step", "symbol_grid_manual_next_step"):
            explicit_next_step = row.get(step_key)
            if explicit_next_step:
                next_steps.append(str(explicit_next_step))
        if any("bitplane" in item for item in exported):
            next_steps.append("Open the exported bit-plane images visually; hidden QR/text often becomes obvious before OCR does.")
        if any("rgb_lsb_payload" in item for item in exported):
            next_steps.append("Inspect the extracted LSB payload as a file carving target; identify magic bytes before decoding further.")
        if row.get("arnold_cat_flag_candidates") or row.get("ocr_reconstructed_candidates"):
            next_steps.append("Review reconstructed flag candidates manually because OCR ordering and similar glyphs can be ambiguous.")
        if row.get("authenticity_assessment"):
            next_steps.append("Compare the original image visually with metadata findings before deciding generated/edited versus original capture.")
        handoff_rows.append({
            "file": row.get("file", ""),
            "format": row.get("format", row.get("pil_format", "")),
            "width": row.get("width", ""),
            "height": row.get("height", ""),
            "exported_intermediates": exported,
            "findings": text_bits,
            "manual_next_steps": next_steps,
        })
    payload = {"mode": mode, "target_path": str(target), "row_count": len(rows), "rows": handoff_rows}
    (output_dir / "media_analyst_handoff.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = [
        "# Media Analyst Handoff",
        "",
        f"- mode: `{mode}`",
        f"- target: `{target}`",
        f"- files/rows: {len(rows)}",
        "",
        "Exported paths are relative to this media job output directory. They are intended for direct visual/manual continuation when automatic analysis cannot finish the challenge.",
        "",
    ]
    for index, row in enumerate(handoff_rows[:200], 1):
        lines.append(f"## {index}. {row['file']}")
        lines.append("")
        if row.get("format") or row.get("width"):
            lines.append(f"- image: `{row.get('format', '')}` {row.get('width', '')}x{row.get('height', '')}")
        if row["exported_intermediates"]:
            lines.append("- exported intermediates:")
            for item in row["exported_intermediates"][:80]:
                lines.append(f"  - `{item}`")
        if row["findings"]:
            lines.append("- findings:")
            for item in row["findings"][:20]:
                lines.append(f"  - `{item.replace('`', chr(39))[:500]}`")
        if row["manual_next_steps"]:
            lines.append("- suggested manual continuation:")
            for item in row["manual_next_steps"]:
                lines.append(f"  - {item}")
        lines.append("")
    (output_dir / "media_analyst_handoff.md").write_text("\n".join(lines), encoding="utf-8")
    return {"rows": len(rows), "exported_intermediate_rows": sum(1 for row in handoff_rows if row["exported_intermediates"])}


def run_media_analysis(case_path: str, evidence_id: int, mode: str = "exif", timeout: int = 1200, max_files: int = 1000, target_path: str = "") -> dict[str, Any]:
    if mode not in {"exif", "steg", "ocr", "aiforensics"}:
        raise ValueError("mode 必须是 exif、ocr、steg 或 aiforensics")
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
        .replace("__STEGHIDE_BIN__", repr(steghide_binary()))
    )
    runner.write_text(source, encoding="utf-8")
    try:
        shutil.copyfile(Path(__file__).with_name("xor_encoding.py"), output_dir / "xor_encoding.py")
    except OSError:
        pass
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
    handoff_stats = write_media_analyst_handoff(output_dir, rows_path, mode, target)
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
            {"exif": "EXIF", "ocr": "Image OCR", "steg": "LSB Steganography", "aiforensics": "AI Media Forensics"}[mode],
            row_count,
            str(rows_path),
            utc_now(),
            json.dumps({"mode": mode, "files": runner_result.get("files", 0), "target_path": str(target), "analyst_handoff": handoff_stats}, ensure_ascii=False),
        ),
    )
    conn.commit()
    result = {"artifact_id": int(cur.lastrowid), "row_count": row_count, "files": runner_result.get("files", 0)}
    update_job(conn, job_id, status="completed", progress=100, message=f"完成，{row_count} 行媒体分析结果", result=result)
    return {"job_id": job_id, "status": "completed", **result}
