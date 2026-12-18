from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

MAGICS: list[tuple[bytes, str]] = [
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff\xe0", "jpg"),
    (b"\xff\xd8\xff\xe1", "jpg"),
    (b"\xff\xd8\xff\xdb", "jpg"),
    (b"GIF89a", "gif"),
    (b"GIF87a", "gif"),
    (b"RIFF", "riff"),
    (b"PK\x03\x04", "zip"),
    (b"Rar!\x1a\x07\x00", "rar"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"%PDF-", "pdf"),
    (b"\x00\x00\x00\x18ftypmp42", "mp4"),
    (b"\x00\x00\x00\x20ftypisom", "mp4"),
    (b"\x00\x00\x00\x18ftypisom", "mp4"),
    (b"BM", "bmp"),
]


def detect_plaintext_type(data: bytes) -> str:
    if data.startswith(b"RIFF") and len(data) >= 12:
        if data[8:12] == b"WEBP":
            return "webp"
        if data[8:12] == b"WAVE":
            return "wav"
        if data[8:12] == b"AVI ":
            return "avi"
    if len(data) >= 12 and data[4:8] == b"ftyp":
        return "mp4"
    for magic, ext in MAGICS:
        if ext == "riff":
            continue
        if data.startswith(magic):
            return ext
    return "bin"


def detect_xor_key(data: bytes) -> tuple[int, str] | None:
    """Infer WeChat's single-byte XOR key from a known plaintext file magic."""
    if len(data) < 6:
        return None
    for magic, ext in MAGICS:
        if len(data) < len(magic):
            continue
        key = data[0] ^ magic[0]
        if all(data[index] ^ key == magic[index] for index in range(len(magic))):
            if ext == "bmp":
                # BMP has a two-byte signature; require the usual zeroed high
                # bytes of the little-endian file-size field to avoid noise.
                if len(data) < 8 or any((data[index] ^ key) != 0 for index in range(5, 8)):
                    continue
            if ext == "riff":
                decoded_type = detect_plaintext_type(bytes(value ^ key for value in data[:16]))
                if decoded_type not in {"webp", "wav", "avi"}:
                    continue
                return key, decoded_type
            return key, ext
    return None


def decrypt_wechat_dat(path: Path, output_dir: Path, max_size: int = 80 * 1024 * 1024) -> dict[str, Any] | None:
    try:
        if not path.is_file() or path.stat().st_size > max_size or path.stat().st_size < 6:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    detected = detect_xor_key(data)
    if not detected:
        return None
    key, hinted_type = detected
    plaintext = bytes(value ^ key for value in data)
    extension = detect_plaintext_type(plaintext)
    if extension in {"bin", "riff"}:
        extension = hinted_type
    digest = hashlib.sha256(plaintext).hexdigest()
    safe_name = "".join(char if char.isalnum() or char in "._-" else "_" for char in path.name)[:100]
    output_dir.mkdir(parents=True, exist_ok=True)
    output_path = output_dir / f"{digest[:16]}_{safe_name}.{extension}"
    output_path.write_bytes(plaintext)
    return {
        "record_type": "wechat_dat_decoded",
        "source_file": str(path),
        "source_sha256": hashlib.sha256(data).hexdigest(),
        "decoded_path": str(output_path),
        "decoded_sha256": digest,
        "decoded_size": len(plaintext),
        "xor_key_hex": f"0x{key:02x}",
        "decoded_type": extension,
        "manual_next_step": "Open the decoded image/video/document. The XOR key is file-level evidence, not an account credential; correlate decoded SHA256 and source path with chat database imgPath/FileStorage timestamps.",
    }
