from __future__ import annotations

import hashlib
import math
import re
from pathlib import Path
from typing import Any

MAGICS = [
    (b"\x89PNG\r\n\x1a\n", "png"), (b"\xff\xd8\xff", "jpg"), (b"GIF89a", "gif"), (b"GIF87a", "gif"),
    (b"PK\x03\x04", "zip"), (b"%PDF-", "pdf"), (b"SQLite format 3\x00", "sqlite"), (b"MZ", "pe"),
]


def magic_type(data: bytes) -> str:
    for magic, kind in MAGICS:
        if data.startswith(magic):
            return kind
    printable = sum(1 for byte in data[:4096] if byte in b"\r\n\t" or 32 <= byte < 127)
    if data and printable / min(len(data), 4096) > 0.9:
        return "text"
    return "bin"


def fermat_factor(n: int, limit: int = 1_000_000) -> tuple[int, int, int] | None:
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for steps in range(limit):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            return a - b, a + b, steps
        a += 1
    return None


def parse_public_numbers(path: Path) -> dict[str, int] | None:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")[:1024 * 1024]
    except Exception:
        return None
    values: dict[str, int] = {}
    for key in ["n", "modulus", "e", "exponent"]:
        match = re.search(rf"(?i)(?:^|[\s,{{}}]){key}\s*[:=]\s*(0x[0-9a-f]+|\d+)", text)
        if match:
            values[key] = int(match.group(1), 0)
    n = values.get("n") or values.get("modulus")
    if n and n > 2**128:
        return {"n": n, "e": values.get("e") or values.get("exponent") or 65537, "format": "text-assignment"}
    # Fallback: use the two largest decimal integers. This intentionally stays
    # conservative to avoid treating normal numeric artifacts as RSA keys.
    numbers = [int(item) for item in re.findall(r"(?<!\d)(\d{100,})(?!\d)", text)]
    if numbers:
        return {"n": max(numbers), "e": values.get("e") or 65537, "format": "large-decimal-heuristic"}
    return None


def rsa_key_candidates(input_path: Path, max_files: int = 30) -> list[tuple[Path, dict[str, int]]]:
    if input_path.is_file():
        files = [input_path]
    else:
        files = sorted(path for path in input_path.rglob("*") if path.is_file())[:5000]
    rows = []
    for path in files:
        if len(rows) >= max_files:
            break
        lowered = path.name.lower()
        if path.suffix.lower() not in {".txt", ".key", ".pub", ".pem", ".json", ""} and not any(token in lowered for token in ["public", "rsa", "key"]):
            continue
        try:
            if path.stat().st_size > 2 * 1024 * 1024:
                continue
        except OSError:
            continue
        parsed = parse_public_numbers(path)
        if parsed:
            rows.append((path, parsed))
    return rows


def rsa_encrypted_candidates(input_path: Path, key_path: Path, max_files: int = 20) -> list[Path]:
    if input_path.is_file():
        return [input_path] if input_path.suffix.lower() in {".enc", ".rsa", ".bin"} else []
    nearby = sorted(key_path.parent.glob("*.enc")) + sorted(key_path.parent.glob("*.rsa"))
    if nearby:
        return nearby[:max_files]
    output = []
    for path in sorted(input_path.rglob("*")):
        if path.is_file() and path.suffix.lower() in {".enc", ".rsa"}:
            output.append(path)
            if len(output) >= max_files:
                break
    return output


def decrypt_rsa_file(ciphertext_path: Path, n: int, d: int, output_dir: Path, max_bytes: int = 64 * 1024 * 1024) -> dict[str, Any] | None:
    try:
        ciphertext = ciphertext_path.read_bytes()
    except OSError:
        return None
    if len(ciphertext) > max_bytes:
        return None
    key_bytes = (n.bit_length() + 7) // 8
    blocks = len(ciphertext) // key_bytes
    if not blocks:
        return None
    variants: dict[str, bytearray] = {"minimal": bytearray(), "padded-key-minus-8": bytearray(), "padded-key-minus-1": bytearray()}
    for index in range(blocks):
        encrypted_block = ciphertext[index * key_bytes:(index + 1) * key_bytes]
        plain_int = pow(int.from_bytes(encrypted_block, "big"), d, n)
        minimal = plain_int.to_bytes((plain_int.bit_length() + 7) // 8 or 1, "big").lstrip(b"\x00")
        variants["minimal"] += minimal
        for name, width in [("padded-key-minus-8", key_bytes - 8), ("padded-key-minus-1", key_bytes - 1)]:
            if width <= 0:
                continue
            variants[name] += plain_int.to_bytes(width, "big")[-width:]
    output_dir.mkdir(parents=True, exist_ok=True)
    best = None
    exported = []
    base = re.sub(r"[^A-Za-z0-9_.-]+", "_", ciphertext_path.name)[:80]
    for name, data in variants.items():
        blob = bytes(data)
        kind = magic_type(blob)
        digest = hashlib.sha256(blob).hexdigest()
        score = {"png": 5, "jpg": 5, "zip": 4, "pdf": 4, "sqlite": 4, "pe": 3, "text": 2}.get(kind, 0)
        output_path = output_dir / f"rsa_decrypted_{base}_{name}.{kind}"
        output_path.write_bytes(blob)
        item = {"variant": name, "path": str(output_path), "sha256": digest, "size": len(blob), "detected_type": kind, "score": score}
        exported.append(item)
        if best is None or score > best["score"]:
            best = item
    return {
        "ciphertext": str(ciphertext_path),
        "blocks": blocks,
        "key_bytes": key_bytes,
        "trailing_bytes": len(ciphertext) % key_bytes,
        "exported_variants": exported,
        "best_variant": best,
    }


def scan_rsa_material(input_path: Path, output_dir: Path, max_keys: int = 5) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    rsa_dir = output_dir / "rsa_decrypted"
    for key_index, (key_path, numbers) in enumerate(rsa_key_candidates(input_path)[:max_keys], 1):
        n = int(numbers["n"])
        e = int(numbers.get("e") or 65537)
        row: dict[str, Any] = {
            "record_type": "rsa_public_key_candidate",
            "key_file": str(key_path),
            "format": numbers.get("format"),
            "modulus_bits": n.bit_length(),
            "exponent": e,
            "modulus_sha256": hashlib.sha256(str(n).encode()).hexdigest(),
        }
        factored = fermat_factor(n) if n.bit_length() <= 4096 else None
        if not factored:
            row["status"] = "not-factored"
            row["manual_next_step"] = "RSA modulus did not factor with bounded Fermat search. Try yafu/msieve or inspect whether p/q are intentionally close before attempting textbook-RSA decryption."
            rows.append(row)
            continue
        p, q, steps = factored
        phi = (p - 1) * (q - 1)
        try:
            d = pow(e, -1, phi)
        except ValueError:
            row["status"] = "factored-no-inverse"
            rows.append(row)
            continue
        row.update({
            "status": "fermat-factored",
            "fermat_steps": steps,
            "p_bits": p.bit_length(),
            "q_bits": q.bit_length(),
            "p_sha256": hashlib.sha256(str(p).encode()).hexdigest(),
            "q_sha256": hashlib.sha256(str(q).encode()).hexdigest(),
            "manual_next_step": "Weak RSA key factored because p and q are close. Decrypted variants are exported; inspect the best detected type first, but compare all padding variants because textbook RSA block packing is challenge-specific.",
        })
        decrypted = []
        for encrypted in rsa_encrypted_candidates(input_path, key_path):
            result = decrypt_rsa_file(encrypted, n, d, rsa_dir / f"key{key_index}")
            if result:
                result["ciphertext_sha256"] = hashlib.sha256(encrypted.read_bytes()).hexdigest()
                decrypted.append(result)
        row["decrypted_files"] = decrypted
        rows.append(row)
    return rows
