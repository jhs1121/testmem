from __future__ import annotations

import base64
import hashlib
import json
import re
from pathlib import Path
from typing import Any

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes
except Exception:  # pragma: no cover
    Cipher = None
    algorithms = None
    modes = None
    padding = None
    PBKDF2HMAC = None
    hashes = None

SALTED_MAGIC = b"Salted__"
OPENSSL_B64_PREFIX = "U2FsdGVk"


def looks_like_openssl_encrypted(path: Path) -> bool:
    try:
        head = path.read_bytes()[:4096]
    except OSError:
        return False
    return head.startswith(SALTED_MAGIC) or head.lstrip().startswith(OPENSSL_B64_PREFIX.encode())


def normalize_openssl_blob(data: bytes) -> tuple[bytes, str]:
    stripped = data.strip()
    if stripped.startswith(SALTED_MAGIC):
        return stripped, "binary"
    if stripped.startswith(OPENSSL_B64_PREFIX.encode()) and re.fullmatch(rb"[A-Za-z0-9+/=\r\n]+", stripped):
        try:
            return base64.b64decode(re.sub(rb"\s+", b"", stripped), validate=False), "base64"
        except Exception:
            pass
    raise ValueError("not an OpenSSL salted encrypted blob")


def decrypt_openssl_enc_blob(data: bytes, passphrase: str, iterations: int = 2048, digest: str = "sha256", max_plaintext: int = 256 * 1024 * 1024) -> tuple[bytes, dict[str, Any]]:
    if Cipher is None:
        raise RuntimeError("cryptography package unavailable")
    blob, encoding = normalize_openssl_blob(data)
    if len(blob) < 32 or not blob.startswith(SALTED_MAGIC):
        raise ValueError("truncated or unsalted OpenSSL blob")
    salt = blob[8:16]
    ciphertext = blob[16:]
    if len(ciphertext) < 16 or len(ciphertext) % 16:
        raise ValueError("AES-CBC ciphertext length is not block-aligned")
    digest_lower = digest.lower()
    if digest_lower != "sha256":
        raise ValueError("only sha256 PBKDF2 OpenSSL enc derivation is currently supported")
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=48, salt=salt, iterations=int(iterations))
    key_iv = kdf.derive(passphrase.encode())
    key, iv = key_iv[:32], key_iv[32:48]
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    try:
        plaintext = unpadder.update(padded) + unpadder.finalize()
    except ValueError as exc:
        raise ValueError("PKCS7 padding authentication failed; wrong passphrase/iteration count or corrupted ciphertext") from exc
    if len(plaintext) > max_plaintext:
        raise ValueError("plaintext exceeds size cap")
    return plaintext, {
        "format": "openssl-enc-salted",
        "source_encoding": encoding,
        "algorithm": "AES-256-CBC",
        "kdf": f"PBKDF2-HMAC-SHA256-{int(iterations)}",
        "salt_sha256": hashlib.sha256(salt).hexdigest(),
        "padding_validated": True,
    }


def evp_bytes_to_key(passphrase: bytes, salt: bytes, key_len: int = 32, iv_len: int = 16, digest: str = "md5") -> tuple[bytes, bytes]:
    """OpenSSL legacy EVP_BytesToKey derivation used by pre-1.1.1 `enc` defaults."""
    output = b""
    previous = b""
    while len(output) < key_len + iv_len:
        digest_obj = hashlib.new(digest)
        digest_obj.update(previous + passphrase + salt)
        previous = digest_obj.digest()
        output += previous
    return output[:key_len], output[key_len:key_len + iv_len]


def decrypt_openssl_enc_legacy_blob(data: bytes, passphrase: str, digest: str = "md5", max_plaintext: int = 256 * 1024 * 1024) -> tuple[bytes, dict[str, Any]]:
    if Cipher is None:
        raise RuntimeError("cryptography package unavailable")
    blob, encoding = normalize_openssl_blob(data)
    if len(blob) < 32 or not blob.startswith(SALTED_MAGIC):
        raise ValueError("truncated or unsalted OpenSSL blob")
    salt = blob[8:16]
    ciphertext = blob[16:]
    if len(ciphertext) < 16 or len(ciphertext) % 16:
        raise ValueError("AES-CBC ciphertext length is not block-aligned")
    digest_lower = digest.lower()
    if digest_lower not in {"md5", "sha1", "sha256"}:
        raise ValueError("unsupported legacy EVP digest")
    key, iv = evp_bytes_to_key(passphrase.encode(), salt, digest=digest_lower)
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    try:
        plaintext = unpadder.update(padded) + unpadder.finalize()
    except ValueError as exc:
        raise ValueError("PKCS7 padding authentication failed; wrong passphrase/digest or corrupted ciphertext") from exc
    if len(plaintext) > max_plaintext:
        raise ValueError("plaintext exceeds size cap")
    return plaintext, {
        "format": "openssl-enc-salted",
        "source_encoding": encoding,
        "algorithm": "AES-256-CBC",
        "kdf": f"legacy-EVP_BytesToKey-{digest_lower.upper()}",
        "salt_sha256": hashlib.sha256(salt).hexdigest(),
        "padding_validated": True,
    }


def analyze_openssl_encrypted_file(path: Path, output_dir: Path, passphrase: str, iterations: int = 2048, max_plaintext: int = 256 * 1024 * 1024) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    rows = []
    result: dict[str, Any] = {"status": "encrypted-password-required", "path": str(path)}
    try:
        encrypted_data = path.read_bytes()
        try:
            plaintext, metadata = decrypt_openssl_enc_blob(encrypted_data, passphrase, iterations=iterations, max_plaintext=max_plaintext)
        except Exception as pbkdf_error:
            legacy_errors = []
            plaintext = b""
            metadata = {}
            for legacy_digest in ("md5", "sha256", "sha1"):
                try:
                    plaintext, metadata = decrypt_openssl_enc_legacy_blob(encrypted_data, passphrase, digest=legacy_digest, max_plaintext=max_plaintext)
                    metadata["pbkdf2_attempt_error"] = str(pbkdf_error)[:240]
                    break
                except Exception as exc:
                    legacy_errors.append(str(exc)[:120])
            if not metadata:
                raise ValueError("PBKDF2 and legacy EVP_BytesToKey decryption both failed: " + "; ".join(legacy_errors))
        target = output_dir / (path.stem + ".openssl-decrypted.bin")
        target.write_bytes(plaintext)
        row = {
            "kind": "openssl_enc_decrypted_file",
            "source_path": str(path),
            "source_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "output_path": str(target),
            "output_bytes": len(plaintext),
            "output_sha256": hashlib.sha256(plaintext).hexdigest(),
            "plaintext_preview": plaintext[:1000].decode("utf-8", "replace"),
            **metadata,
            "manual_next_step": "Decryption used explicit PBKDF2-HMAC-SHA256 parameters and validated AES-CBC PKCS7 padding. Padding validity is a strong integrity check but not a full modern AEAD proof; treat decrypted output as a hypothesis and validate file magic/content before relying on it. Passphrase plaintext is not recorded.",
        }
        rows.append(row)
        result.update({"status": "decrypted-padding-validated", "output_path": str(target), "output_bytes": len(plaintext), "metadata": metadata})
    except Exception as exc:
        rows.append({"kind": "openssl_encrypted_file", "source_path": str(path), "status": "not-decrypted", "error": str(exc)[:500], "manual_next_step": "OpenSSL salted encrypted blob recognized. Supply the passphrase and iteration count from surrounding evidence (mail, chat, notes, memory strings); do not treat failed padding output as plaintext."})
        result["error"] = str(exc)[:500]
    rows_path = output_dir / "openssl_enc_forensics.jsonl"
    with rows_path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    handoff = output_dir / "openssl_enc_analyst_handoff.md"
    handoff.write_text("# OpenSSL enc analyst handoff\n\n- rows: `openssl_enc_forensics.jsonl`\n- exported plaintext: `" + str(result.get("output_path", "")) + "`\n- secrets are not recorded; only salt/output hashes and KDF metadata are retained.\n", encoding="utf-8")
    result["rows_path"] = str(rows_path)
    result["handoff_path"] = str(handoff)
    return result
