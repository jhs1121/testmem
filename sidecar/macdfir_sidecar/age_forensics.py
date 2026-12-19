from __future__ import annotations

import base64
import hashlib
import hmac
import json
import struct
from pathlib import Path
from typing import Any

try:
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    from cryptography.hazmat.primitives.asymmetric import x25519
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
except Exception:  # pragma: no cover - environment dependent
    ChaCha20Poly1305 = None
    x25519 = None
    Encoding = None
    PublicFormat = None

AGE_MAGIC = b"age-encryption.org/v1\n"
ARMOR_BEGIN = "-----BEGIN AGE ENCRYPTED FILE-----"
ARMOR_END = "-----END AGE ENCRYPTED FILE-----"


def b64decode_raw(value: str) -> bytes:
    return base64.b64decode(value + "=" * (-len(value) % 4), validate=True)


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    prk = hmac.new(salt or b"\x00" * 32, ikm, hashlib.sha256).digest()
    output = b""
    previous = b""
    counter = 1
    while len(output) < length:
        previous = hmac.new(prk, previous + info + bytes([counter]), hashlib.sha256).digest()
        output += previous
        counter += 1
    return output[:length]


def is_age_file(path: Path) -> bool:
    try:
        head = path.read_bytes()[:4096]
    except OSError:
        return False
    return head.startswith(AGE_MAGIC) or head.decode("utf-8", "ignore").lstrip().startswith(ARMOR_BEGIN)


def disarmor(text: str) -> bytes:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines or lines[0] != ARMOR_BEGIN:
        return b""
    body = []
    for line in lines[1:]:
        if line == ARMOR_END:
            break
        if line.startswith("-----"):
            continue
        body.append(line)
    try:
        return base64.b64decode("".join(body), validate=True)
    except Exception:
        return b""


def parse_age_header(data: bytes) -> tuple[list[dict[str, Any]], bytes, int, bytes]:
    if not data.startswith(AGE_MAGIC):
        raise ValueError("not an age v1 file")
    lines = data.splitlines(keepends=True)
    if not lines or lines[0] != AGE_MAGIC:
        raise ValueError("unsupported age version")
    stanzas: list[dict[str, Any]] = []
    index = 1
    while index < len(lines):
        stripped = lines[index].rstrip(b"\r\n")
        if stripped.startswith(b"--- "):
            mac_text = stripped[4:].decode("ascii")
            mac = b64decode_raw(mac_text)
            header_prefix_end = sum(len(line) for line in lines[:index]) + 3
            payload_offset = sum(len(line) for line in lines[:index + 1])
            return stanzas, mac, payload_offset, data[:header_prefix_end]
        if not stripped.startswith(b"-> "):
            raise ValueError("invalid age recipient stanza")
        args = stripped[3:].decode("ascii").split()
        index += 1
        body_lines = []
        while index < len(lines):
            body_line = lines[index].rstrip(b"\r\n").decode("ascii")
            body_lines.append(body_line)
            index += 1
            if len(body_line) < 64:
                break
        stanzas.append({"args": args, "body": b64decode_raw("".join(body_lines))})
    raise ValueError("unterminated age header")


def unwrap_scrypt_file_key(stanzas: list[dict[str, Any]], passphrase: str) -> tuple[bytes, dict[str, Any]]:
    if ChaCha20Poly1305 is None:
        raise RuntimeError("cryptography package unavailable")
    if len(stanzas) != 1 or not stanzas[0]["args"] or stanzas[0]["args"][0] != "scrypt":
        raise ValueError("age file does not contain exactly one scrypt recipient stanza")
    args = stanzas[0]["args"]
    if len(args) != 3:
        raise ValueError("invalid scrypt stanza arguments")
    salt = b64decode_raw(args[1])
    if len(salt) != 16:
        raise ValueError("invalid scrypt salt length")
    logn = int(args[2])
    if logn > 22:
        raise ValueError("scrypt work factor exceeds local forensic safety cap")
    body = stanzas[0]["body"]
    if len(body) != 32:
        raise ValueError("invalid wrapped file key length")
    wrap_key = hashlib.scrypt(passphrase.encode(), salt=b"age-encryption.org/v1/scrypt" + salt, n=1 << logn, r=8, p=1, dklen=32, maxmem=1024 * 1024 * 1024)
    file_key = ChaCha20Poly1305(wrap_key).decrypt(b"\x00" * 12, body, b"")
    return file_key, {"recipient_type": "scrypt", "scrypt_logn": logn, "salt_sha256": hashlib.sha256(salt).hexdigest()}


BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def bech32_polymod(values: list[int]) -> int:
    generators = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for value in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ value
        for index in range(5):
            if (top >> index) & 1:
                chk ^= generators[index]
    return chk


def decode_age_identity(value: str) -> bytes:
    lowered = value.strip().lower()
    if not lowered.startswith("age-secret-key-1"):
        raise ValueError("not an age X25519 secret key")
    hrp, separator, data_part = lowered.rpartition("1")
    if hrp != "age-secret-key-" or not separator:
        raise ValueError("invalid age identity separator")
    if not data_part or any(char not in BECH32_CHARSET for char in data_part):
        raise ValueError("invalid bech32 characters")
    values = [BECH32_CHARSET.index(char) for char in data_part]
    hrp_values = [ord(char) >> 5 for char in hrp] + [0] + [ord(char) & 31 for char in hrp]
    if bech32_polymod(hrp_values + values) != 1:
        raise ValueError("invalid age identity checksum")
    data = values[:-6]
    accumulator = 0
    bits = 0
    output = bytearray()
    for value in data:
        accumulator = (accumulator << 5) | value
        bits += 5
        while bits >= 8:
            bits -= 8
            output.append((accumulator >> bits) & 0xFF)
    if len(output) != 32:
        raise ValueError("age identity does not decode to 32 bytes")
    return bytes(output)


def unwrap_x25519_file_key(stanzas: list[dict[str, Any]], identity_secret: bytes) -> tuple[bytes, dict[str, Any]]:
    if ChaCha20Poly1305 is None or x25519 is None:
        raise RuntimeError("cryptography package unavailable")
    private = x25519.X25519PrivateKey.from_private_bytes(identity_secret)
    recipient = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    errors = []
    for stanza in stanzas:
        args = stanza["args"]
        if not args or args[0] != "X25519":
            continue
        if len(args) != 2:
            errors.append("invalid X25519 stanza arguments")
            continue
        try:
            ephemeral = b64decode_raw(args[1])
            body = stanza["body"]
            if len(ephemeral) != 32 or len(body) != 32:
                raise ValueError("invalid X25519 share/body length")
            peer = x25519.X25519PublicKey.from_public_bytes(ephemeral)
            shared = private.exchange(peer)
            if shared == b"\x00" * 32:
                raise ValueError("invalid all-zero shared secret")
            wrap_key = hkdf_sha256(shared, ephemeral + recipient, b"age-encryption.org/v1/X25519")
            file_key = ChaCha20Poly1305(wrap_key).decrypt(b"\x00" * 12, body, b"")
            return file_key, {"recipient_type": "X25519", "ephemeral_share_sha256": hashlib.sha256(ephemeral).hexdigest()}
        except Exception as exc:
            errors.append(str(exc)[:160])
    raise ValueError("no X25519 stanza decrypted" + (": " + "; ".join(errors[:3]) if errors else ""))


def decrypt_age_payload(file_key: bytes, payload: bytes, max_plaintext: int = 256 * 1024 * 1024) -> bytes:
    if len(payload) < 16 + 16:
        raise ValueError("age payload too short")
    nonce = payload[:16]
    stream = payload[16:]
    key = hkdf_sha256(file_key, nonce, b"payload")
    cipher = ChaCha20Poly1305(key)
    output = bytearray()
    chunk_index = 0
    offset = 0
    while True:
        remaining = len(stream) - offset
        if remaining <= 0:
            raise ValueError("missing final age chunk")
        take = min(remaining, 65536 + 16)
        if take < 17:
            raise ValueError("truncated age chunk authentication tag")
        final = remaining == take
        chunk_nonce = chunk_index.to_bytes(11, "big") + (b"\x01" if final else b"\x00")
        plain = cipher.decrypt(chunk_nonce, stream[offset:offset + take], b"")
        if len(output) + len(plain) > max_plaintext:
            raise ValueError("age plaintext exceeds size cap")
        output.extend(plain)
        offset += take
        chunk_index += 1
        if final:
            return bytes(output)


def decrypt_age_bytes(data: bytes, passphrase: str = "", identity: str = "", max_plaintext: int = 256 * 1024 * 1024) -> tuple[bytes, dict[str, Any]]:
    text = data[:4096].decode("utf-8", "ignore")
    if not data.startswith(AGE_MAGIC) and text.lstrip().startswith(ARMOR_BEGIN):
        armored = disarmor(data.decode("utf-8", "ignore"))
        if armored:
            data = armored
    stanzas, mac, payload_offset, mac_input = parse_age_header(data)
    if passphrase:
        file_key, recipient = unwrap_scrypt_file_key(stanzas, passphrase)
    elif identity:
        file_key, recipient = unwrap_x25519_file_key(stanzas, decode_age_identity(identity))
    else:
        raise ValueError("passphrase or identity required")
    expected_mac = hmac.new(hkdf_sha256(file_key, b"", b"header"), mac_input, hashlib.sha256).digest()
    if not hmac.compare_digest(mac, expected_mac):
        raise ValueError("age header MAC verification failed")
    plaintext = decrypt_age_payload(file_key, data[payload_offset:], max_plaintext=max_plaintext)
    return plaintext, {"age_format": "v1", "recipient": recipient, "header_mac_verified": True, "payload_chunks_authenticated": True}


def analyze_age_file(path: Path, output_dir: Path, passphrase: str = "", identity: str = "", max_plaintext: int = 256 * 1024 * 1024) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    rows = []
    result: dict[str, Any] = {"status": "encrypted-password-required", "path": str(path)}
    try:
        if not passphrase and not identity:
            raise ValueError("passphrase or identity required")
        plaintext, metadata = decrypt_age_bytes(path.read_bytes(), passphrase=passphrase, identity=identity, max_plaintext=max_plaintext)
        export_path = output_dir / (path.stem + ".age-decrypted.bin")
        export_path.write_bytes(plaintext)
        row = {
            "kind": "age_decrypted_file",
            "source_path": str(path),
            "source_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "output_path": str(export_path),
            "output_bytes": len(plaintext),
            "output_sha256": hashlib.sha256(plaintext).hexdigest(),
            "plaintext_preview": plaintext[:1000].decode("utf-8", "replace"),
            **metadata,
            "manual_next_step": "Payload was decrypted only after file-key unwrap, header HMAC verification and per-chunk ChaCha20-Poly1305 authentication. Analyze the exported plaintext as new evidence; passphrase/identity plaintext is intentionally not written to artifacts.",
        }
        rows.append(row)
        result.update({"status": "decrypted-authenticated", "output_path": str(export_path), "output_bytes": len(plaintext), "recipient": metadata.get("recipient", {})})
    except Exception as exc:
        rows.append({"kind": "age_encrypted_file", "source_path": str(path), "status": "not-decrypted", "error": str(exc)[:500], "manual_next_step": "age v1 file recognized. Provide the scrypt passphrase or AGE-SECRET-KEY identity manually; do not assume failed output is plaintext. Header stanza metadata can still be inspected without decrypting."})
        result["error"] = str(exc)[:500]
    rows_path = output_dir / "age_forensics.jsonl"
    with rows_path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    handoff = output_dir / "age_analyst_handoff.md"
    handoff.write_text("# age encrypted file analyst handoff\n\n- rows: `age_forensics.jsonl`\n- exported plaintext, if any: `" + str(result.get("output_path", "")) + "`\n- plaintext secrets are not recorded; only hashes and recipient metadata are retained.\n", encoding="utf-8")
    result["rows_path"] = str(rows_path)
    result["handoff_path"] = str(handoff)
    return result
