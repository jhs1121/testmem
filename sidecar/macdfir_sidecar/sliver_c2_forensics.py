"""Sliver C2 traffic forensics.

Protocol behavior is implemented from public Sliver documentation/research,
including Immersive Labs' SliverC2-Forensics rules/decoder and the Apache-2.0
licensed fnet analysis project. This module uses authenticated decryption:
wrong keys or truncated/corrupt ciphertext are never reported as plaintext.
"""
from __future__ import annotations

import base64
import gzip
import hashlib
import json
import re
import zlib
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

try:
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
except Exception:  # pragma: no cover - network toolchain normally provides it
    X25519PrivateKey = None
    X25519PublicKey = None
    AESGCM = None
    ChaCha20Poly1305 = None

SLIVER_B64 = "a0b2c5def6hijklmnopqr_st-uvwxyzA1B3C4DEFGHIJKLM7NO9PQR8ST+UVWXYZ"
STD_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
SLIVER_B32 = "ab1c2d3e4f5g6h7j8k9m0npqrtuvwxyz"
STD_B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
SLIVER_B58 = "213465789aBcDeFgHjKLMNPQRSTUVWXYZAbCdEfGhiJkmnopqrstuvwxyz"
MINISIGN_SIG_LEN = 74

URI_TYPES = {
    ".html": "key-exchange-or-session-start",
    ".jsp": "key-exchange-or-session-start",
    ".php": "session-message",
    ".js": "long-poll",
    ".png": "close-or-file-message",
    ".woff": "stager",
    ".txt": "rsa-key-exchange",
}
PATH_WORDS = {
    "php", "api", "upload", "actions", "rest", "v1", "auth", "authenticate", "oauth", "oauth2", "oauth2callback", "database", "db", "namespaces",
    "login", "signin", "samples", "rpc", "index", "admin", "register", "sign-up",
    "js", "umd", "assets", "bundle", "bundles", "scripts", "script", "javascripts", "javascript", "jscript",
    "bootstrap", "bootstrap.min", "jquery.min", "jquery", "route", "app", "app.min", "array", "backbone", "email",
    "static", "www", "images", "icons", "image", "icon", "favicon", "sample", "example",
}
SLIVER_COOKIES = {"phpsessid", "sid", "ssid", "apisid", "csrf-state", "awsalbcors"}


def read_varint(data: bytes, offset: int = 0) -> tuple[int | None, int]:
    value = 0
    shift = 0
    while offset < len(data) and shift < 70:
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, offset
        shift += 7
    return None, offset


def parse_envelope(data: bytes) -> dict[str, Any] | None:
    envelope: dict[str, Any] = {"id": 0, "type": 0, "data": b"", "unknown_message_type": False}
    offset = 0
    known = 0
    while offset < len(data):
        key, offset = read_varint(data, offset)
        if key is None or key == 0:
            break
        field, wire = key >> 3, key & 7
        if wire == 0:
            value, offset = read_varint(data, offset)
            if value is None:
                break
            if field == 1:
                envelope["id"] = value - (1 << 64) if value >= (1 << 63) else value
                known += 1
            elif field == 2:
                envelope["type"] = value & 0xFFFFFFFF
                known += 1
            elif field == 4:
                envelope["unknown_message_type"] = bool(value)
                known += 1
        elif wire == 2:
            length, offset = read_varint(data, offset)
            if length is None or offset + length > len(data):
                break
            value = data[offset:offset + length]
            offset += length
            if field == 3:
                envelope["data"] = value
                known += 1
        elif wire == 1:
            offset += 8
        elif wire == 5:
            offset += 4
        else:
            break
        if offset > len(data):
            break
    return envelope if known else None


def protobuf_strings(data: bytes, min_length: int = 4, limit: int = 80) -> list[str]:
    values: list[str] = []
    offset = 0
    while offset < len(data):
        key, offset = read_varint(data, offset)
        if key is None or key == 0:
            break
        field, wire = key >> 3, key & 7
        if wire == 0:
            _, offset = read_varint(data, offset)
        elif wire == 2:
            length, offset = read_varint(data, offset)
            if length is None or offset + length > len(data):
                break
            value = data[offset:offset + length]
            offset += length
            if length >= min_length and all(byte in b"\t\n\r" or 32 <= byte < 127 for byte in value):
                text = value.decode("utf-8", "replace")
                if text not in values:
                    values.append(text)
        elif wire == 1:
            offset += 8
        elif wire == 5:
            offset += 4
        else:
            break
        if len(values) >= limit:
            break
    return values


SLIVER_ENCODERS = {13: "b64", 31: "words", 22: "png", 43: "b58", 45: "gzip-words", 49: "gzip", 64: "gzip-b64", 65: "b32", 92: "hex"}


def nonce_encoder_candidates(uri: str, limit: int = 4) -> list[dict[str, Any]]:
    """Decode Sliver HTTP nonce query values to encoder IDs.

    The implant adds the encoder nonce with a one-character random query key;
    the separate OTP argument uses a two-character key and is deliberately not
    treated as an encoder selector.
    """
    found: list[dict[str, Any]] = []
    seen: set[int] = set()
    try:
        params = parse_qsl(urlsplit(uri).query, keep_blank_values=True)
    except Exception:
        return []
    for key, value in params:
        if len(key) != 1:
            continue
        digits = re.sub(r"\D", "", value or "")
        if not digits:
            continue
        encoder_id = int(digits) % 101
        if encoder_id in SLIVER_ENCODERS and encoder_id not in seen:
            seen.add(encoder_id)
            found.append({"encoder_id": encoder_id, "encoder": SLIVER_ENCODERS[encoder_id], "nonce": value})
            if len(found) >= limit:
                break
    return found


def otp_query_candidates(uri: str) -> list[dict[str, str]]:
    """Extract possible two-character-key Sliver OTP query values."""
    candidates: list[dict[str, str]] = []
    try:
        params = parse_qsl(urlsplit(uri).query, keep_blank_values=True)
    except Exception:
        return candidates
    for key, value in params:
        digits = re.sub(r"\D", "", value or "")
        if len(key) == 2 and 6 <= len(digits) <= 10:
            candidates.append({"query_key": key, "value": value, "digits": digits})
    return candidates


def strict_b58_alphabet(text: bytes, alphabet: str = SLIVER_B58) -> bytes | None:
    try:
        raw = re.sub(rb"[\s.]+", b"", text).decode("ascii")
    except Exception:
        return None
    if len(raw) < 8 or any(char not in alphabet for char in raw):
        return None
    try:
        number = 0
        for char in raw:
            number = number * 58 + alphabet.index(char)
        zeros = len(raw) - len(raw.lstrip(alphabet[0]))
        decoded = b"\x00" * zeros + (number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b"")
    except Exception:
        return None
    # canonical round-trip protects against accepting arbitrary alphanumeric text
    encoded = ""
    number = int.from_bytes(decoded, "big") if decoded else 0
    chars = []
    while number:
        number, rem = divmod(number, 58)
        chars.append(alphabet[rem])
    encoded = alphabet[0] * (len(decoded) - len(decoded.lstrip(b"\x00"))) + "".join(reversed(chars))
    return decoded if len(decoded) >= 2 and encoded == raw else None


def decode_words(data: bytes) -> bytes | None:
    words = re.findall(rb"[\x21-\x7e]+", data or b"")
    if not words:
        return None
    decoded = bytes(sum(word) % 256 for word in words)
    return decoded if len(decoded) >= 2 else None


def decode_sliver_encoded(data: bytes, encoder_id: int) -> tuple[bytes, str] | None:
    """Decode a payload using the exact HTTP nonce encoder ID."""
    if not data:
        return None
    if encoder_id == 13:
        decoded = strict_b64(data, SLIVER_B64)
        return (decoded, "b64") if decoded else None
    if encoder_id == 31:
        decoded = decode_words(data)
        return (decoded, "words") if decoded else None
    if encoder_id == 43:
        decoded = strict_b58_alphabet(data, SLIVER_B58)
        return (decoded, "b58") if decoded else None
    if encoder_id == 45:
        # GzipEnglish is gzip(English(payload)): unwrap gzip first, then decode
        # the space-separated English words. Older/captured implants sometimes
        # send the English layer uncompressed; preserve that explicitly instead
        # of pretending the normal composite transform was present.
        plain, compressed = safe_gunzip(data)
        decoded = decode_words(plain)
        if decoded:
            return decoded, "gzip-words" if compressed else "words-nonce-uncompressed"
        return None
    if encoder_id == 49:
        plain, compressed = safe_gunzip(data)
        return plain, "gzip" if compressed else "gzip-nonce-uncompressed"
    if encoder_id == 64:
        decoded = strict_b64(data, SLIVER_B64)
        if not decoded:
            return None
        plain, compressed = safe_gunzip(decoded)
        return plain, "gzip-b64" if compressed else "b64-nonce-uncompressed"
    if encoder_id == 65:
        decoded = strict_b32(data)
        return (decoded, "b32") if decoded else None
    if encoder_id == 92:
        try:
            cleaned = re.sub(rb"[\s:,-]", b"", data)
            if len(cleaned) % 2 or not re.fullmatch(rb"[0-9A-Fa-f]+", cleaned or b""):
                return None
            return bytes.fromhex(cleaned.decode()), "hex"
        except Exception:
            return None
    if encoder_id == 22:
        return None
    return None


def strict_b64(text: bytes, alphabet: str | None = None) -> bytes | None:
    try:
        raw = re.sub(rb"\s+", b"", text).decode("ascii")
    except Exception:
        return None
    if len(raw) < 8:
        return None
    translated = raw.translate(str.maketrans(alphabet, STD_B64)) if alphabet else raw
    if any(char not in STD_B64 + "=" for char in translated):
        return None
    padded = translated + "=" * (-len(translated) % 4)
    try:
        decoded = base64.b64decode(padded, validate=True)
    except Exception:
        return None
    if len(decoded) < 2:
        return None
    check = base64.b64encode(decoded).decode().rstrip("=")
    if alphabet:
        check = check.translate(str.maketrans(STD_B64, alphabet))
    return decoded if check == raw.rstrip("=") else None


def strict_b32(text: bytes) -> bytes | None:
    try:
        raw = re.sub(rb"[\s.]+", b"", text).decode("ascii").lower()
    except Exception:
        return None
    if len(raw) < 8 or any(char not in SLIVER_B32 for char in raw):
        return None
    standard = raw.translate(str.maketrans(SLIVER_B32, STD_B32)).upper()
    try:
        decoded = base64.b32decode(standard + "=" * (-len(standard) % 8))
    except Exception:
        return None
    check = base64.b32encode(decoded).decode().rstrip("=").translate(str.maketrans(STD_B32, SLIVER_B32))
    return decoded if check == raw.rstrip("=") else None


def b58encode(data: bytes) -> str:
    zeros = len(data) - len(data.lstrip(b"\x00"))
    number = int.from_bytes(data, "big")
    chars = []
    while number:
        number, remainder = divmod(number, 58)
        chars.append(B58[remainder])
    return "1" * zeros + "".join(reversed(chars))


def strict_b58(text: bytes) -> bytes | None:
    try:
        raw = re.sub(rb"[\s.]+", b"", text).decode("ascii")
    except Exception:
        return None
    if len(raw) < 8 or any(char not in B58 for char in raw):
        return None
    try:
        number = 0
        for char in raw:
            number = number * 58 + B58.index(char)
        zeros = len(raw) - len(raw.lstrip("1"))
        decoded = b"\x00" * zeros + (number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b"")
    except Exception:
        return None
    return decoded if len(decoded) >= 2 and b58encode(decoded) == raw else None


def safe_gunzip(data: bytes) -> tuple[bytes, bool]:
    if not data.startswith(b"\x1f\x8b"):
        return data, False
    try:
        return gzip.decompress(data), True
    except Exception:
        try:
            obj = zlib.decompressobj(16 + zlib.MAX_WBITS)
            partial = obj.decompress(data) + obj.flush()
            return (partial, True) if partial else (data, False)
        except Exception:
            return data, False


def decode_body_candidates(body: bytes, uri: str = "") -> list[tuple[bytes, str]]:
    results: list[tuple[bytes, str]] = []
    seen: set[bytes] = set()
    def add(data: bytes | None, name: str) -> None:
        if data and data not in seen and len(results) < 100:
            seen.add(data)
            results.append((data, name))
    sources = [body]
    try:
        for key, value in parse_qsl(urlsplit(uri).query, keep_blank_values=True):
            # Single-letter parameters in the default profile are normally nonce
            # values, not payloads. Only explicit data-bearing names are decoded;
            # otherwise random nonce digits create false tiny “hex” candidates.
            if key.lower() in {"_", "nonce", "n", "d", "data", "q"}:
                sources.append(value.encode())
    except Exception:
        pass
    for source in sources[:24]:
        if not source:
            continue
        add(source, "raw")
        if source.startswith(b"\x1f\x8b"):
            plain, ok = safe_gunzip(source)
            if ok:
                add(plain, "gzip")
        if re.fullmatch(rb"[0-9A-Fa-f\s:,-]{8,}", source or b""):
            try:
                cleaned = re.sub(rb"[\s:,-]", b"", source)
                if len(cleaned) % 2 == 0:
                    add(bytes.fromhex(cleaned.decode()), "hex")
            except Exception:
                pass
        add(strict_b64(source), "base64")
        add(strict_b64(source, SLIVER_B64), "sliver-custom-base64")
        add(strict_b32(source), "sliver-base32")
        add(strict_b58_alphabet(source, SLIVER_B58), "sliver-base58")
        add(strict_b58(source), "base58")
    return results


def decrypt_session_blob(blob: bytes, key: bytes) -> dict[str, Any] | None:
    if len(key) not in {16, 24, 32} or not blob:
        return None
    candidates = [(blob, False)]
    if len(blob) > MINISIGN_SIG_LEN:
        candidates.append((blob[MINISIGN_SIG_LEN:], True))
    for candidate, signed in candidates:
        if len(candidate) < 29:
            continue
        nonce, sealed = candidate[:12], candidate[12:]
        plaintext = None
        cipher = ""
        if ChaCha20Poly1305 is not None and len(key) == 32:
            try:
                plaintext = ChaCha20Poly1305(key).decrypt(nonce, sealed, None)
                cipher = "chacha20-poly1305"
            except Exception:
                plaintext = None
        if plaintext is None and AESGCM is not None:
            try:
                plaintext = AESGCM(key).decrypt(nonce, sealed, None)
                cipher = "aes-gcm-legacy"
            except Exception:
                plaintext = None
        if plaintext is not None:
            plain, compressed = safe_gunzip(plaintext)
            return {"plaintext": plain, "cipher": cipher, "signature_skipped": signed, "compressed": compressed}
    return None


def classify_key_exchange(blob: bytes, context: dict[str, Any] | None = None) -> dict[str, Any] | None:
    context = context or {}
    if len(blob) < 16:
        return None
    if blob.startswith(b"age-encryption.org/v1"):
        return {"version": "v1.6", "kind": "age-x25519", "confidence": 95}
    if len(blob) > 32 and blob[32:].startswith(b"age-encryption.org/v1"):
        return {"version": "v1.6", "kind": "age-x25519", "confidence": 92, "public_key_hash_sha256": hashlib.sha256(blob[:32]).hexdigest()}
    if len(blob) >= 88 and blob[:8].isdigit():
        return {"version": "v1.5", "kind": "totp-nacl-sealedbox", "confidence": 90, "totp": blob[:8].decode(), "public_key_hash_sha256": hashlib.sha256(blob[8:40]).hexdigest()}
    if blob.startswith((b"-----BEGIN", b"\x30\x82")):
        return {"version": "<=1.4", "kind": "rsa-key-exchange", "confidence": 85}
    # Sliver key-exchange messages start with SHA256(implant public key).
    # Pre-KEM-refactor builds then carry a NaCl box: 24-byte nonce + ciphertext
    # + 16-byte Poly1305 tag.  For the normal HTTPSessionInit protobuf this is
    # exactly 32+24+34+16 = 106 bytes.  Newer Age-based builds strip the ASCII
    # "age-encryption.org/v1\n-> X25519 " prefix, leaving the base64 ephemeral
    # share as the first textual line.  Context is still required so ordinary
    # encrypted session messages are not mislabeled by length alone.
    if (context.get("body_role") == "request" and context.get("message_type") == "key-exchange-or-session-start" and context.get("exact_candidate", True) and len(blob) >= 72):
        payload = blob[32:]
        if re.fullmatch(rb"[A-Za-z0-9+/]{43}\n", payload[:44]):
            return {"version": "v1.6+", "kind": "age-x25519-stripped-header", "confidence": 90, "sender_public_key_sha256": blob[:32].hex(), "age_payload_bytes": len(payload), "proof": "key-exchange URI + 32-byte sender hash + stripped Age X25519 header"}
        plaintext_bytes = len(payload) - 24 - 16
        if len(payload) >= 56 and 16 <= plaintext_bytes <= 256:
            return {"version": "v1.5/pre-KEM-refactor", "kind": "curve25519-xsalsa20poly1305-nacl-box", "confidence": 93, "sender_public_key_sha256": blob[:32].hex(), "nonce_prefix_sha256": hashlib.sha256(payload[:24]).hexdigest(), "embedded_plaintext_bytes": plaintext_bytes, "proof": "key-exchange URI + 32-byte sender hash + NaCl box nonce/ciphertext/tag framing"}
    return None


def classify_sliver_uri(uri: str, method: str = "", cookie_header: str = "") -> dict[str, Any] | None:
    try:
        parsed = urlsplit(uri if "/" in uri else "/" + uri)
    except Exception:
        return None
    path = parsed.path.lower()
    ext = "." + path.rsplit(".", 1)[-1] if "." in path.rsplit("/", 1)[-1] else ""
    if ext not in URI_TYPES:
        return None
    parts = [part for part in re.split(r"[/_.-]+", path) if part]
    word_hits = sorted(set(parts) & PATH_WORDS)
    query_keys = [key.lower() for key, _ in parse_qsl(parsed.query, keep_blank_values=True)]
    nonce = bool("_" in query_keys or any(len(key) == 1 and key.isalpha() for key in query_keys))
    cookies = {part.split("=", 1)[0].strip().lower() for part in cookie_header.split(";") if "=" in part}
    cookie_hit = bool(cookies & SLIVER_COOKIES)
    score = 35 + (25 if nonce else 0) + min(25, 8 * len(word_hits)) + (15 if cookie_hit else 0) + (5 if method.upper() in {"GET", "POST"} else 0)
    if not word_hits and not nonce and not cookie_hit:
        return None
    return {"score": score, "message_type": URI_TYPES[ext], "extension": ext, "nonce": nonce, "word_hits": word_hits, "cookie_hit": cookie_hit}


DNS_MESSAGE_TYPES = {0: "nop-fingerprint", 1: "totp", 2: "init", 3: "poll", 4: "close", 6: "manifest", 7: "data-to-implant", 8: "data-from-implant", 9: "clear"}


def parse_dns_message(data: bytes) -> dict[str, Any] | None:
    """Parse a dnspb.DNSMessage (Type=1 ID=2 Start=3 Stop=4 Size=5 Data=6)."""
    message: dict[str, Any] = {"type": None, "id": 0, "start": 0, "stop": False, "size": 0, "data": b""}
    offset = 0
    seen_type = False
    while offset < len(data):
        key, offset = read_varint(data, offset)
        if key is None or key == 0:
            return None
        field, wire = key >> 3, key & 7
        if wire == 0:
            value, offset = read_varint(data, offset)
            if value is None:
                return None
            if field == 1:
                if value not in DNS_MESSAGE_TYPES:
                    return None
                message["type"] = value
                seen_type = True
            elif field == 2:
                message["id"] = value
            elif field == 3:
                message["start"] = value
            elif field == 4:
                message["stop"] = bool(value)
            elif field == 5:
                message["size"] = value
        elif wire == 2:
            length, offset = read_varint(data, offset)
            if length is None or offset + length > len(data):
                return None
            if field == 6:
                message["data"] = data[offset:offset + length]
            offset += length
        elif wire == 1:
            offset += 8
        elif wire == 5:
            offset += 4
        else:
            return None
        if offset > len(data):
            return None
    return message if seen_type else None


def decode_sliver_dns_subdomain(qname: str, parents: tuple[str, ...] = ()) -> dict[str, Any] | None:
    """Decode a Sliver DNS subdomain, trying custom Base32 then Base58.

    Without a known parent domain, try stripping one to three trailing labels;
    a parsed protobuf DNSMessage is the validation gate, not the label shape.
    """
    name = (qname or "").rstrip(".").strip()
    if not name:
        return None
    labels = name.split(".")
    parent_labels = 0
    if parents:
        lowered = [label.lower() for label in labels]
        for parent in tuple(item.rstrip(".").lower() for item in parents if item):
            count = len(parent.split("."))
            if len(labels) > count and ".".join(lowered[-count:]) == parent:
                parent_labels = count
                break
    start_keep = len(labels) - max(parent_labels, 1)
    stop_keep = max(start_keep - 3, 0)
    for keep in range(start_keep, stop_keep - 1, -1):
        if keep <= 0:
            break
        subdata = "".join(labels[:keep])
        if len(subdata) < 12:
            continue
        for encoding, decoder in (("sliver-base32", strict_b32), ("base58", strict_b58)):
            raw = decoder(subdata.encode())
            if not raw:
                continue
            message = parse_dns_message(raw)
            if message is not None:
                return {"subdata": subdata, "encoding": encoding, "raw": raw, "message": message, "parent": ".".join(labels[keep:])}
    return None


def encode_sliver_b32(data: bytes) -> str:
    return base64.b32encode(data).decode().rstrip("=").translate(str.maketrans(STD_B32, SLIVER_B32))


# --- Minimal NaCl Box implementation -------------------------------------
# Sliver's pre-KEM key exchange uses crypto_box (Curve25519 + XSalsa20 +
# Poly1305).  The implementation below is intentionally small and offline; it
# is used only for forensic decryption after key material has been supplied or
# recovered.  Authentication failure returns no plaintext.

_SIGMA = b"expand 32-byte k"


def _rotl32(value: int, count: int) -> int:
    return ((value << count) | (value >> (32 - count))) & 0xFFFFFFFF


def _u32le(data: bytes) -> int:
    return int.from_bytes(data, "little")


def _salsa20_rounds(state: list[int]) -> list[int]:
    x = state[:]
    for _ in range(10):
        # column rounds
        x[4] ^= _rotl32((x[0] + x[12]) & 0xFFFFFFFF, 7)
        x[8] ^= _rotl32((x[4] + x[0]) & 0xFFFFFFFF, 9)
        x[12] ^= _rotl32((x[8] + x[4]) & 0xFFFFFFFF, 13)
        x[0] ^= _rotl32((x[12] + x[8]) & 0xFFFFFFFF, 18)

        x[9] ^= _rotl32((x[5] + x[1]) & 0xFFFFFFFF, 7)
        x[13] ^= _rotl32((x[9] + x[5]) & 0xFFFFFFFF, 9)
        x[1] ^= _rotl32((x[13] + x[9]) & 0xFFFFFFFF, 13)
        x[5] ^= _rotl32((x[1] + x[13]) & 0xFFFFFFFF, 18)

        x[14] ^= _rotl32((x[10] + x[6]) & 0xFFFFFFFF, 7)
        x[2] ^= _rotl32((x[14] + x[10]) & 0xFFFFFFFF, 9)
        x[6] ^= _rotl32((x[2] + x[14]) & 0xFFFFFFFF, 13)
        x[10] ^= _rotl32((x[6] + x[2]) & 0xFFFFFFFF, 18)

        x[3] ^= _rotl32((x[15] + x[11]) & 0xFFFFFFFF, 7)
        x[7] ^= _rotl32((x[3] + x[15]) & 0xFFFFFFFF, 9)
        x[11] ^= _rotl32((x[7] + x[3]) & 0xFFFFFFFF, 13)
        x[15] ^= _rotl32((x[11] + x[7]) & 0xFFFFFFFF, 18)

        # row rounds
        x[1] ^= _rotl32((x[0] + x[3]) & 0xFFFFFFFF, 7)
        x[2] ^= _rotl32((x[1] + x[0]) & 0xFFFFFFFF, 9)
        x[3] ^= _rotl32((x[2] + x[1]) & 0xFFFFFFFF, 13)
        x[0] ^= _rotl32((x[3] + x[2]) & 0xFFFFFFFF, 18)

        x[6] ^= _rotl32((x[5] + x[4]) & 0xFFFFFFFF, 7)
        x[7] ^= _rotl32((x[6] + x[5]) & 0xFFFFFFFF, 9)
        x[4] ^= _rotl32((x[7] + x[6]) & 0xFFFFFFFF, 13)
        x[5] ^= _rotl32((x[4] + x[7]) & 0xFFFFFFFF, 18)

        x[11] ^= _rotl32((x[10] + x[9]) & 0xFFFFFFFF, 7)
        x[8] ^= _rotl32((x[11] + x[10]) & 0xFFFFFFFF, 9)
        x[9] ^= _rotl32((x[8] + x[11]) & 0xFFFFFFFF, 13)
        x[10] ^= _rotl32((x[9] + x[8]) & 0xFFFFFFFF, 18)

        x[12] ^= _rotl32((x[15] + x[14]) & 0xFFFFFFFF, 7)
        x[13] ^= _rotl32((x[12] + x[15]) & 0xFFFFFFFF, 9)
        x[14] ^= _rotl32((x[13] + x[12]) & 0xFFFFFFFF, 13)
        x[15] ^= _rotl32((x[14] + x[13]) & 0xFFFFFFFF, 18)
    return x


def hsalsa20(key32: bytes, input16: bytes) -> bytes:
    if len(key32) != 32 or len(input16) != 16:
        raise ValueError("HSalsa20 requires a 32-byte key and 16-byte input")
    c = [_u32le(_SIGMA[i:i + 4]) for i in range(0, 16, 4)]
    state = [
        c[0], _u32le(key32[0:4]), _u32le(key32[4:8]), _u32le(key32[8:12]), _u32le(key32[12:16]),
        c[1], _u32le(input16[0:4]), _u32le(input16[4:8]), _u32le(input16[8:12]), _u32le(input16[12:16]),
        c[2], _u32le(key32[16:20]), _u32le(key32[20:24]), _u32le(key32[24:28]), _u32le(key32[28:32]), c[3],
    ]
    out = _salsa20_rounds(state)
    return b"".join(out[index].to_bytes(4, "little") for index in (0, 5, 10, 15, 6, 7, 8, 9))


def salsa20_stream(key32: bytes, nonce8: bytes, length: int, initial_counter: int = 0) -> bytes:
    if len(key32) != 32 or len(nonce8) != 8 or length < 0:
        raise ValueError("invalid Salsa20 input")
    c = [_u32le(_SIGMA[i:i + 4]) for i in range(0, 16, 4)]
    result = bytearray()
    counter = initial_counter
    while len(result) < length:
        counter64 = counter.to_bytes(8, "little")
        state = [
            c[0], _u32le(key32[0:4]), _u32le(key32[4:8]), _u32le(key32[8:12]), _u32le(key32[12:16]),
            c[1], _u32le(nonce8[0:4]), _u32le(nonce8[4:8]), _u32le(counter64[0:4]), _u32le(counter64[4:8]),
            c[2], _u32le(key32[16:20]), _u32le(key32[20:24]), _u32le(key32[24:28]), _u32le(key32[28:32]), c[3],
        ]
        x = _salsa20_rounds(state)
        block = b"".join(((x[index] + state[index]) & 0xFFFFFFFF).to_bytes(4, "little") for index in range(16))
        result.extend(block)
        counter = (counter + 1) & 0xFFFFFFFFFFFFFFFF
    return bytes(result[:length])


def _poly1305_mac(message: bytes, key32: bytes) -> bytes:
    if len(key32) != 32:
        raise ValueError("Poly1305 key must be 32 bytes")
    r = int.from_bytes(key32[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key32[16:], "little")
    acc = 0
    prime = (1 << 130) - 5
    for offset in range(0, len(message), 16):
        chunk = message[offset:offset + 16]
        if len(chunk) == 16:
            block = int.from_bytes(chunk, "little") + (1 << 128)
        else:
            block = int.from_bytes(chunk + b"\x01" + b"\x00" * (15 - len(chunk)), "little")
        acc = ((acc + block) * r) % prime
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _secretbox_seal(message: bytes, nonce24: bytes, shared_key32: bytes) -> bytes:
    if len(nonce24) != 24 or len(shared_key32) != 32:
        raise ValueError("invalid secretbox inputs")
    subkey = hsalsa20(shared_key32, nonce24[:16])
    stream0 = salsa20_stream(subkey, nonce24[16:], 64, 0)
    poly_key = stream0[:32]
    first = message[:32]
    ciphertext = bytes(a ^ b for a, b in zip(first, stream0[32:32 + len(first)]))
    rest = message[len(first):]
    if rest:
        stream1 = salsa20_stream(subkey, nonce24[16:], len(rest), 1)
        ciphertext += bytes(a ^ b for a, b in zip(rest, stream1))
    return _poly1305_mac(ciphertext, poly_key) + ciphertext


def _secretbox_open(boxed: bytes, nonce24: bytes, shared_key32: bytes) -> bytes | None:
    if len(boxed) < 16 or len(nonce24) != 24 or len(shared_key32) != 32:
        return None
    subkey = hsalsa20(shared_key32, nonce24[:16])
    stream0 = salsa20_stream(subkey, nonce24[16:], 64, 0)
    poly_key = stream0[:32]
    tag, ciphertext = boxed[:16], boxed[16:]
    if _poly1305_mac(ciphertext, poly_key) != tag:
        return None
    first = ciphertext[:32]
    plaintext = bytes(a ^ b for a, b in zip(first, stream0[32:32 + len(first)]))
    rest = ciphertext[len(first):]
    if rest:
        stream1 = salsa20_stream(subkey, nonce24[16:], len(rest), 1)
        plaintext += bytes(a ^ b for a, b in zip(rest, stream1))
    return plaintext


def nacl_shared_key(private_key32: bytes, peer_public_key32: bytes) -> bytes | None:
    if len(private_key32) != 32 or len(peer_public_key32) != 32:
        return None
    try:
        private = X25519PrivateKey.from_private_bytes(private_key32)
        public = X25519PublicKey.from_public_bytes(peer_public_key32)
        shared = private.exchange(public)
        if not any(shared):
            return None
        return hsalsa20(shared, b"\x00" * 16)
    except Exception:
        return None


def nacl_box_seal(message: bytes, nonce24: bytes, private_key32: bytes, peer_public_key32: bytes) -> bytes | None:
    shared = nacl_shared_key(private_key32, peer_public_key32)
    if shared is None:
        return None
    return _secretbox_seal(message, nonce24, shared)


def nacl_box_open(boxed: bytes, nonce24: bytes, private_key32: bytes, peer_public_key32: bytes) -> bytes | None:
    shared = nacl_shared_key(private_key32, peer_public_key32)
    if shared is None:
        return None
    return _secretbox_open(boxed, nonce24, shared)


def decrypt_sliver_nacl_key_exchange(blob: bytes, implant_private_key32: bytes, server_public_key32: bytes) -> dict[str, Any] | None:
    """Decrypt a v1.5 NaCl key-exchange blob using victim-side ECC material.

    `blob` includes the 32-byte sender-public-key digest followed by nonce and
    secretbox output.  Successful plaintext is expected to be an
    HTTPSessionInit protobuf whose first field is a 32-byte session key.
    """
    if len(blob) < 32 + 24 + 16 + 2:
        return None
    nonce = blob[32:56]
    boxed = blob[56:]
    plaintext = nacl_box_open(boxed, nonce, implant_private_key32, server_public_key32)
    if plaintext is None or len(plaintext) < 2:
        return None
    result: dict[str, Any] = {"plaintext": plaintext, "plaintext_sha256": hashlib.sha256(plaintext).hexdigest(), "plaintext_bytes": len(plaintext)}
    # HTTPSessionInit in current and historical Sliver versions is field 1,
    # length-delimited bytes Key.  Require the exact simple protobuf shape or
    # parse a compatible varint header before trusting the key.
    if plaintext[0] == 0x0A and len(plaintext) >= 2:
        key_len = plaintext[1]
        if key_len == 32 and len(plaintext) >= 34:
            result["session_key"] = plaintext[2:34]
            result["session_key_sha256"] = hashlib.sha256(bytes(result["session_key"])).hexdigest()
            result["protobuf_shape"] = "httpsessioninit-key-field"
    return result

def memory_key_candidates(memory: bytes, limit: int = 2000) -> list[bytes]:
    keys: list[bytes] = []
    seen: set[bytes] = set()
    for match in re.finditer(rb"\x00\x00(.{32}).{3}\x00\xc0\x00", memory, re.DOTALL):
        key = bytes(match.group(1))
        if key in seen or b"\x00\x00\x00" in key:
            continue
        seen.add(key)
        keys.append(key)
        if len(keys) >= limit:
            break
    return keys


def write_sliver_handoff(rows: list[dict[str, Any]], output_dir: Path) -> str:
    if not rows:
        return ""
    md = output_dir / "sliver_c2_analyst_handoff.md"
    lines = ["# Sliver C2 Analyst Handoff", "", "Encrypted Sliver payloads are only called decrypted after AEAD authentication succeeds. Undecrypted candidates retain exact endpoints, URI, encoding, SHA256 and key-exchange classification.", ""]
    for row in rows:
        lines.append(f"## {row.get('kind')} — {row.get('timestamp', '')}")
        for key in ("severity", "src", "dst", "host", "url", "message_type", "encoder", "cipher", "envelope_type", "envelope_id", "protobuf_strings", "key_exchange", "candidate_sha256", "exported_path", "manual_next_step"):
            if row.get(key) not in (None, "", [], {}):
                lines.append(f"- `{key}`: `{row.get(key)}`")
        lines.append("")
    md.write_text("\n".join(lines), encoding="utf-8")
    (output_dir / "sliver_c2_analyst_handoff.json").write_text(json.dumps({"rows": rows}, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    return str(md)
