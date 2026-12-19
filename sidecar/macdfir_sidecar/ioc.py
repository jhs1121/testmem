from __future__ import annotations

import base64
import codecs
import hashlib
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any, Iterator

from .analysis import artifacts, iter_json_rows
from .db import audit, connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job

PATTERNS: dict[str, bytes] = {
    "url": rb"https?://[^\s\"'<>\)\]]{4,300}",
    "email": rb"\b[A-Za-z0-9._%+-]{1,80}@[A-Za-z0-9.-]{2,120}\.[A-Za-z]{2,20}\b",
    "ipv4": rb"\b(?:(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\b",
    "domain": rb"\b(?:[a-zA-Z0-9-]{1,63}\.){1,4}(?:com|net|org|cn|io|top|xyz|info|biz|me|cc|ru|su|vip)\b",
    "md5": rb"\b[a-fA-F0-9]{32}\b",
    "sha1": rb"\b[a-fA-F0-9]{40}\b",
    "sha256": rb"\b[a-fA-F0-9]{64}\b",
    "btc_address": rb"\b(?:bc1[a-zA-HJ-NP-Z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b",
    "phone_cn": rb"\b1[3-9][0-9]{9}\b",
    "id_card_cn": rb"\b[1-9][0-9]{5}(?:18|19|20)[0-9]{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12][0-9]|3[01])[0-9]{3}[0-9Xx]\b",
    "jwt": rb"\beyJ[A-Za-z0-9_-]{8,2000}\.[A-Za-z0-9_-]{8,2000}\.[A-Za-z0-9_-]{8,2000}\b",
    "bitlocker_recovery_key": rb"\b[0-9]{6}(?:-[0-9]{6}){7}\b",
    "private_key": rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----",
    "aws_access_key": rb"\bAKIA[0-9A-Z]{16}\b",
    "github_token": rb"\b(?:ghp|github_pat)_[A-Za-z0-9_]{20,255}\b",
    "slack_token": rb"\bxox[baprs]-[A-Za-z0-9-]{10,120}\b",
    "password_assignment": rb"(?:--)?[A-Za-z0-9_.-]*(?:pass|passwd|pwd|password)[A-Za-z0-9_.-]*\s*[=:]\s*([\x21-\x7e]{3,120})",
    "flag": rb"\b(?:[A-Za-z0-9_]*(?:ctf|CTF|flag|FLAG)[A-Za-z0-9_]*|[A-Z0-9_]{2,32}|[A-Za-z0-9_]{2,32}(?=\{[A-Za-z0-9_!@#$%^&*+=:;,.?/\\|-]{8,160}\}))\{[A-Za-z0-9_!@#$%^&*+=:;,.?/\\|-]{4,160}\}",
}
COMPILED = {name: re.compile(pattern) for name, pattern in PATTERNS.items()}
BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def valid_base58check(value: str) -> bool:
    if not 26 <= len(value) <= 35 or any(char not in BASE58_ALPHABET for char in value):
        return False
    number = 0
    for char in value:
        number = number * 58 + BASE58_ALPHABET.index(char)
    try:
        payload = number.to_bytes(25, "big")
    except OverflowError:
        return False
    if payload[0] not in {0x00, 0x05}:
        return False
    digest = hashlib.sha256(hashlib.sha256(payload[:-4]).digest()).digest()
    return payload[-4:] == digest[:4]


def bech32_polymod(values: list[int]) -> int:
    generators = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    checksum = 1
    for value in values:
        top = checksum >> 25
        checksum = ((checksum & 0x1FFFFFF) << 5) ^ value
        for index in range(5):
            if (top >> index) & 1:
                checksum ^= generators[index]
    return checksum


def valid_bech32_address(value: str) -> bool:
    if value.lower() != value or not value.startswith("bc1") or len(value) < 14 or len(value) > 74:
        return False
    separator = value.rfind("1")
    if separator < 1 or separator + 7 > len(value):
        return False
    hrp = value[:separator]
    data_part = value[separator + 1:]
    if any(char not in BECH32_CHARSET for char in data_part):
        return False
    hrp_expand = [ord(char) >> 5 for char in hrp] + [0] + [ord(char) & 31 for char in hrp]
    data = [BECH32_CHARSET.index(char) for char in data_part]
    return bech32_polymod(hrp_expand + data) in {1, 0x2BC830A3}


def valid_btc_address(value: str) -> bool:
    if value.startswith("bc1"):
        return valid_bech32_address(value)
    return valid_base58check(value)


def valid_cn_id_card(value: str) -> bool:
    if len(value) != 18 or not value[:17].isdigit():
        return False
    weights = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
    check_codes = "10X98765432"
    return check_codes[sum(int(value[index]) * weights[index] for index in range(17)) % 11] == value[-1].upper()


ROT13_TABLE = bytes.maketrans(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    b"NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm",
)


def valid_flag_candidate(value: str) -> bool:
    match = re.fullmatch(r"([^\s{}]{2,40})\{([^\s{}]{4,160})\}", value)
    if not match:
        return False
    prefix, payload = match.groups()
    if any(not char.isprintable() or char == "\ufffd" for char in value):
        return False
    # Structured source artifacts are full of CSS rules and JavaScript blocks
    # with flag-like braces. Real competition flags virtually never need these
    # syntactic punctuation characters inside the payload.
    if any(char in payload for char in ";:,`\"'"):
        return False
    try:
        import codecs as _codecs
        if looks_like_rot13_code_noise(_codecs.decode(value, "rot13")):
            return False
    except Exception:
        pass
    lowered_prefix = prefix.lower()
    if lowered_prefix in {"attr", "attrs", "uevent", "body", "div", "span", "style", "function", "return", "try", "finally", "catch", "throw", "else", "var", "let", "const", "json", "xml", "html", "class", "id", "key", "value", "data", "width", "margin", "padding", "position", "float"}:
        return False
    if prefix[0].isdigit():
        return False
    if len(prefix) <= 2 and prefix.islower() and "ctf" not in lowered_prefix and "flag" not in lowered_prefix:
        return False
    if "ctf" in lowered_prefix or "flag" in lowered_prefix:
        return True
    if re.fullmatch(r"[A-Z]{2,12}\d{0,4}", prefix) or re.fullmatch(r"[A-Za-z]*\d+[A-Za-z]*", prefix):
        # Event prefixes such as NC3/NCD2026/InIt are legitimate. Payloads in
        # real flags almost always have separators, digits, or mixed-case leet;
        # this filters camel-case config values and ordinary CSS-like braces.
        return any(char.isdigit() for char in payload) or "_" in payload or "-" in payload or any(char in payload for char in "!@#$%^&*+=?/")
    # Unknown prefixes need a stronger payload shape to avoid source-code and
    # stylesheet false positives.
    return len(payload) >= 8 and not any(char in payload for char in ";:,") and (
        any(char.isdigit() for char in payload) or "_" in payload or "-" in payload or any(char in payload for char in "!@#$%^&*+=?/")
    )


def looks_like_rot13_code_noise(value: str) -> bool:
    """Identify code/CSS plaintext behind accidental ROT13 flag candidates."""
    match = re.fullmatch(r"([^\s{}]{2,40})\{([^\s{}]{4,160})\}", value or "")
    if not match:
        return False
    prefix, payload = match.groups()
    lowered_prefix = prefix.lower()
    lowered_payload = payload.lower()
    if lowered_prefix in {"attr", "attrs", "uevent", "body", "div", "span", "style", "function", "return", "try", "finally", "catch", "throw", "else", "var", "let", "const", "json", "xml", "html", "class", "id", "key", "value", "data", "width", "margin", "padding", "position", "float"}:
        return True
    code_tokens = ("return", "function", "foreach", "document", "location", "responsetype", "prototype", "constructor", "style", "color", "position", "margin", "padding", "border", "background")
    operator_count = sum(token in lowered_payload for token in ("=", "==", "=>", ".", ";", ":", "#", "%"))
    return operator_count >= 2 or sum(token in lowered_payload for token in code_tokens) >= 1


def nested_base64_flag_candidates(data: bytes, depth: int = 0, seen: set[bytes] | None = None) -> list[str]:
    """Recover flags behind nested base64 JSON/container wrappers.

    CTF evidence frequently stores one base64 document inside another (for
    example OrbitDB/LevelDB `payload` -> `value` -> JSON). Decode only bounded
    tokens, memoize by digest, and recurse to a shallow depth so large memory
    images do not explode into repeated decoding work.
    """
    if seen is None:
        seen = set()
    if depth >= 3 or not data:
        return []
    found: list[str] = []
    token_count = 0
    for match in re.finditer(rb"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{20,2000}={0,2})(?![A-Za-z0-9+/=])", data):
        token_count += 1
        if token_count > 200:
            break
        token = match.group(1)
        if len(token) % 4:
            continue
        try:
            decoded = base64.b64decode(token, validate=True)
        except Exception:
            continue
        digest = hashlib.sha256(decoded).digest()
        if len(decoded) < 8 or digest in seen:
            continue
        seen.add(digest)
        interpretations = [decoded]
        for encoding in ("utf-16le", "utf-16be"):
            try:
                text = decoded.decode(encoding, errors="strict")
            except Exception:
                continue
            printable = sum(char.isprintable() or char in "\r\n\t" for char in text)
            if len(text) >= 8 and printable / len(text) >= 0.85:
                interpretations.append(text.encode("utf-8"))
        for variant in interpretations:
            for flag_match in COMPILED["flag"].finditer(variant):
                value = flag_match.group(0).decode("utf-8", "replace")
                if valid_flag_candidate(value) and value not in found:
                    found.append(value)
            for nested in nested_base64_flag_candidates(variant, depth + 1, seen):
                if nested not in found:
                    found.append(nested)
    return found


def plaintext_likelihood(value: str) -> int:
    """Heuristic natural-language score used only to resolve ROT13 ambiguity."""
    if "{" not in value or "}" not in value:
        return 0
    prefix, payload = value.split("{", 1)[0].lower(), value.split("{", 1)[1].rsplit("}", 1)[0].lower()
    leet = payload.translate(str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"}))
    score = 0
    if "ctf" in prefix or "flag" in prefix:
        score += 6
    common = ("the", "ing", "ion", "ent", "hidden", "delete", "secret", "password", "not", "gone", "but", "you", "did", "this", "that", "here", "there", "found", "win", "cool", "really", "bought", "trust")
    for token in common:
        if token in leet:
            score += 3
    letters = [char for char in payload if char.isalpha()]
    if letters:
        vowel_ratio = sum(char in "aeiou" for char in letters) / len(letters)
        if 0.25 <= vowel_ratio <= 0.58:
            score += 2
        elif vowel_ratio < 0.12:
            score -= 2
    if "_" in payload:
        score += 1
    return score


def scan_bytes(data: bytes) -> Counter[tuple[str, str]]:
    found: Counter[tuple[str, str]] = Counter()
    for name, pattern in COMPILED.items():
        for match in pattern.finditer(data):
            value = (match.group(1) if name == "password_assignment" else match.group(0)).decode("utf-8", "replace").strip("'\"`")
            if name == "password_assignment" and (len(value) < 3 or value.lower() in {"required", "unknown", "none", "true", "false", "password"}):
                continue
            if name == "btc_address" and not valid_btc_address(value):
                continue
            if name == "id_card_cn" and not valid_cn_id_card(value):
                continue
            if name == "flag" and not valid_flag_candidate(value):
                continue
            found[(name, value)] += 1
    # Flags are not guaranteed to be ASCII: international CTFs use accented
    # Latin, Greek and IPA characters inside the payload. The byte regex above
    # is deliberately conservative, so supplement it with a Unicode text pass.
    try:
        unicode_text = data.decode("utf-8", "ignore")
    except Exception:
        unicode_text = ""
    if unicode_text:
        for match in re.finditer(r"\b[\w]{2,32}\{[^\s{}]{4,160}\}", unicode_text, re.UNICODE):
            value = match.group(0)
            if any(ord(char) > 127 for char in value) and valid_flag_candidate(value):
                found[("flag", value)] += 1
        # OCR often line-wraps bitmap flags. Treat line breaks as underscore
        # separators, while stripping visual underscores already captured at a
        # line edge; this reconstructs examples such as FLAG{hey_i\njust}.
        for match in re.finditer(r"\b([\w]{2,32})\{([^{}\r\n]{1,140}(?:\r?\n[^{}\r\n]{1,140}){1,8})\}", unicode_text, re.UNICODE):
            prefix, payload = match.groups()
            pieces = [piece.strip("_") for piece in re.split(r"\s+", payload.strip())]
            normalized = prefix + "{" + "_".join(piece for piece in pieces if piece) + "}"
            if normalized != match.group(0) and valid_flag_candidate(normalized):
                found[("flag", normalized)] += 1
    # ROT13 is a common final wrapper in deleted-file and puzzle-style CTF
    # evidence. Only scan the transformed text for high-value flag patterns;
    # applying every IOC regex to Caesar-shifted binary noise would create
    # large false-positive sets.
    transformed = data.translate(ROT13_TABLE)
    for match in COMPILED["flag"].finditer(transformed):
        value = match.group(0).decode("utf-8", "replace")
        if valid_flag_candidate(value):
            inverse = value.encode("utf-8", "ignore").translate(ROT13_TABLE).decode("utf-8", "replace")
            if looks_like_rot13_code_noise(inverse):
                continue
            found[("flag", value)] += 1
    # PowerShell `-enc` payloads are base64-encoded UTF-16LE, and structured
    # challenge formats often nest base64 documents several layers deep.
    for value in nested_base64_flag_candidates(data):
        found[("flag", value)] += 1
    # An encoded ROT13 flag still matches the generic flag shape. When its
    # inverse is clearly more flag-like (CTF/FLAG prefix), report the decoded
    # value instead of retaining the accidental encoded-looking candidate.
    for (ioc_type, value), count in list(found.items()):
        if ioc_type != "flag" or not value:
            continue
        plaintext = value.encode("utf-8", "ignore").translate(ROT13_TABLE).decode("utf-8", "replace")
        if plaintext == value or not valid_flag_candidate(plaintext) or "{" not in plaintext:
            continue
        original_prefix = value.split("{", 1)[0].lower()
        plaintext_prefix = plaintext.split("{", 1)[0].lower()
        prefix_bonus = 4 if ("ctf" in plaintext_prefix or "flag" in plaintext_prefix) and not ("ctf" in original_prefix or "flag" in original_prefix) else 0
        if plaintext_likelihood(plaintext) + prefix_bonus >= plaintext_likelihood(value) + 4:
            del found[(ioc_type, value)]
            if ("flag", plaintext) not in found:
                found[(ioc_type, plaintext)] += count
    return found


def iter_scan_files(path: Path, max_file_bytes: int = 512 * 1024 * 1024) -> Iterator[Path]:
    if path.is_file():
        if path.stat().st_size <= max_file_bytes:
            yield path
        return
    for child in sorted(path.rglob("*")):
        if child.is_file():
            try:
                if child.stat().st_size <= max_file_bytes:
                    yield child
            except OSError:
                continue


def scan_file(path: Path, chunk_size: int = 4 * 1024 * 1024, overlap: int = 512) -> Counter[tuple[str, str]]:
    found: Counter[tuple[str, str]] = Counter()
    with path.open("rb") as handle:
        previous = b""
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            data = previous + chunk
            found.update(scan_bytes(data))
            previous = data[-overlap:]
    return found


def entity_correlations(case_path: str, limit: int = 100) -> dict[str, Any]:
    conn = connect(case_path)
    rows = conn.execute(
        """
        SELECT c.artifact_id,c.ioc_type,c.value,c.count,
               a.name AS artifact_name,a.parser,a.artifact_type,a.evidence_id
        FROM artifact_ioc_cache c
        JOIN artifacts a ON a.id=c.artifact_id
        WHERE c.ioc_type != '__empty__'
        """
    ).fetchall()
    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    for row in rows:
        key = (row["ioc_type"], row["value"])
        item = grouped.setdefault(
            key,
            {
                "type": row["ioc_type"],
                "value": row["value"],
                "occurrences": 0,
                "artifact_count": 0,
                "evidence_ids": set(),
                "sources": [],
            },
        )
        count = int(row["count"] or 0)
        item["occurrences"] += count
        if row["evidence_id"] is not None:
            item["evidence_ids"].add(int(row["evidence_id"]))
        item["sources"].append(
            {
                "artifact_id": int(row["artifact_id"]),
                "artifact": row["artifact_name"],
                "parser": row["parser"],
                "artifact_type": row["artifact_type"],
                "evidence_id": row["evidence_id"],
                "count": count,
            }
        )
    entities = []
    for item in grouped.values():
        item["artifact_count"] = len({source["artifact_id"] for source in item["sources"]})
        item["evidence_count"] = len(item["evidence_ids"])
        item["evidence_ids"] = sorted(item["evidence_ids"])
        item["sources"].sort(key=lambda source: source["count"], reverse=True)
        item["sources"] = item["sources"][:10]
        item["correlation_score"] = item["artifact_count"] * 2 + item["evidence_count"] * 3 + min(item["occurrences"], 20)
        entities.append(item)
    entities.sort(key=lambda item: (item["correlation_score"], item["occurrences"]), reverse=True)
    return {
        "count": len(entities),
        "entities": entities[:limit],
        "source_rows": len(rows),
    }


HIGHLIGHT_SCORES = {
    "flag": 100,
    "private_key": 95,
    "bitlocker_recovery_key": 88,
    "aws_access_key": 90,
    "github_token": 90,
    "slack_token": 88,
    "password_assignment": 84,
    "jwt": 82,
    "btc_address": 20,
    "id_card_cn": 24,
    "phone_cn": 22,
    "email": 24,
    "url": 20,
    "domain": 16,
    "sha256": 18,
    "ipv4": 12,
}


def competition_highlights(case_path: str, limit: int = 200) -> dict[str, Any]:
    conn = connect(case_path)
    artifact_rows = conn.execute(
        """
        SELECT id,evidence_id,name,storage_path
        FROM artifacts
        WHERE artifact_type='ioc_extraction'
        ORDER BY id DESC
        """
    ).fetchall()
    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    scanned_artifacts = 0
    for artifact in artifact_rows:
        scanned_artifacts += 1
        try:
            rows = iter_json_rows(Path(artifact["storage_path"]))
            for row in rows:
                ioc_type = str(row.get("type") or "")
                value = str(row.get("value") or "")
                if not value or ioc_type not in HIGHLIGHT_SCORES:
                    continue
                key = (ioc_type, value)
                item = grouped.setdefault(
                    key,
                    {
                        "type": ioc_type,
                        "value": value,
                        "occurrences": 0,
                        "evidence_ids": set(),
                        "artifact_ids": set(),
                    },
                )
                item["occurrences"] += int(row.get("count") or 1)
                if artifact["evidence_id"] is not None:
                    item["evidence_ids"].add(int(artifact["evidence_id"]))
                item["artifact_ids"].add(int(artifact["id"]))
        except (OSError, json.JSONDecodeError):
            continue
    highlights = []
    for item in grouped.values():
        evidence_count = len(item["evidence_ids"])
        artifact_count = len(item["artifact_ids"])
        item["evidence_ids"] = sorted(item["evidence_ids"])
        item["artifact_ids"] = sorted(item["artifact_ids"])
        item["evidence_count"] = evidence_count
        item["artifact_count"] = artifact_count
        item["score"] = HIGHLIGHT_SCORES[item["type"]] + min(item["occurrences"], 10) + evidence_count * 4 + artifact_count * 2
        highlights.append(item)
    highlights.sort(key=lambda item: (item["score"], item["occurrences"]), reverse=True)
    truncated = highlights[: max(1, min(int(limit), 1000))]
    return {
        "count": len(highlights),
        "items": truncated,
        "scanned_artifacts": scanned_artifacts,
        "flag_count": sum(1 for item in highlights if item["type"] == "flag"),
        "secret_count": sum(1 for item in highlights if item["type"] in {"private_key", "aws_access_key", "github_token", "slack_token", "jwt", "bitlocker_recovery_key", "password_assignment"}),
    }


def extract_iocs(case_path: str, evidence_id: int, max_file_bytes: int = 512 * 1024 * 1024, include_artifacts: bool = True) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "builtin:ioc_extract", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=5, message="扫描 IOC")
    evidence_path = Path(evidence["path"])
    rows_path = output_dir / "rows.jsonl"
    total_found: Counter[tuple[str, str]] = Counter()
    scanned_files = 0
    for file_path in iter_scan_files(evidence_path, max_file_bytes=max_file_bytes):
        scanned_files += 1
        for key, count in scan_file(file_path).items():
            total_found[key] += count
    scanned_artifacts = 0
    scanned_artifact_rows = 0
    if include_artifacts:
        update_job(conn, job_id, status="running", progress=55, message="扫描结构化 artifact 中的 IOC/flag")
        cached_artifact_ids = {
            int(row[0])
            for row in conn.execute("SELECT DISTINCT artifact_id FROM artifact_ioc_cache").fetchall()
        }
        for artifact in artifacts(case_path, evidence_id):
            artifact_id = int(artifact["id"])
            if artifact.get("artifact_type") == "timeline":
                continue
            if artifact.get("parser") == "builtin" and artifact.get("name") == "IOC Extractor":
                continue
            if artifact_id in cached_artifact_ids:
                for cached in conn.execute(
                    "SELECT ioc_type,value,count FROM artifact_ioc_cache WHERE artifact_id=?",
                    (artifact_id,),
                ).fetchall():
                    if cached["ioc_type"] == "__empty__":
                        continue
                    total_found[(cached["ioc_type"], cached["value"])] += int(cached["count"])
                continue
            scanned_artifacts += 1
            artifact_found: Counter[tuple[str, str]] = Counter()
            for row in iter_json_rows(Path(artifact["storage_path"])):
                scanned_artifact_rows += 1
                serialized = json.dumps(row, ensure_ascii=False, default=str)
                artifact_found.update(scan_bytes(serialized.encode("utf-8", "replace")))
            for key, count in artifact_found.items():
                total_found[key] += count
            conn.execute("DELETE FROM artifact_ioc_cache WHERE artifact_id=?", (artifact_id,))
            conn.executemany(
                "INSERT INTO artifact_ioc_cache(artifact_id,ioc_type,value,count,scanned_at) VALUES(?,?,?,?,?)",
                [(artifact_id, ioc_type, value, count, utc_now()) for (ioc_type, value), count in artifact_found.items()],
            )
            if not artifact_found:
                conn.execute(
                    "INSERT INTO artifact_ioc_cache(artifact_id,ioc_type,value,count,scanned_at) VALUES(?,?,?,?,?)",
                    (artifact_id, "__empty__", "", 0, utc_now()),
                )
        conn.commit()
    with rows_path.open("w", encoding="utf-8") as handle:
        for (ioc_type, value), count in sorted(total_found.items()):
            handle.write(json.dumps({"type": ioc_type, "value": value, "count": count}, ensure_ascii=False) + "\n")
    row_count = len(total_found)
    type_counts = Counter(ioc_type for (ioc_type, _value) in total_found)
    cur = conn.execute(
        """
        INSERT INTO artifacts(case_id, evidence_id, job_id, artifact_type, parser, name, row_count, storage_path, created_at, metadata_json)
        VALUES(?,?,?,?,?,?,?,?,?,?)
        """,
        (
            case_id,
            evidence_id,
            job_id,
            "ioc_extraction",
            "builtin",
            "IOC Extractor",
            row_count,
            str(rows_path),
            utc_now(),
            json.dumps({"scanned_files": scanned_files, "scanned_artifacts": scanned_artifacts, "scanned_artifact_rows": scanned_artifact_rows, "type_counts": dict(type_counts)}, ensure_ascii=False),
        ),
    )
    conn.commit()
    result = {
        "artifact_id": int(cur.lastrowid),
        "row_count": row_count,
        "scanned_files": scanned_files,
        "scanned_artifacts": scanned_artifacts,
        "scanned_artifact_rows": scanned_artifact_rows,
    }
    update_job(conn, job_id, status="completed", progress=100, message=f"完成，{row_count} 个唯一 IOC", result=result)
    audit(conn, "ioc.extract", {"job_id": job_id, "rows": row_count, "scanned_files": scanned_files})
    return {"job_id": job_id, "status": "completed", **result}
