"""Windows Hello PIN / NGC forensic analysis.

Inventories Next Generation Credential protectors, matches software crypto
keys and optionally invokes the MIT-licensed WINHELLO2hashcat extractor in the
windows-artifacts tool environment. Hashcat lines contain sensitive keying
material, so they are written only to controlled chmod-600 files; JSON rows
keep hashes/lengths rather than plaintext secrets.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import struct
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GUID_RE = re.compile(r"^\{?([A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12})\}?$")
WINHELLO_RE = re.compile(r"\$WINHELLO\$[^\r\n]+")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_utf16z(path: Path) -> str:
    try:
        return path.read_bytes().decode("utf-16-le", "replace").rstrip("\x00")
    except Exception:
        return ""


def filetime_text(data: bytes) -> str:
    if len(data) < 8:
        return ""
    value = struct.unpack("<Q", data[:8])[0]
    try:
        return datetime.fromtimestamp((value - 116444736000000000) / 10_000_000, tz=timezone.utc).isoformat().replace("+00:00", "Z")
    except Exception:
        return ""


def parse_cryptokey_file(path: Path) -> dict[str, Any]:
    try:
        data = path.read_bytes()
    except OSError:
        return {"path": str(path), "error": "read failed"}
    if len(data) < 48:
        return {"path": str(path), "error": "too short"}
    try:
        number_of_fields = struct.unpack("<H", data[14:16])[0]
        description_len = struct.unpack("<I", data[8:12])[0]
        description = data[44:44 + description_len].decode("utf-16-le", "replace").rstrip("\x00")
        current = 44 + description_len
        lengths = []
        fields = []
        for index in range(min(number_of_fields, 32)):
            length_offset = 16 + 4 * index
            if length_offset + 4 > len(data):
                break
            length = struct.unpack("<I", data[length_offset:length_offset + 4])[0]
            lengths.append(length)
            fields.append(data[current:current + length])
            current += length
        return {
            "path": str(path),
            "sha256": hashlib.sha256(data).hexdigest(),
            "size": len(data),
            "description": description,
            "field_count": number_of_fields,
            "field_lengths": lengths,
            "private_key_properties_blob_sha256": hashlib.sha256(fields[1]).hexdigest() if len(fields) > 1 and fields[1] else "",
            "private_key_blob_sha256": hashlib.sha256(fields[2]).hexdigest() if len(fields) > 2 and fields[2] else "",
            "private_key_properties_blob_size": len(fields[1]) if len(fields) > 1 else 0,
            "private_key_blob_size": len(fields[2]) if len(fields) > 2 else 0,
        }
    except Exception as exc:
        return {"path": str(path), "sha256": hashlib.sha256(data).hexdigest(), "size": len(data), "error": f"parse failed: {exc}"}


def infer_windows_root(root: Path) -> Path | None:
    if root.is_file():
        return None
    candidates = [root, root / "Windows", root / "windows"]
    for base in root.glob("*") if root.is_dir() else []:
        if base.is_dir() and (base / "ServiceProfiles").is_dir() and (base / "System32").is_dir():
            candidates.append(base)
    for candidate in candidates:
        if (candidate / "ServiceProfiles").is_dir() and (candidate / "System32").is_dir():
            return candidate
    return None


def scan_ngc(ngc_dir: Path) -> list[dict[str, Any]]:
    protectors: list[dict[str, Any]] = []
    if not ngc_dir.is_dir():
        return protectors
    for child in sorted(ngc_dir.iterdir()):
        if not child.is_dir() or not GUID_RE.match(child.name):
            continue
        protector_dir = child / "Protectors" / "1"
        sid = read_utf16z(child / "1.dat")
        provider = read_utf16z(protector_dir / "1.dat") or read_utf16z(child / "7.dat")
        key_guid = read_utf16z(protector_dir / "2.dat")
        timestamp = ""
        for candidate in [protector_dir / "9.dat", child / "9.dat"]:
            if candidate.is_file():
                timestamp = filetime_text(candidate.read_bytes()[:8])
                if timestamp:
                    break
        dat_inventory = []
        for dat in sorted(list(child.glob("*.dat")) + list(protector_dir.glob("*.dat")) if protector_dir.is_dir() else list(child.glob("*.dat"))):
            try:
                data = dat.read_bytes()
            except OSError:
                continue
            decoded = read_utf16z(dat)
            dat_inventory.append({
                "path": str(dat),
                "name": str(dat.relative_to(child)),
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "utf16_preview": decoded[:300] if decoded and sum(char.isprintable() for char in decoded) / max(len(decoded), 1) > 0.8 else "",
                "hex_prefix": data[:32].hex(),
            })
        provider_lower = provider.lower()
        if "software key storage" in provider_lower:
            protection_class = "software-protected"
        elif "platform crypto" in provider_lower or "tpm" in provider_lower:
            protection_class = "tpm-or-platform-protected"
        else:
            protection_class = "unknown-provider"
        protectors.append({
            "ngc_guid_directory": child.name,
            "sid": sid,
            "provider": provider,
            "key_guid": key_guid,
            "protector_path": str(protector_dir),
            "timestamp": timestamp,
            "protection_class": protection_class,
            "dat_inventory": dat_inventory,
        })
    return protectors


def redact_winhello_line(line: str) -> dict[str, Any]:
    parts = line.strip().split("*")
    result = {"hashcat_line_sha256": hashlib.sha256(line.strip().encode()).hexdigest(), "hashcat_mode": "28100", "format": "WINHELLO"}
    if len(parts) >= 9:
        labels = ["algorithm", "iterations", "pin_salt", "signature_blob", "system_masterkey", "dpapi_hmac", "verification_blob", "entropy"]
        for index, label in enumerate(labels, 1):
            value = parts[index] if index < len(parts) else ""
            if label in {"algorithm", "iterations"}:
                result[label] = value
            else:
                result[label + "_sha256"] = hashlib.sha256(value.encode()).hexdigest()
                result[label + "_hex_length"] = len(value)
    return result


def run_winhello_extractor(windows_root: Path, output_dir: Path, timeout: int = 180) -> dict[str, Any]:
    script = Path(__file__).resolve().parents[2] / "scripts" / "winhello2hashcat.py"
    python = Path("/home/ubuntu/.macdfir/toolchain/venvs/windows-artifacts/bin/python")
    result: dict[str, Any] = {"attempted": False, "script": str(script), "hashcat_rows": [], "error": ""}
    if not script.is_file() or not python.is_file():
        result["error"] = "winhello2hashcat script or windows-artifacts Python unavailable"
        return result
    private_dir = output_dir / "controlled-secret-material"
    private_dir.mkdir(parents=True, exist_ok=True)
    try:
        private_dir.chmod(0o700)
    except OSError:
        pass
    command = [str(python), str(script), "--windows", str(windows_root)]
    result["attempted"] = True
    try:
        completed = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
    except Exception as exc:
        result["error"] = str(exc)[:500]
        return result
    stdout_path = private_dir / "winhello2hashcat.stdout.txt"
    stderr_path = output_dir / "winhello2hashcat.stderr.txt"
    stdout_path.write_text(completed.stdout, encoding="utf-8", errors="replace")
    stderr_path.write_text(completed.stderr, encoding="utf-8", errors="replace")
    try:
        stdout_path.chmod(0o600)
    except OSError:
        pass
    hash_lines = WINHELLO_RE.findall(completed.stdout)
    hashcat_path = private_dir / "winhello_hashcat_mode28100.txt"
    if hash_lines:
        hashcat_path.write_text("\n".join(hash_lines) + "\n", encoding="utf-8")
        try:
            hashcat_path.chmod(0o600)
        except OSError:
            pass
    result.update({
        "returncode": completed.returncode,
        "stdout_path": str(stdout_path),
        "stderr_path": str(stderr_path),
        "hashcat_path": str(hashcat_path) if hash_lines else "",
        "hashcat_rows": [redact_winhello_line(line) for line in hash_lines],
        "error": (completed.stderr or "")[-500:] if completed.returncode else "",
    })
    return result


def scan_winhello(root: Path, output_dir: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    output_dir.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, Any]] = []
    windows_root = infer_windows_root(root)
    if windows_root is None and root.name.lower() == "windows":
        windows_root = root
    summary: dict[str, Any] = {"windows_root": str(windows_root) if windows_root else "", "pin_protectors": 0, "hashcat_rows": 0}
    if windows_root is None:
        return rows, summary
    ngc_dir = windows_root / "ServiceProfiles" / "LocalService" / "AppData" / "Local" / "Microsoft" / "Ngc"
    cryptokeys_dir = windows_root / "ServiceProfiles" / "LocalService" / "AppData" / "Roaming" / "Microsoft" / "Crypto" / "Keys"
    masterkey_dir = windows_root / "System32" / "Microsoft" / "Protect" / "S-1-5-18" / "User"
    system_hive = windows_root / "System32" / "config" / "SYSTEM"
    security_hive = windows_root / "System32" / "config" / "SECURITY"
    software_hive = windows_root / "System32" / "config" / "SOFTWARE"
    protectors = scan_ngc(ngc_dir)
    cryptokeys = []
    if cryptokeys_dir.is_dir():
        for path in sorted(cryptokeys_dir.iterdir()):
            if path.is_file():
                cryptokeys.append(parse_cryptokey_file(path))
    key_by_guid = {str(key.get("description", "")).upper(): key for key in cryptokeys if key.get("description")}
    for protector in protectors:
        key_guid = str(protector.get("key_guid") or "").upper()
        cryptokey = key_by_guid.get(key_guid) or key_by_guid.get(key_guid.strip("{}")) or {}
        prerequisites = {
            "cryptokeys_dir": cryptokeys_dir.is_dir(),
            "matching_cryptokey": bool(cryptokey),
            "system_masterkey_dir": masterkey_dir.is_dir(),
            "system_hive": system_hive.is_file(),
            "security_hive": security_hive.is_file(),
            "software_hive": software_hive.is_file(),
        }
        crackable = protector.get("protection_class") == "software-protected" and all(prerequisites.values())
        rows.append({
            "kind": "windows_hello_pin_protector",
            "severity": "high" if crackable else "medium",
            "timestamp": protector.get("timestamp", ""),
            **protector,
            "matched_cryptokey": {key: value for key, value in cryptokey.items() if key not in {"error"}},
            "prerequisites": prerequisites,
            "software_crackable_candidate": crackable,
            "answer_candidate": key_guid or protector.get("sid", ""),
            "manual_next_step": "Software-protected NGC keys with SYSTEM/SECURITY/system DPAPI material may yield a hashcat mode-28100 line. TPM/platform-protected keys cannot be cracked by this offline method. Review the controlled hash file rather than copying it into reports; crack only in an authorized offline environment.",
        })
    extraction = {"attempted": False, "hashcat_rows": [], "error": "no software-protected complete candidate"}
    if any(row.get("software_crackable_candidate") for row in rows):
        extraction = run_winhello_extractor(windows_root, output_dir)
    for item in extraction.get("hashcat_rows", []):
        rows.append({
            "kind": "windows_hello_pin_hashcat_material",
            "severity": "high",
            "windows_root": str(windows_root),
            **item,
            "controlled_hashcat_path": extraction.get("hashcat_path", ""),
            "extractor_stdout_path": extraction.get("stdout_path", ""),
            "answer_candidate": extraction.get("hashcat_path", ""),
            "manual_next_step": "Controlled chmod-600 file contains the full $WINHELLO$ hashcat line, including sensitive key material. Do not paste it into reports or tickets. Crack offline with hashcat mode 28100 using an authorized mask/dictionary, for example: hashcat -m 28100 winhello_hashcat_mode28100.txt -a 3 ?d?d?d?d?d?d",
        })
    rows_path = output_dir / "windows_hello_pin.jsonl"
    with rows_path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
    handoff = output_dir / "windows_hello_pin_analyst_handoff.md"
    lines = [
        "# Windows Hello PIN analyst handoff",
        "",
        f"- JSONL rows: `{rows_path}`",
        f"- Windows root: `{windows_root}`",
        f"- NGC PIN protectors: `{len(protectors)}`; crypto keys: `{len(cryptokeys)}`; extractor attempted: `{extraction.get('attempted')}`; hashcat lines: `{len(extraction.get('hashcat_rows', []))}`",
        "",
        "Rows inventory NGC GUID/SID/provider/key GUID, .dat metadata hashes, matching CryptoKeys entries and prerequisite presence. Full hashcat lines are intentionally withheld from JSON because they embed sensitive DPAPI key material; use only the controlled chmod-600 file referenced in rows.",
        "",
        "## Protectors",
    ]
    for row in rows:
        if row.get("kind") == "windows_hello_pin_protector":
            lines.append(f"- SID `{row.get('sid')}` provider `{row.get('provider')}` key GUID `{row.get('key_guid')}` class `{row.get('protection_class')}` software candidate `{row.get('software_crackable_candidate')}`")
    if extraction.get("hashcat_path"):
        lines.extend(["", f"Controlled hashcat file: `{extraction.get('hashcat_path')}` (mode 600). Example offline command: `hashcat -m 28100 <controlled-file> -a 3 ?d?d?d?d?d?d`."])
    if extraction.get("error"):
        lines.extend(["", f"Extractor note/error: `{extraction.get('error')}`"])
    handoff.write_text("\n".join(lines) + "\n", encoding="utf-8")
    summary.update({"rows": len(rows), "pin_protectors": len(protectors), "cryptokeys": len(cryptokeys), "hashcat_rows": len(extraction.get("hashcat_rows", [])), "hashcat_path": extraction.get("hashcat_path", ""), "rows_path": str(rows_path), "handoff_md": str(handoff), "extractor_error": extraction.get("error", "")})
    return rows, summary
