from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import shutil
import struct
import urllib.parse
from pathlib import Path
from typing import Any

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
except ImportError:  # pragma: no cover - dependency exists in analysis toolchains
    Cipher = algorithms = modes = None

ENCOBJ_MAGIC = 0x8943DD9E
VMSN_MAGICS = {0xBED2BED2, 0xBED2BED0, 0xBAD1BAD1, 0xBED3BED3}
AES_BLOCK = 16
HASH_SIZE = 20

# Adapted from the public reverse-engineering notes/code in NameNotMine/vmem-decrypt
# (MIT). VMware's XTS-AES-256 label is misleading: the first 32 bytes are used as
# an AES-256-CBC key in the key chain and per-page encobj encryption.
_KEYSAFE_RE = (
    r".+phrase/([A-Za-z0-9+/=]+)"
    r"/pass2key=([A-Z0-9-]+)"
    r":cipher=([A-Z0-9-]+)"
    r":rounds=([0-9]+)"
    r":salt=([A-Za-z0-9+/%]+)"
    r",([A-Z0-9-]+)"
    r",([A-Za-z0-9+/=]+)\)"
)
_DICT_RE = r"type=([a-z]+):cipher=([A-Z0-9-]+):key=([A-Za-z0-9+/%]+)"
_DATA_RE = r'.*"([A-Za-z0-9+/=]+)"'


def aes_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    if Cipher is None:
        raise RuntimeError("cryptography dependency unavailable")
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    return decryptor.update(data) + decryptor.finalize()


def aes_cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    if Cipher is None:
        raise RuntimeError("cryptography dependency unavailable")
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return encryptor.update(data) + encryptor.finalize()


def key_size_for_cipher(cipher_name: str) -> int:
    return 64 if cipher_name == "XTS-AES-256" else 32


def parse_vmx_keysafe(vmx_path: Path) -> dict[str, Any]:
    keysafe = ""
    encryption_data = ""
    display_name = ""
    try:
        lines = vmx_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return {"status": "unreadable"}
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("encryption.keySafe"):
            keysafe = stripped
        elif stripped.startswith("encryption.data"):
            encryption_data = stripped
        elif stripped.startswith("displayName"):
            display_name = stripped.split("=", 1)[-1].strip().strip('"')
    if not keysafe:
        return {"status": "not-encrypted", "display_name": display_name}
    match = re.match(_KEYSAFE_RE, urllib.parse.unquote(keysafe))
    if not match:
        return {"status": "unsupported-keysafe-format", "display_name": display_name}
    _id, pass2key, cipher_name, rounds, salt_q, hmac_alg, dict_b64 = match.groups()
    try:
        salt = base64.b64decode(urllib.parse.unquote(salt_q))
        dictionary = base64.b64decode(dict_b64)
    except Exception:
        return {"status": "invalid-keysafe-encoding", "display_name": display_name}
    return {
        "status": "encrypted",
        "display_name": display_name,
        "pass2key": pass2key,
        "cipher": cipher_name,
        "rounds": int(rounds),
        "salt_hex": salt.hex(),
        "dictionary_hex": dictionary.hex(),
        "hashcat_27400": f"$vmx$0${int(rounds)}${salt.hex()}${dictionary.hex()[:64]}",
        "john_vmx": f"$vmx$1$0$0${int(rounds)}${salt.hex()}${dictionary.hex()}",
        "encryption_data_present": bool(encryption_data),
        "encryption_data_line": encryption_data,
    }


def unwrap_dictionary(blob: bytes, derived_key: bytes, label: str) -> bytes:
    if len(blob) <= AES_BLOCK + HASH_SIZE:
        raise ValueError(label + ": dictionary blob too short")
    iv = blob[:AES_BLOCK]
    decrypted = aes_cbc_decrypt(derived_key[:32], iv, blob[AES_BLOCK:-HASH_SIZE])
    padding = decrypted[-1]
    if not 1 <= padding <= 16:
        raise ValueError(label + ": bad PKCS#7 padding (wrong password?)")
    plaintext = decrypted[:-padding]
    expected = hmac.new(derived_key, plaintext, hashlib.sha1).digest()
    if expected != blob[-HASH_SIZE:]:
        raise ValueError(label + ": HMAC mismatch (wrong password?)")
    return plaintext


def recover_vmware_keys(vmx_path: Path, password: str) -> tuple[bytes, str, dict[str, Any]]:
    metadata = parse_vmx_keysafe(vmx_path)
    if metadata.get("status") != "encrypted":
        raise ValueError("VMX encryption metadata not present or unsupported: " + str(metadata.get("status")))
    if metadata["pass2key"] != "PBKDF2-HMAC-SHA-1":
        raise ValueError("unsupported VMware KDF: " + str(metadata["pass2key"]))
    keysafe_line = ""
    encryption_data = metadata.get("encryption_data_line", "")
    for line in vmx_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.strip().startswith("encryption.keySafe"):
            keysafe_line = line.strip()
            break
    match = re.match(_KEYSAFE_RE, urllib.parse.unquote(keysafe_line))
    if not match:
        raise ValueError("unsupported encryption.keySafe format")
    _id, _pass2key, cipher_name, rounds, salt_q, _hmac_alg, dict_b64 = match.groups()
    salt = base64.b64decode(urllib.parse.unquote(salt_q))
    key_size = key_size_for_cipher(cipher_name)
    kek = hashlib.pbkdf2_hmac("sha1", password.encode("utf-8"), salt, int(rounds), key_size)
    dictionary_plain = unwrap_dictionary(base64.b64decode(dict_b64), kek, "keySafe")
    dictionary_match = re.match(_DICT_RE, dictionary_plain.decode("ascii", "replace"))
    if not dictionary_match:
        raise ValueError("unexpected keySafe dictionary plaintext")
    config_key = base64.b64decode(urllib.parse.unquote(dictionary_match.group(3)))
    data_match = re.match(_DATA_RE, urllib.parse.unquote(encryption_data))
    if not data_match:
        raise ValueError("unsupported encryption.data format")
    config_blob = base64.b64decode(data_match.group(1))
    config = aes_cbc_decrypt(config_key[:32], config_blob[:AES_BLOCK], config_blob[AES_BLOCK:-HASH_SIZE])
    padding = config[-1]
    if 1 <= padding <= 16:
        config = config[:-padding]
    config_text = config.decode("utf-8", "replace")
    key_match = re.search(r'dataFileKey\s*=\s*"[^"]*key=([A-Za-z0-9+/%]+)"', config_text)
    if not key_match:
        raise ValueError("dataFileKey not present in decrypted VMX config")
    data_key = base64.b64decode(urllib.parse.unquote(key_match.group(1)))
    return data_key, config_text, metadata


def inspect_encobj(path: Path, page_size: int = 4096) -> dict[str, Any]:
    try:
        with path.open("rb") as handle:
            header = handle.read(page_size)
    except OSError as exc:
        return {"status": "unreadable", "error": str(exc)}
    if len(header) < 32:
        return {"status": "too-small"}
    magic, version, data_per_page, iv_size, mac_size = struct.unpack_from("<IIIII", header, 0)
    logical_size = struct.unpack_from("<Q", header, 24)[0]
    size = path.stat().st_size
    return {
        "magic": magic,
        "magic_hex": f"0x{magic:08x}",
        "is_encobj": magic == ENCOBJ_MAGIC,
        "is_vmware_snapshot": magic in VMSN_MAGICS,
        "version": version,
        "version_meaning": {1: "vmsn/vmss-checkpoint", 2: "vmem-compressed-checkpoint"}.get(version, "unknown"),
        "data_per_page": data_per_page,
        "iv_size": iv_size,
        "mac_size": mac_size,
        "logical_size": logical_size,
        "file_size": size,
        "encrypted_pages": max(0, (size - page_size) // page_size) if magic == ENCOBJ_MAGIC else 0,
    }


def decrypt_encobj_file(input_path: Path, output_path: Path, data_file_key: bytes, header_size: int = 4096, page_size: int = 4096) -> dict[str, Any]:
    metadata = inspect_encobj(input_path, page_size)
    if not metadata.get("is_encobj"):
        raise ValueError("not a VMware encobj encrypted data file")
    aes_key = data_file_key[:32]
    if len(aes_key) < 32:
        raise ValueError("dataFileKey must contain at least 32 bytes")
    data_per_page = int(metadata.get("data_per_page") or 4064)
    iv_size = int(metadata.get("iv_size") or 16)
    logical_size = int(metadata.get("logical_size") or 0)
    if data_per_page + iv_size > page_size:
        raise ValueError("unsupported encobj page layout")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    written = 0
    pages = 0
    with input_path.open("rb") as source, output_path.open("wb") as output:
        source.seek(header_size)
        while True:
            page = source.read(page_size)
            if len(page) < page_size:
                break
            iv = page[data_per_page:data_per_page + iv_size]
            plaintext = aes_cbc_decrypt(aes_key, iv, page[:data_per_page])
            if logical_size and written + len(plaintext) > logical_size:
                plaintext = plaintext[:logical_size - written]
            output.write(plaintext)
            written += len(plaintext)
            pages += 1
            if logical_size and written >= logical_size:
                break
    digest = hashlib.sha256()
    with output_path.open("rb") as handle:
        while chunk := handle.read(1 << 20):
            digest.update(chunk)
    return {"output_path": str(output_path), "bytes_written": written, "pages_decrypted": pages, "sha256": digest.hexdigest(), "input_metadata": metadata}


def decompress_block(data: bytes | Any, cp: int, out: bytearray, out_size: int) -> int:
    end = len(out) + out_size
    first = data[cp]
    cp += 1
    if first >> 5 > 1:
        raise ValueError(f"bad first control byte 0x{first:02x}")
    count = (first & 0x1F) + 1
    out += data[cp:cp + count]
    cp += count
    while len(out) < end:
        control = data[cp]
        cp += 1
        if control <= 0x1F:
            count = control + 1
            out += data[cp:cp + count]
            cp += count
            continue
        length_field = control >> 5
        if length_field == 7:
            acc = 6
            while True:
                byte = data[cp]
                cp += 1
                acc += byte
                if byte != 0xFF:
                    break
            length = 3 + acc
        else:
            length = length_field + 2
        dlo = data[cp]
        cp += 1
        if (control & 0x1F) == 0x1F and dlo == 0xFF:
            distance = 0x2000 + ((data[cp] << 8) | data[cp + 1])
            cp += 2
        else:
            distance = (((control & 0x1F) << 8) | dlo) + 1
        pos = len(out)
        source = pos - distance
        if source < 0:
            zeros = min(-source, length)
            out += b"\x00" * zeros
            length -= zeros
            source = len(out) - distance
        if length:
            if distance >= length:
                out += out[source:source + length]
            else:
                chunk = out[source:source + distance]
                out += (chunk * (length // distance + 1))[:length]
    del out[end:]
    return cp


def decompress_block_stream(data: bytes, cp: int, output: Any, out_size: int) -> int:
    # Streaming variant used for multi-GiB checkpoints. The checkpoint codec's
    # backward window is implicitly zero-filled before the start of memory.
    target_end = output.tell() + out_size
    first = data[cp]
    cp += 1
    if first >> 5 > 1:
        raise ValueError(f"bad first control byte 0x{first:02x}")
    count = (first & 0x1F) + 1
    output.write(data[cp:cp + count])
    cp += count
    while output.tell() < target_end:
        control = data[cp]
        cp += 1
        if control <= 0x1F:
            count = control + 1
            output.write(data[cp:cp + count])
            cp += count
            continue
        length_field = control >> 5
        if length_field == 7:
            acc = 6
            while True:
                byte = data[cp]
                cp += 1
                acc += byte
                if byte != 0xFF:
                    break
            length = 3 + acc
        else:
            length = length_field + 2
        dlo = data[cp]
        cp += 1
        if (control & 0x1F) == 0x1F and dlo == 0xFF:
            distance = 0x2000 + ((data[cp] << 8) | data[cp + 1])
            cp += 2
        else:
            distance = (((control & 0x1F) << 8) | dlo) + 1
        length = min(length, target_end - output.tell())
        pos = output.tell()
        source = pos - distance
        if source < 0:
            zeros = min(-source, length)
            output.write(b"\x00" * zeros)
            length -= zeros
            source = output.tell() - distance
        remaining = length
        while remaining > 0:
            output.seek(source)
            chunk = output.read(min(remaining, max(1, min(distance, 1 << 20))))
            if not chunk:
                chunk = b"\x00" * min(remaining, max(1, min(distance, 1 << 20)))
            output.seek(0, os.SEEK_END)
            output.write(chunk[:remaining])
            remaining -= len(chunk[:remaining])
            source += len(chunk)
        output.seek(target_end if output.tell() > target_end else output.tell())
    if output.tell() != target_end:
        raise ValueError("decompressed block length mismatch")
    return cp


def flatten_decrypted_vmem(input_path: Path, output_path: Path) -> dict[str, Any]:
    # Streaming adaptation of the public vmem-decrypt checkpoint LZ decoder.
    data = input_path.read_bytes()
    if len(data) >= 4 and struct.unpack_from("<I", data, 0)[0] in VMSN_MAGICS:
        raise ValueError("input is a VMware snapshot metadata file, not compressed memory")
    if len(data) >= 16:
        usize, reserved0, csize, reserved1 = struct.unpack_from("<IIII", data, 0)
        if reserved0 or reserved1 or not (0 < usize <= 0x400000) or not (0 < csize <= usize):
            raise ValueError("first VMware compressed-memory block header is invalid")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256()
    cp = 0
    blocks = 0
    with output_path.open("w+b", buffering=1 << 20) as output:
        while cp + 16 <= len(data):
            usize, _reserved0, csize, _reserved1 = struct.unpack_from("<IIII", data, cp)
            cp += 16
            if usize == 0 or cp + csize > len(data):
                break
            if csize == usize:
                output.write(data[cp:cp + csize])
            else:
                consumed = decompress_block_stream(data, cp, output, usize)
                if consumed != cp + csize:
                    raise ValueError(f"block {blocks}: consumed {consumed - cp:#x} != compressed size {csize:#x}")
            cp += csize
            blocks += 1
        total = output.tell()
    if blocks == 0 or total == 0:
        raise ValueError("no VMware compressed-memory blocks decoded")
    # Hash after writing rather than while decompressing because overlapping
    # back-references are read through the same random-access file.
    with output_path.open("rb") as handle:
        while chunk := handle.read(1 << 20):
            digest.update(chunk)
    return {"output_path": str(output_path), "bytes_written": total, "blocks": blocks, "sha256": digest.hexdigest()}


def password_candidates_from_env() -> list[str]:
    values: list[str] = []
    for env_name in ("MACDFIR_VMWARE_PASSWORDS", "MACDFIR_NETWORK_PASSWORD_CANDIDATES"):
        for value in os.environ.get(env_name, "").splitlines():
            value = value.strip()
            if value and value not in values:
                values.append(value)
    for value in ("password", "123456", "vmware", "test", "admin", "ubuntu"):
        if value not in values:
            values.append(value)
    return values


def write_rows(rows: list[dict[str, Any]], output_dir: Path, filename: str = "vmware_forensics.jsonl") -> Path:
    path = output_dir / filename
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
    return path


def fingerprint_secret(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def write_controlled_key(path: Path, key: bytes) -> str:
    path.write_text(key.hex() + "\n", encoding="ascii")
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return str(path)


def try_vmx_passwords(vmx_path: Path, candidates: list[str]) -> tuple[bytes | None, str, dict[str, Any], int]:
    attempts = 0
    for password in candidates:
        if not password:
            continue
        attempts += 1
        try:
            key, config_text, metadata = recover_vmware_keys(vmx_path, password)
            return key, config_text, metadata, attempts
        except Exception:
            continue
    return None, "", parse_vmx_keysafe(vmx_path), attempts


def find_sibling_vmx(path: Path) -> Path | None:
    try:
        candidates = sorted(path.parent.glob("*.vmx"))
    except OSError:
        return None
    return candidates[0] if candidates else None


def analyze_vmware_path(path: Path, output_dir: Path, extra_passwords: list[str] | None = None) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, Any]] = []
    suffix = path.suffix.lower()
    passwords = []
    for value in (extra_passwords or []) + password_candidates_from_env():
        if value and value not in passwords:
            passwords.append(value)

    if suffix == ".vmx" or path.name.lower().endswith(".vmx"):
        metadata = parse_vmx_keysafe(path)
        row = {"kind": "vmx_encryption_metadata", **{key: value for key, value in metadata.items() if key != "encryption_data_line"}, "source_file": str(path)}
        if metadata.get("status") == "encrypted":
            row["manual_next_step"] = "VMX contains a PBKDF2 verifier, not the data-file key. Crack hashcat mode 27400/john vmx offline, then use the recovered password only through MACDFIR_VMWARE_PASSWORDS or the controlled key file; never place passwords in command lines or reports."
        rows.append(row)
        key, config_text, _meta, attempts = try_vmx_passwords(path, passwords)
        rows.append({"kind": "vmx_password_recovery", "source_file": str(path), "password_candidates_tried": attempts, "password_recovered": bool(key), "datafile_key_sha256": fingerprint_secret(key) if key else "", "manual_next_step": "HMAC validation proves the correct VM password when recovery succeeds. The password itself is not written to artifacts; inspect controlled key material and encrypted sibling files manually."})
        if key:
            key_path = write_controlled_key(output_dir / "vmware_datafile_key.controlled.hex", key)
            rows.append({"kind": "controlled_datafile_key", "path": key_path, "key_sha256": fingerprint_secret(key), "mode": "0600", "manual_next_step": "Controlled hex dataFileKey for analyst continuation. Protect it as credential-equivalent evidence; use it for encobj decryption or external validation."})
        result = {"status": "completed", "rows": rows, "rows_path": str(write_rows(rows, output_dir))}
        write_vmware_handoff(rows, output_dir)
        return result

    metadata = inspect_encobj(path)
    if metadata.get("is_encobj"):
        rows.append({"kind": "vmware_encobj_container", "source_file": str(path), **metadata, "manual_next_step": "encobj header is plaintext and identifies the encrypted checkpoint layout. Per-page MACs are preserved in the source but this decryptor does not use them as standalone authenticity proof."})
        vmx = find_sibling_vmx(path)
        key = None
        config_text = ""
        key_source = ""
        env_key = os.environ.get("MACDFIR_VMWARE_DATAFILE_KEY", "").strip()
        if env_key:
            try:
                key = bytes.fromhex(env_key.removeprefix("0x"))
                key_source = "environment"
            except ValueError:
                rows.append({"kind": "vmware_key_error", "error": "MACDFIR_VMWARE_DATAFILE_KEY is not valid hex"})
        if key is None and vmx:
            key, config_text, vmx_meta, attempts = try_vmx_passwords(vmx, passwords)
            key_source = "vmx-password-hmac-validation" if key else ""
            rows.append({"kind": "vmx_password_recovery", "source_file": str(vmx), "password_candidates_tried": attempts, "password_recovered": bool(key), "datafile_key_sha256": fingerprint_secret(key) if key else "", "hashcat_27400": vmx_meta.get("hashcat_27400", ""), "manual_next_step": "Correct password recovery is proven by the keySafe HMAC, but the password is never written to output. If no candidate succeeds, crack hashcat mode 27400 offline and rerun with MACDFIR_VMWARE_PASSWORDS."})
        if key is None:
            rows.append({"kind": "vmware_password_required", "severity": "high", "source_file": str(path), "sibling_vmx": str(vmx) if vmx else "", "manual_next_step": "Encrypted VMware memory/snapshot cannot be decrypted without the VM password or dataFileKey. Use the extracted VMX hash for offline cracking or provide MACDFIR_VMWARE_PASSWORDS / MACDFIR_VMWARE_DATAFILE_KEY; do not mistake the encrypted encobj bytes for a memory image."})
        else:
            key_path = write_controlled_key(output_dir / "vmware_datafile_key.controlled.hex", key)
            decrypted = output_dir / (path.stem + ".decrypted" + suffix)
            decrypt_result = decrypt_encobj_file(path, decrypted, key)
            decrypted_kind = "vmware_encobj_decrypted"
            rows.append({"kind": decrypted_kind, "severity": "high", "source_file": str(path), "output": decrypt_result, "key_source": key_source, "datafile_key_sha256": fingerprint_secret(key), "controlled_key_path": key_path, "manual_next_step": "encobj pages were AES-256-CBC decrypted using HMAC-validated key material. For .vmem this output is still VMware's compressed checkpoint stream, not yet a flat physical memory image."})
            if suffix == ".vmem" or metadata.get("version") == 2:
                flat = output_dir / (path.stem + ".flat.vmem")
                try:
                    flatten_result = flatten_decrypted_vmem(decrypted, flat)
                    rows.append({"kind": "vmware_memory_flattened", "severity": "critical", "source_file": str(decrypted), "output": flatten_result, "manual_next_step": "Compressed checkpoint blocks were expanded into concatenated physical memory regions. Keep the matching decrypted .vmsn beside this .vmem with the same basename because Volatility's VMware layer needs its memory-region map; file offsets are not necessarily physical addresses across the 3-4GiB MMIO hole."})
                    for snapshot_suffix in (".vmsn", ".vmss"):
                        sibling = path.with_suffix(snapshot_suffix)
                        if sibling.exists() and inspect_encobj(sibling).get("is_encobj"):
                            paired = output_dir / (path.stem + ".flat" + snapshot_suffix)
                            snap_result = decrypt_encobj_file(sibling, paired, key)
                            rows.append({"kind": "vmware_paired_snapshot_decrypted", "source_file": str(sibling), "output": snap_result, "paired_memory": str(flat), "manual_next_step": "This snapshot file was intentionally renamed to pair with the flattened .vmem basename so Volatility can use the VMware memory-region map."})
                            break
                except Exception as exc:
                    rows.append({"kind": "vmware_memory_flatten_failed", "severity": "medium", "source_file": str(decrypted), "error": str(exc)[:500], "manual_next_step": "The decrypted encobj was produced, but compressed checkpoint expansion failed. Inspect the first block header/codec version manually; do not treat partial output as a memory image."})
        rows_path = write_rows(rows, output_dir)
        write_vmware_handoff(rows, output_dir)
        return {"status": "completed", "rows": rows, "rows_path": str(rows_path)}

    if metadata.get("is_vmware_snapshot"):
        rows.append({"kind": "vmware_snapshot_plaintext", "source_file": str(path), **metadata, "manual_next_step": "VMware snapshot magic is present. This is native checkpoint metadata, not a flat memory image; pair it with the matching flat .vmem for memory-region-aware analysis."})
    elif suffix == ".vmem":
        try:
            flat = output_dir / (path.stem + ".flat.vmem")
            flatten_result = flatten_decrypted_vmem(path, flat)
            rows.append({"kind": "vmware_memory_flattened", "severity": "high", "source_file": str(path), "output": flatten_result, "manual_next_step": "Input already appeared to be decrypted compressed VMware memory and was flattened. Pair with same-basename decrypted .vmsn before memory analysis."})
        except Exception as exc:
            rows.append({"kind": "vmware_memory_unrecognized", "source_file": str(path), "error": str(exc)[:500], "manual_next_step": "The .vmem is neither encobj nor a recognized compressed checkpoint stream. It may already be flat memory or an unsupported VMware version; validate with independent magic/symbol evidence before analysis."})
    else:
        rows.append({"kind": "vmware_file_unrecognized", "source_file": str(path), "manual_next_step": "No VMware encobj/snapshot structure recognized."})
    rows_path = write_rows(rows, output_dir)
    write_vmware_handoff(rows, output_dir)
    return {"status": "completed", "rows": rows, "rows_path": str(rows_path)}


def write_vmware_handoff(rows: list[dict[str, Any]], output_dir: Path) -> Path:
    lines = ["# VMware Snapshot/Memory Analyst Handoff", ""]
    for row in rows:
        lines.append(f"## {row.get('kind')}")
        for key in ("source_file", "output", "controlled_key_path", "hashcat_27400", "datafile_key_sha256", "error"):
            if row.get(key):
                lines.append(f"- {key}: `{row[key]}`")
        if row.get("manual_next_step"):
            lines.append(f"- next: {row['manual_next_step']}")
        lines.append("")
    lines.extend([
        "## Validation boundaries",
        "- Correct VM password recovery is proven by VMware keySafe HMAC validation; passwords are not written to artifacts.",
        "- encobj decryption is not journal/filesystem reconstruction and per-page MACs are not standalone authenticity proof.",
        "- A flattened .vmem still needs the same-basename decrypted .vmsn for correct physical-region mapping in Volatility.",
    ])
    path = output_dir / "vmware_analyst_handoff.md"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def run_vmware_scan(case_path: str, evidence_id: int, passwords: list[str] | None = None) -> dict[str, Any]:
    from .archive_extract import artifact_password_candidates
    from .db import audit, connect, get_case_id, utc_now
    from .evidence import get_evidence
    from .jobs import create_job, update_job

    evidence = get_evidence(case_path, evidence_id)
    target = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "vmware:scan", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    update_job(conn, job_id, status="running", progress=25, message="解析 VMware VMX/encobj 并尝试受控解密")
    try:
        candidates = []
        for value in (passwords or []) + artifact_password_candidates(case_path, limit=80):
            if isinstance(value, str) and 1 <= len(value) <= 200 and value not in candidates:
                candidates.append(value)
        result = analyze_vmware_path(target, output_dir, extra_passwords=candidates)
        rows = result["rows"]
        rows_path = Path(result["rows_path"])
        summary = {
            "rows": len(rows),
            "encobj": sum(1 for row in rows if row.get("kind") == "vmware_encobj_container"),
            "decrypted": sum(1 for row in rows if row.get("kind") == "vmware_encobj_decrypted"),
            "flattened": sum(1 for row in rows if row.get("kind") == "vmware_memory_flattened"),
            "password_required": sum(1 for row in rows if row.get("kind") == "vmware_password_required"),
            "password_recovered": sum(1 for row in rows if row.get("kind") == "vmx_password_recovery" and row.get("password_recovered")),
        }
        cur = conn.execute(
            """
            INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (case_id, evidence_id, job_id, "vmware_forensics", "vmware-forensics", "VMware Snapshot/Memory Forensics", len(rows), str(rows_path), utc_now(), json.dumps(summary, ensure_ascii=False)),
        )
        conn.commit()
        child_evidence_id = None
        flattened_row = next((row for row in rows if row.get("kind") == "vmware_memory_flattened"), None)
        paired_snapshot = next((row for row in rows if row.get("kind") == "vmware_paired_snapshot_decrypted"), None)
        if flattened_row and paired_snapshot:
            try:
                from .evidence import import_evidence
                flat_path = ((flattened_row.get("output") or {}).get("output_path") or "")
                if flat_path and Path(flat_path).is_file():
                    child = import_evidence(case_path, flat_path, label=target.name + " · VMware flattened memory")
                    child_evidence_id = int(child["id"])
            except Exception:
                child_evidence_id = None
        final = {"artifact_id": int(cur.lastrowid), "row_count": len(rows), "output_dir": str(output_dir), "handoff_path": str(output_dir / "vmware_analyst_handoff.md"), "child_memory_evidence_id": child_evidence_id, **summary}
        update_job(conn, job_id, status="completed", progress=100, message=f"完成，{len(rows)} 行", result=final)
        audit(conn, "vmware.scan", {"job_id": job_id, "rows": len(rows), "decrypted": summary["decrypted"]})
        return {"job_id": job_id, "status": "completed", **final}
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="VMware 分析失败", error=str(exc)[-4000:])
        return {"job_id": job_id, "status": "failed", "error": str(exc)[-4000:]}
