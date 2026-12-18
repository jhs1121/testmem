#!/usr/bin/env python3
"""Manual DPAPI handoff decryptor.

Use when MacDFIR preserves DPAPI masterkey/blob metadata but the analyst has
recovered the account password or NTLM hash. Passwords are read from stdin or
prompted interactively by default; never store the resulting 64-byte master key
in case artifacts unless the investigation requires it.
"""
from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import re
import sys
from pathlib import Path

SID_RE = re.compile(r"S-1-5-21-[0-9-]+|S-1-12-1-[0-9-]+")
MASTERKEY_FIXED_HEADER = 128


def load_impacket():
    try:
        from impacket.dpapi import DPAPI_BLOB, MasterKey, MasterKeyFile, deriveKeysFromUser, deriveKeysFromUserkey  # type: ignore
        return DPAPI_BLOB, MasterKey, MasterKeyFile, deriveKeysFromUser, deriveKeysFromUserkey
    except ImportError as exc:
        raise SystemExit("impacket is required; run with the windows-artifacts tool Python") from exc


def infer_sid(path: Path, supplied: str = "") -> str:
    if supplied:
        return supplied
    match = SID_RE.search(str(path))
    return match.group(0) if match else ""


def read_secret(args) -> str:
    if args.password is not None:
        return args.password
    if args.password_stdin:
        return sys.stdin.readline().rstrip("\r\n")
    return getpass.getpass("Windows account password: ")


def masterkey_candidates(path: Path):
    _blob, master_key_cls, mkf_cls, _derive_user, _derive_hash = load_impacket()
    data = path.read_bytes()
    mkf = mkf_cls(data)
    offset = MASTERKEY_FIXED_HEADER
    for label, size in (("master", int(mkf["MasterKeyLen"])), ("backup", int(mkf["BackupKeyLen"]))):
        if size <= 0 or offset + size > len(data):
            break
        yield label, master_key_cls(data[offset:offset + size])
        offset += size


def decrypt_masterkey(path: Path, password: str = "", sid: str = "", ntlm_hash: str = "") -> dict:
    _blob, _mk, _mkf, derive_user, derive_hash = load_impacket()
    sid = infer_sid(path, sid)
    if not sid:
        raise SystemExit("SID could not be inferred from the Protect/<SID>/<GUID> path; pass --sid")
    if ntlm_hash:
        try:
            keys = derive_hash(sid, bytes.fromhex(ntlm_hash))
        except ValueError as exc:
            raise SystemExit("--ntlm-hash must be hex bytes (normally 32 hex chars)") from exc
    else:
        keys = derive_user(sid, password)
    errors = []
    for key_index, prekey in enumerate(keys):
        for label, master_key in masterkey_candidates(path):
            try:
                plaintext = master_key.decrypt(prekey)
            except Exception as exc:
                errors.append(str(exc)[:200])
                continue
            if plaintext and len(plaintext) == 64:
                return {"sid": sid, "segment": label, "key_variant": key_index, "master_key_hex": plaintext.hex(), "master_key_sha256": hashlib.sha256(plaintext).hexdigest()}
    raise SystemExit("No supplied password/hash decrypted a masterkey segment. Try the account password, NTLM hash, or CredHist/domain key flow.")


def decode_blob(data: bytes):
    blob_cls = load_impacket()[0]
    if data.startswith(b"DPAPI"):
        data = data[5:]
    blob = blob_cls(data)
    blob.rawData = data
    return blob


def decrypt_blob(path: Path, master_key_hex: str, entropy_hex: str = "") -> dict:
    key = bytes.fromhex(master_key_hex)
    if len(key) != 64:
        raise SystemExit("--key must be the decrypted 64-byte DPAPI master key as 128 hex chars")
    data = path.read_bytes()
    blob = decode_blob(data)
    entropy = bytes.fromhex(entropy_hex) if entropy_hex else None
    plaintext = blob.decrypt(key, entropy=entropy)
    if plaintext is None:
        raise SystemExit("DPAPI blob HMAC/signature check failed: key/entropy does not match")
    return {"plaintext_hex": plaintext.hex(), "plaintext_sha256": hashlib.sha256(plaintext).hexdigest(), "plaintext_bytes": len(plaintext), "plaintext_utf8": plaintext.decode("utf-8", "replace")}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--masterkey", help="DPAPI Protect/<SID>/<GUID> masterkey file")
    parser.add_argument("--sid", help="User SID; inferred from the masterkey path when possible")
    parser.add_argument("--password", help="Windows account password (prefer --password-stdin)")
    parser.add_argument("--password-stdin", action="store_true", help="Read one password line from stdin")
    parser.add_argument("--ntlm-hash", help="NT hash bytes as hex")
    parser.add_argument("--blob", help="DPAPI blob to decrypt after --key is supplied")
    parser.add_argument("--key", help="Decrypted 64-byte master key as hex")
    parser.add_argument("--entropy", help="Optional blob entropy as hex")
    args = parser.parse_args()
    result = {}
    if args.masterkey:
        result["masterkey"] = decrypt_masterkey(Path(args.masterkey), password=read_secret(args), sid=args.sid, ntlm_hash=args.ntlm_hash or "")
    if args.blob:
        if args.key:
            key = args.key
        elif "masterkey" in result:
            key = result["masterkey"]["master_key_hex"]
        else:
            raise SystemExit("--blob requires --key or --masterkey")
        result["blob"] = decrypt_blob(Path(args.blob), key, args.entropy or "")
    if not result:
        parser.print_help()
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
