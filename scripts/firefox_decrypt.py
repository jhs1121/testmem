#!/usr/bin/env python3
"""Decrypt Firefox/NSS logins.json credentials using key4.db.

Password input is read from stdin when piped; empty master password is tried
when stdin is empty. Plaintext is printed only to the invoking analyst's stdout
or an explicitly chosen JSON output file.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

try:
    from macdfir_sidecar.firefox_nss import decrypt_profile
except ModuleNotFoundError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sidecar"))
    from macdfir_sidecar.firefox_nss import decrypt_profile


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("profile", type=Path)
    parser.add_argument("--output-json", type=Path, help="optional controlled plaintext JSON output path")
    parser.add_argument("--redacted", action="store_true", help="omit plaintext username/password values from output")
    args = parser.parse_args()
    master_password = sys.stdin.buffer.read().rstrip(b"\r\n") if not sys.stdin.isatty() else b""
    result = decrypt_profile(args.profile.expanduser().resolve(), master_password)
    if args.redacted:
        for row in result["credentials"]:
            row["username_redacted"] = bool(row.pop("username", ""))
            row.pop("password", None)
    text = json.dumps(result, ensure_ascii=False, indent=2)
    if args.output_json:
        args.output_json.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
