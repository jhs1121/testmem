"""OpenPGP/GPG encrypted-file analysis and controlled decryption handoff."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

PGP_EXTENSIONS = {".gpg", ".pgp", ".asc"}


def read_head(path: Path, size: int = 4096) -> bytes:
    try:
        with path.open("rb") as handle:
            return handle.read(size)
    except OSError:
        return b""


def looks_like_pgp_encrypted(path: Path) -> bool:
    head = read_head(path)
    lowered_name = path.name.lower()
    if b"-----BEGIN PGP MESSAGE-----" in head:
        return True
    if lowered_name.endswith((".gpg", ".pgp")) and head:
        return bool(head[0] & 0x80)
    return False


def looks_like_pgp_private_key(path: Path) -> bool:
    head = read_head(path, 8192)
    if b"-----BEGIN PGP PRIVATE KEY BLOCK-----" in head:
        return True
    return path.suffix.lower() in {".key", ".asc", ".sec", ".secret"} and b"-----BEGIN PGP PUBLIC KEY BLOCK-----" not in head and len(head) > 32 and bool(head[0] & 0x80)


def key_id_lines(text: str) -> list[str]:
    rows = []
    for line in text.splitlines():
        if re.search(r"keyid|key[ ,]+id|public key is|using (?:RSA|ELG|DSA|ECDH|EDDSA) key", line, re.I):
            rows.append(line.strip()[:500])
    return rows[:50]


def run_gpg(args: list[str], home: Path, input_text: str = "", timeout: int = 60) -> subprocess.CompletedProcess[str]:
    command = ["gpg", "--batch", "--yes", "--homedir", str(home), *args]
    return subprocess.run(command, input=input_text, text=True, capture_output=True, timeout=timeout)


def discover_private_key_candidates(source: Path, output_dir: Path, limit: int = 30) -> list[Path]:
    candidates: list[Path] = []
    roots = [source.parent, output_dir]
    for root in roots:
        try:
            for path in sorted(root.iterdir()):
                if path == source or not path.is_file() or path in candidates:
                    continue
                if looks_like_pgp_private_key(path):
                    candidates.append(path)
                if len(candidates) >= limit:
                    return candidates
        except OSError:
            continue
    return candidates


def analyze_pgp_encrypted_file(path: Path, output_dir: Path, passphrase: str = "", key_candidates: list[Path] | None = None, max_plaintext: int = 512 * 1024 * 1024) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, Any]] = []
    gpg = shutil.which("gpg")
    base = {
        "kind": "pgp_encrypted_file",
        "source_path": str(path),
        "source_sha256": hashlib.sha256(path.read_bytes()).hexdigest() if path.stat().st_size < 1024 * 1024 * 1024 else "",
        "source_size": path.stat().st_size,
    }
    if not gpg:
        rows.append({**base, "status": "gpg-unavailable", "severity": "high", "manual_next_step": "Install GnuPG in the analyst toolchain, import the recovered private key into an isolated GNUPGHOME, then decrypt this exact source file. Source hash is preserved in this row."})
    else:
        home = output_dir / "gnupg-controlled"
        home.mkdir(mode=0o700, exist_ok=True)
        os.chmod(home, 0o700)
        metadata = run_gpg(["--pinentry-mode", "loopback", "--list-only", "--verbose", str(path)], home, input_text=passphrase + "\n", timeout=60)
        metadata_text = (metadata.stdout or "") + "\n" + (metadata.stderr or "")
        (output_dir / "pgp_list_only.txt").write_text(metadata_text, encoding="utf-8", errors="replace")
        key_rows = key_id_lines(metadata_text)
        imported = []
        import_errors = []
        for key_path in (key_candidates if key_candidates is not None else discover_private_key_candidates(path, output_dir)):
            proc = run_gpg(["--import", str(key_path)], home, timeout=60)
            if proc.returncode == 0:
                imported.append({"path": str(key_path), "sha256": hashlib.sha256(key_path.read_bytes()).hexdigest(), "stderr_tail": (proc.stderr or "")[-500:]})
            else:
                import_errors.append({"path": str(key_path), "error": (proc.stderr or proc.stdout or "import failed")[-500:]})
        output_path = output_dir / (path.name + ".decrypted.bin")
        decrypt_error = ""
        decrypt_status = "not-attempted"
        if imported or key_candidates == []:
            proc = run_gpg(["--pinentry-mode", "loopback", "--passphrase-fd", "0", "--output", str(output_path), "--decrypt", str(path)], home, input_text=passphrase + "\n", timeout=180)
            decrypt_log = (proc.stdout or "") + "\n" + (proc.stderr or "")
            (output_dir / "pgp_decrypt_log.txt").write_text(decrypt_log, encoding="utf-8", errors="replace")
            if proc.returncode == 0 and output_path.exists() and output_path.stat().st_size > 0:
                decrypt_status = "decrypted"
            else:
                decrypt_status = "decrypt-failed"
                decrypt_error = decrypt_log[-1200:]
        else:
            decrypt_status = "secret-key-unavailable"
            decrypt_error = "no importable PGP private key candidate was found beside the encrypted evidence"
        row = {
            **base,
            "status": decrypt_status,
            "severity": "medium" if decrypt_status == "decrypted" else "high",
            "key_id_evidence": key_rows,
            "private_key_imports": imported,
            "private_key_import_errors": import_errors[:10],
            "list_only_log": str(output_dir / "pgp_list_only.txt"),
            "manual_next_step": "If decryption did not complete, inspect pgp_list_only.txt for recipient key IDs, recover the matching private key/passphrase from the filesystem, memory, chat or password manager, import it into the controlled gnupg-controlled directory, then rerun the exact gpg command recorded in the handoff. Do not infer plaintext from failed decrypt output.",
        }
        if decrypt_status == "decrypted":
            size = output_path.stat().st_size
            if size > max_plaintext:
                output_path.unlink(missing_ok=True)
                row.update({"status": "plaintext-limit-exceeded", "decrypt_error": f"plaintext exceeded {max_plaintext} bytes and was removed"})
            else:
                row.update({
                    "output_path": str(output_path),
                    "output_size": size,
                    "output_sha256": hashlib.sha256(output_path.read_bytes()).hexdigest(),
                    "output_magic_hex": output_path.read_bytes()[:16].hex(),
                    "answer_candidate": str(output_path),
                })
        else:
            row["decrypt_error"] = decrypt_error
        rows.append(row)
    rows_path = output_dir / "pgp_forensics.jsonl"
    with rows_path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    command_example = f"gpg --batch --yes --homedir '{output_dir / 'gnupg-controlled'}' --pinentry-mode loopback --passphrase-fd 0 --output '<output>' --decrypt '{path}'"
    handoff = output_dir / "pgp_analyst_handoff.md"
    handoff.write_text(
        "# OpenPGP analyst handoff\n\n"
        f"- rows: `{rows_path}`\n"
        f"- list-only metadata: `{output_dir / 'pgp_list_only.txt'}`\n"
        f"- controlled GNUPGHOME: `{output_dir / 'gnupg-controlled'}`\n"
        f"- manual decrypt command shape: `{command_example}`\n\n"
        "Private key passphrases are never written to rows. Recipient key IDs, import logs, source/output hashes and decrypted file paths are preserved so an analyst can continue manually.\n",
        encoding="utf-8",
    )
    result = rows[0] if rows else {"status": "not-pgp"}
    result["rows_path"] = str(rows_path)
    result["handoff_path"] = str(handoff)
    return result
