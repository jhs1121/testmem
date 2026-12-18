"""Heartbleed memory-leak reconstruction and TLS_RSA session recovery.

The workflow is intentionally evidence-preserving: heartbeat bodies, stitched PEM
candidates, decrypted TLS records, checkout envelopes, archives, and dangling git
objects are exported so an analyst can continue every step manually.
"""

from __future__ import annotations

import base64
import binascii
import gzip
import hashlib
import hmac
import io
import json
import os
import re
import subprocess
import tarfile
from collections import defaultdict
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from scapy.all import IP, TCP, PcapReader

B64CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
FLAG_RE = re.compile(r"(?i)(?:flagy|flag|ctf|dasctf|nssctf|cyberpeace)\{[^\r\n\t\x00{}]{4,180}\}")


def _assemble_stream(items: list[tuple[int, bytes]]) -> bytes:
    total = sum(len(payload) for _, payload in items)
    if total <= 0 or total > 200 * 1024 * 1024:
        return b""
    buf = bytearray(total)
    base = None
    end = 0
    for seq, payload in sorted(items):
        if base is None:
            base = seq
        off = seq - base
        if off < 0 or off >= len(buf):
            continue
        buf[off : off + len(payload)] = payload
        end = max(end, off + len(payload))
    return bytes(buf[:end])


def _tcp_streams(pcap_path: Path) -> dict[tuple[Any, ...], dict[tuple[Any, ...], bytes]]:
    pieces: dict[tuple[Any, ...], dict[tuple[Any, ...], list[tuple[int, bytes]]]] = defaultdict(lambda: defaultdict(list))
    try:
        with PcapReader(str(pcap_path)) as reader:
            for packet in reader:
                if TCP not in packet or IP not in packet:
                    continue
                payload = bytes(packet[TCP].payload)
                if not payload:
                    continue
                conv = tuple(sorted([(str(packet[IP].src), int(packet[TCP].sport)), (str(packet[IP].dst), int(packet[TCP].dport))]))
                direction = (str(packet[IP].src), int(packet[TCP].sport), str(packet[IP].dst), int(packet[TCP].dport))
                pieces[conv][direction].append((int(packet[TCP].seq), payload))
    except Exception:
        return {}
    return {conv: {direction: _assemble_stream(items) for direction, items in directions.items()} for conv, directions in pieces.items()}


def _tls_records(data: bytes) -> list[tuple[int, bytes, bytes]]:
    rows = []
    pos = 0
    while pos + 5 <= len(data):
        typ = data[pos]
        version = data[pos + 1 : pos + 3]
        length = int.from_bytes(data[pos + 3 : pos + 5], "big")
        if typ not in (20, 21, 22, 23, 24) or length > 20480 or pos + 5 + length > len(data):
            break
        rows.append((typ, version, data[pos + 5 : pos + 5 + length]))
        pos += 5 + length
    return rows


def _handshakes(records: list[tuple[int, bytes, bytes]]) -> list[tuple[int, bytes]]:
    rows = []
    for typ, _version, body in records:
        if typ != 22:
            continue
        pos = 0
        while pos + 4 <= len(body):
            htyp = body[pos]
            length = int.from_bytes(body[pos + 1 : pos + 4], "big")
            if pos + 4 + length > len(body):
                break
            rows.append((htyp, body[pos + 4 : pos + 4 + length]))
            pos += 4 + length
    return rows


def _b64run(text: str) -> str:
    return "".join(ch for ch in text if ch in B64CHARS)


def extract_heartbeats(streams: dict[tuple[Any, ...], dict[tuple[Any, ...], bytes]], output_dir: Path) -> list[dict[str, Any]]:
    hbdir = output_dir / "heartbleed_leaks"
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for conv, directions in streams.items():
        for direction, data in directions.items():
            for rec_index, (typ, _version, body) in enumerate(_tls_records(data)):
                if typ != 24 or len(body) < 64 or body[0] != 2:
                    continue
                declared = int.from_bytes(body[1:3], "big")
                # Heartbleed responses normally advertise a tiny payload but carry
                # a large padding region containing process memory.
                if len(body) < declared + 3 and len(body) < 1024:
                    continue
                digest = hashlib.sha256(body).hexdigest()
                if digest in seen:
                    continue
                seen.add(digest)
                hbdir.mkdir(parents=True, exist_ok=True)
                name = f"heartbeat_{len(rows):03d}_{direction[1]}_{rec_index}.bin"
                path = hbdir / name
                path.write_bytes(body)
                rows.append({"kind": "heartbleed_response", "file": str(path), "sha256": digest, "bytes": len(body), "declared_length": declared, "src": direction[0], "sport": direction[1], "dst": direction[2], "dport": direction[3], "conversation": conv})
    return rows


def _pem_fragments(heartbeat_rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    line_re = re.compile(rb"(?m)^[A-Za-z0-9+/]{40,64}={0,2}$")
    fragments: list[dict[str, Any]] = []
    for hb in heartbeat_rows:
        try:
            data = Path(str(hb.get("file") or "")).read_bytes()
        except OSError:
            continue
        matches = list(line_re.finditer(data))
        groups: list[list[re.Match[bytes]]] = []
        for match in matches:
            if groups and data[groups[-1][-1].end() : match.start()] in (b"\n", b"\r\n"):
                groups[-1].append(match)
            else:
                groups.append([match])
        for group_index, group in enumerate(groups):
            if len(group) < 3:
                continue
            lines = [m.group().decode("ascii") for m in group]
            before = data[max(0, group[0].start() - 180) : group[0].start()].decode("latin1", "ignore")
            after = data[group[-1].end() : group[-1].end() + 300].decode("latin1", "ignore")
            # Terminal leading run: random memory may be concatenated directly to
            # the true base64 suffix, so retain the whole final run for overlap search.
            lead = ""
            lead_matches = re.findall(r"[A-Za-z0-9+/=]{8,220}", before)
            if lead_matches:
                lead = lead_matches[-1]
            tail = ""
            tail_match = re.match(r"\s*([A-Za-z0-9+/=]{8,220})", after)
            if tail_match:
                tail = tail_match.group(1)
            fragments.append({"lines": lines, "leading": lead, "trailing": tail, "source_file": hb.get("file", ""), "group_index": group_index, "src": hb.get("src", ""), "sport": hb.get("sport", "")})
    return fragments


def _modulus_matches(lines: list[str], moduli: set[int]) -> bool:
    if not moduli:
        return False
    try:
        der = base64.b64decode("".join(lines[:8]))
    except binascii.Error:
        return False
    for modulus in moduli:
        raw = modulus.to_bytes((modulus.bit_length() + 7) // 8, "big")
        if raw[:96] in der or raw[:64] in der:
            return True
    return False


def _merge_split_line(trailing: str, leading: str) -> str:
    """Merge a base64 line split across two corrupted memory windows.

    Random hex memory can be directly concatenated with real base64 in both
    windows.  Try overlap/cut combinations; correct overlaps collapse to one
    invariant merged line, so return the modal 64-byte result.
    """
    results: dict[str, int] = {}
    for alen in range(8, min(len(trailing), 90) + 1):
        prefix = trailing[:alen]
        for bstart in range(0, max(0, len(leading) - 8) + 1):
            max_overlap = min(alen, len(leading) - bstart, 64)
            for overlap in range(8, max_overlap + 1):
                if not prefix.endswith(leading[bstart : bstart + overlap]):
                    continue
                merged = prefix + leading[bstart + overlap :]
                if len(merged) in (52, 64) and all(ch in B64CHARS for ch in merged):
                    results[merged] = results.get(merged, 0) + 1
    if not results:
        return ""
    return max(results.items(), key=lambda item: item[1])[0]


def _validate_key(lines: list[str], target_moduli: set[int]) -> tuple[bool, str, Any]:
    if len(lines) < 20 or any(len(line) not in (52, 64) for line in lines):
        return False, "bad-line-count", None
    pem = "-----BEGIN RSA PRIVATE KEY-----\n" + "\n".join(lines) + "\n-----END RSA PRIVATE KEY-----\n"
    try:
        key = load_pem_private_key(pem.encode(), None)
        numbers = key.private_numbers()
        if numbers.p * numbers.q != numbers.public_numbers.n:
            return False, "rsa-inconsistent", None
        modulus = int(numbers.public_numbers.n)
        if target_moduli and modulus not in target_moduli:
            return False, "not-target-certificate", None
        return True, "rsa-key-consistent", key
    except Exception as exc:
        return False, str(exc)[:120], None


def reconstruct_rsa_keys(heartbeat_rows: list[dict[str, Any]], target_moduli: set[int], output_dir: Path) -> list[dict[str, Any]]:
    fragments = _pem_fragments(heartbeat_rows)
    starts = [frag for frag in fragments if frag["lines"] and frag["lines"][0].startswith("MIIE")]
    if target_moduli:
        scored = [frag for frag in starts if _modulus_matches(frag["lines"], target_moduli)]
        if scored:
            starts = scored
    keys: list[dict[str, Any]] = []
    keydir = output_dir / "reconstructed_rsa_keys"
    keydir.mkdir(parents=True, exist_ok=True)

    def extend(current: dict[str, Any], frag: dict[str, Any], split: bool) -> list[str] | None:
        if split:
            merged = _merge_split_line(str(current.get("trailing") or ""), str(frag.get("leading") or ""))
            if not merged:
                return None
            return list(current["lines"]) + [merged] + list(frag["lines"])
        trailing = str(current.get("trailing") or "")
        first = frag["lines"][0] if frag.get("lines") else ""
        if trailing and first.startswith(trailing[: min(len(trailing), len(first))]):
            return list(current["lines"]) + list(frag["lines"])
        # Often the partial line is already a prefix of the next full line.
        if trailing and first.startswith(trailing):
            return list(current["lines"]) + list(frag["lines"])
        return None

    for start in starts[:8]:
        states = [{"lines": list(start["lines"]), "trailing": start["trailing"], "frags": [start]}]
        complete_states = list(states)
        for _depth in range(5):
            new_states = []
            for state in states:
                used = {id(x) for x in state["frags"]}
                for frag in fragments:
                    if id(frag) in used or frag is start:
                        continue
                    for split in (False, True):
                        lines = extend(state, frag, split)
                        if not lines:
                            continue
                        new_state = {"lines": lines, "trailing": frag.get("trailing", ""), "frags": state["frags"] + [frag]}
                        new_states.append(new_state)
                        complete_states.append(new_state)
            states = new_states[:600]
            if not states:
                break
        best = None
        for state in complete_states:
            ok, reason, key = _validate_key(state["lines"], target_moduli)
            if not ok:
                continue
            score = len(state["frags"]) * 100 + len(state["lines"])
            if best is None or score > best[0]:
                best = (score, state, key, reason)
        if best:
            _score, state, key, reason = best
            pem = "-----BEGIN RSA PRIVATE KEY-----\n" + "\n".join(state["lines"]) + "\n-----END RSA PRIVATE KEY-----\n"
            numbers = key.private_numbers()
            digest = hashlib.sha256(pem.encode()).hexdigest()
            path = keydir / f"rsa_private_{digest[:12]}.pem"
            path.write_text(pem)
            keys.append({"kind": "reconstructed_rsa_private_key", "status": "valid", "validation": reason, "file": str(path), "sha256": digest, "modulus_sha256": hashlib.sha256(numbers.public_numbers.n.to_bytes(256, "big")).hexdigest(), "line_count": len(state["lines"]), "fragment_count": len(state["frags"]), "fragment_sources": [str(x.get("source_file", "")) for x in state["frags"]], "key_size": key.key_size})
    # Deduplicate identical keys.
    unique = {}
    for row in keys:
        unique[row["sha256"]] = row
    return list(unique.values())


def _certificate_moduli(streams: dict[tuple[Any, ...], dict[tuple[Any, ...], bytes]]) -> set[int]:
    moduli: set[int] = set()
    for directions in streams.values():
        for data in directions.values():
            for htyp, body in _handshakes(_tls_records(data)):
                if htyp != 11:
                    continue
                pos = 3
                while pos + 3 <= len(body):
                    clen = int.from_bytes(body[pos : pos + 3], "big")
                    pos += 3
                    cert_data = body[pos : pos + clen]
                    pos += clen
                    try:
                        cert = x509.load_der_x509_certificate(cert_data)
                        moduli.add(int(cert.public_key().public_numbers().n))
                    except Exception:
                        pass
    return moduli


def _p_hash(secret: bytes, seed: bytes, size: int, digest) -> bytes:
    out = b""
    a = seed
    while len(out) < size:
        a = hmac.new(secret, a, digest).digest()
        out += hmac.new(secret, a + seed, digest).digest()
    return out[:size]


def decrypt_tls_rsa_sessions(streams: dict[tuple[Any, ...], dict[tuple[Any, ...], bytes]], key_rows: list[dict[str, Any]], output_dir: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    rows: list[dict[str, Any]] = []
    http_rows: list[dict[str, Any]] = []
    outdir = output_dir / "decrypted_tls"
    outdir.mkdir(parents=True, exist_ok=True)
    keys = []
    for row in key_rows:
        try:
            keys.append((row, load_pem_private_key(Path(row["file"]).read_bytes(), None)))
        except Exception:
            pass
    for conv, directions in streams.items():
        dirs = list(directions.items())
        if len(dirs) != 2:
            continue
        for (cdir, cdata), (sdir, sdata) in ((dirs[0], dirs[1]), (dirs[1], dirs[0])):
            crec = _tls_records(cdata)
            srec = _tls_records(sdata)
            chs = _handshakes(crec)
            shs = _handshakes(srec)
            ch = next((body for typ, body in chs if typ == 1), b"")
            sh = next((body for typ, body in shs if typ == 2), b"")
            cke = next((body for typ, body in chs if typ == 16), b"")
            if len(ch) < 34 or len(sh) < 38 or len(cke) < 130:
                continue
            session_id_len = sh[34] if len(sh) > 35 else 0
            cipher_offset = 35 + session_id_len
            cipher = int.from_bytes(sh[cipher_offset : cipher_offset + 2], "big")
            if cipher not in (0x003C, 0x003D):
                continue
            mac_len, digest, mac_name = (20, hashlib.sha1, "sha1") if cipher == 0x003C else (32, hashlib.sha256, "sha256")
            enc_pms = cke[2 : 2 + int.from_bytes(cke[:2], "big")]
            for key_row, key in keys:
                try:
                    pms = key.decrypt(enc_pms, padding.PKCS1v15())
                except Exception:
                    continue
                if len(pms) != 48 or pms[:2] != ch[0:2]:
                    continue
                client_random = ch[2:34]
                server_random = sh[2:34]
                def prf(secret: bytes, label: bytes, seed: bytes, size: int) -> bytes:
                    return _p_hash(secret, label + seed, size, digest)
                master = prf(pms, b"master secret", client_random + server_random, 48)
                keyblock = prf(master, b"key expansion", server_random + client_random, 2 * mac_len + 64)
                cmac = keyblock[:mac_len]
                smac = keyblock[mac_len : 2 * mac_len]
                ckey = keyblock[2 * mac_len : 2 * mac_len + 32]
                skey = keyblock[2 * mac_len + 32 : 2 * mac_len + 64]
                session_index = len(rows)
                session_dir = outdir / f"session_{session_index:02d}"
                session_dir.mkdir(parents=True, exist_ok=True)

                def decrypt_direction(records: list[tuple[int, bytes, bytes]], enc_key: bytes, mac_key: bytes, label: str) -> list[dict[str, Any]]:
                    seq = 0
                    ccs = False
                    plain_rows = []
                    for rec_no, (typ, version, body) in enumerate(records):
                        if typ == 20:
                            ccs = True
                            seq = 0
                            continue
                        if not ccs or typ not in (22, 23) or len(body) < 48 or len(body) % 16:
                            continue
                        decryptor = Cipher(algorithms.AES(enc_key), modes.CBC(body[:16])).decryptor()
                        padded = decryptor.update(body[16:]) + decryptor.finalize()
                        padlen = padded[-1]
                        if padlen > 31 or padlen >= len(padded):
                            seq += 1
                            continue
                        content = padded[: -padlen - 1]
                        got_mac = content[-mac_len:]
                        content = content[:-mac_len]
                        hdr = seq.to_bytes(8, "big") + bytes([typ]) + version + len(content).to_bytes(2, "big")
                        mac_ok = hmac.new(mac_key, hdr + content, digest).digest() == got_mac
                        filename = f"{label}_record{rec_no:03d}_type{typ}.bin"
                        path = session_dir / filename
                        path.write_bytes(content)
                        plain_rows.append({"direction": label, "type": typ, "record_index": rec_no, "file": str(path), "bytes": len(content), "mac_verified": mac_ok, "preview": content[:500].decode("latin1", "replace")})
                        seq += 1
                    return plain_rows

                plain = decrypt_direction(crec, ckey, cmac, "client") + decrypt_direction(srec, skey, smac, "server")
                verified = sum(1 for item in plain if item.get("mac_verified"))
                row = {"kind": "decrypted_tls_rsa_session", "cipher_hex": hex(cipher), "mac": mac_name, "client": cdir[0], "sport": cdir[1], "server": sdir[0], "dport": sdir[1], "key_file": key_row.get("file", ""), "master_secret_sha256": hashlib.sha256(master).hexdigest(), "record_count": len(plain), "mac_verified_records": verified, "plaintext_dir": str(session_dir), "records": plain}
                rows.append(row)
                for item in plain:
                    content_path = Path(str(item["file"]))
                    try:
                        content = content_path.read_bytes()
                    except OSError:
                        continue
                    if content.startswith((b"GET ", b"POST ", b"PUT ", b"PATCH ", b"HTTP/")):
                        http_rows.append({"kind": "decrypted_tls_http", "session_index": session_index, "direction": item["direction"], "file": str(content_path), "content": content, "client": cdir[0], "server": sdir[0], "sport": cdir[1], "dport": sdir[1]})
                break
    return rows, http_rows


def _overlap_merge_base64(prefix: str, suffix: str) -> str:
    best = ""
    for overlap in range(min(len(prefix), len(suffix)), 3, -1):
        if prefix.endswith(suffix[:overlap]):
            candidate = prefix + suffix[overlap:]
            if len(candidate) >= 44:
                return candidate
    return best


def _recover_base64_secret(heartbeat_rows: list[dict[str, Any]]) -> tuple[str, dict[str, Any]]:
    values: list[str] = []
    fragments: list[str] = []
    evidence: dict[str, Any] = {"direct_values": 0, "fragments": 0}
    for row in heartbeat_rows:
        try:
            data = Path(str(row.get("file") or "")).read_bytes()
        except OSError:
            continue
        for match in re.finditer(rb"app_secret_b64=([A-Za-z0-9+/=]{16,120})", data):
            values.append(match.group(1).decode())
        for match in re.finditer(rb"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{16,64}={0,2})(?![A-Za-z0-9+/=])", data):
            value = match.group(1).decode()
            if len(value) >= 16:
                fragments.append(value)
    evidence["direct_values"] = len(values)
    evidence["fragments"] = len(fragments)
    candidates = []
    for value in values:
        candidates.append((value, "direct"))
        for frag in fragments:
            merged = _overlap_merge_base64(value, frag)
            if merged:
                candidates.append((merged, "overlap-merged"))
    seen = set()
    for value, method in candidates:
        if value in seen:
            continue
        seen.add(value)
        try:
            raw = base64.b64decode(value, validate=True)
        except Exception:
            continue
        if len(raw) in (16, 24, 32):
            evidence["method"] = method
            evidence["decoded_bytes"] = len(raw)
            return value, evidence
    return "", evidence


def decrypt_checkout_envelopes(http_rows: list[dict[str, Any]], heartbeat_rows: list[dict[str, Any]], output_dir: Path) -> list[dict[str, Any]]:
    outdir = output_dir / "vault_checkout_envelopes"
    outdir.mkdir(parents=True, exist_ok=True)
    secret_b64, secret_evidence = _recover_base64_secret(heartbeat_rows)
    rows: list[dict[str, Any]] = []
    if not secret_b64:
        return rows
    secret = base64.b64decode(secret_b64)
    for index, item in enumerate(http_rows):
        content = bytes(item.get("content") or b"")
        if not content.startswith((b"POST ", b"PUT ", b"PATCH ")) or b"\r\n\r\n" not in content:
            continue
        header_blob, body = content.split(b"\r\n\r\n", 1)
        headers = {}
        for line in header_blob.decode("latin1", "replace").split("\r\n")[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        version = headers.get("x-envelope-version", "")
        host = headers.get("host", "").split(":", 1)[0]
        if not version or not host or len(body) < 32:
            continue
        info = f"vault-checkout-v{version}|{host}".encode()
        key = hmac.new(secret, info + b"\x01", hashlib.sha256).digest()
        try:
            plaintext = AESGCM(key).decrypt(body[:12], body[12:], None)
        except Exception:
            continue
        base = outdir / f"envelope_{index:02d}"
        plaintext_path = base.with_suffix(".json")
        plaintext_path.write_bytes(plaintext)
        row = {"kind": "vault_checkout_envelope", "status": "decrypted", "http_file": item.get("file", ""), "host": host, "envelope_version": version, "secret_recovery": secret_evidence, "hkdf_info": info.decode("latin1"), "plaintext_file": str(plaintext_path), "plaintext_sha256": hashlib.sha256(plaintext).hexdigest(), "artifact_files": []}
        try:
            envelope = json.loads(plaintext.decode())
            artifact_b64 = envelope.get("artifact_b64", "")
            artifact = base64.b64decode(artifact_b64)
            artifact_name = re.sub(r"[^A-Za-z0-9_.-]", "_", str(envelope.get("artifact_name") or "artifact.bin"))
            artifact_path = outdir / artifact_name
            artifact_path.write_bytes(artifact)
            row["artifact_file"] = str(artifact_path)
            row["artifact_sha256"] = hashlib.sha256(artifact).hexdigest()
            row["artifact_sha256_matches"] = row["artifact_sha256"] == envelope.get("artifact_sha256")
            row["artifact_name"] = artifact_name
            row["schema"] = envelope.get("schema", "")
            row["session_id"] = envelope.get("session_id", "")
            row["scope"] = envelope.get("scope", "")
            row["artifact_files"].append(str(artifact_path))
        except Exception as exc:
            row["artifact_error"] = str(exc)[:200]
        rows.append(row)
    return rows


def extract_git_dangling_objects(envelope_rows: list[dict[str, Any]], output_dir: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    gitdir = output_dir / "git_dangling_objects"
    gitdir.mkdir(parents=True, exist_ok=True)
    for index, row in enumerate(envelope_rows):
        artifact = Path(str(row.get("artifact_file") or ""))
        if not artifact.is_file():
            continue
        extract_dir = gitdir / f"artifact_{index:02d}"
        extract_dir.mkdir(parents=True, exist_ok=True)
        try:
            with tarfile.open(artifact, "r:*") as tf:
                tf.extractall(extract_dir, filter="data")
        except Exception:
            try:
                with tarfile.open(fileobj=gzip.open(artifact, "rb"), mode="r:") as tf:
                    tf.extractall(extract_dir, filter="data")
            except Exception:
                continue
        candidates = [extract_dir]
        candidates.extend(path for path in extract_dir.iterdir() if path.is_dir())
        seen_repos: set[str] = set()
        for repo in candidates:
            if repo.name == ".git":
                continue
            repo_key = str(repo.resolve()) if repo.exists() else str(repo)
            if repo_key in seen_repos:
                continue
            seen_repos.add(repo_key)
            if not (repo / ".git").exists() and not (repo / "objects").exists():
                continue
            proc = subprocess.run(["git", "fsck", "--full", "--no-reflogs", "--unreachable"], cwd=repo, capture_output=True, text=True, timeout=20)
            fsck_text = proc.stdout + proc.stderr
            fsck_path = gitdir / f"artifact_{index:02d}_git_fsck.txt"
            fsck_path.write_text(fsck_text)
            result = {"kind": "git_dangling_recovery", "artifact_file": str(artifact), "repo_path": str(repo), "fsck_file": str(fsck_path), "unreachable_commits": re.findall(r"unreachable commit ([0-9a-f]{40})", fsck_text), "show_files": [], "flag_candidates": []}
            for commit in result["unreachable_commits"][:20]:
                show = subprocess.run(["git", "show", "--format=fuller", "--stat", "--patch", commit], cwd=repo, capture_output=True, timeout=20)
                data = show.stdout
                show_path = gitdir / f"artifact_{index:02d}_{commit[:12]}.patch"
                show_path.write_bytes(data)
                result["show_files"].append(str(show_path))
                result["flag_candidates"].extend(match.group(0) for match in FLAG_RE.finditer(data.decode("utf-8", "ignore")))
            result["flag_candidates"] = list(dict.fromkeys(result["flag_candidates"]))
            rows.append(result)
    return rows


def recover_heartbleed_tls(pcap_path: Path, output_dir: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Recover RSA keys from Heartbleed memory and decrypt RSA-key-exchange TLS.

    Returns (summary_rows, decoded_sources, indicators).
    """
    streams = _tcp_streams(pcap_path)
    heartbeat_rows = extract_heartbeats(streams, output_dir)
    if len(heartbeat_rows) < 2:
        return [], [], []
    moduli = _certificate_moduli(streams)
    key_rows = reconstruct_rsa_keys(heartbeat_rows, moduli, output_dir)
    tls_rows, http_rows = decrypt_tls_rsa_sessions(streams, key_rows, output_dir)
    envelope_rows = decrypt_checkout_envelopes(http_rows, heartbeat_rows, output_dir)
    git_rows = extract_git_dangling_objects(envelope_rows, output_dir)

    handoff_path = output_dir / "heartbleed_tls_analyst_handoff.md"
    lines = [
        "# Heartbleed/TLS analyst handoff",
        "",
        "This directory preserves every intermediate artifact needed to continue manually.",
        "",
        "## Evidence chain",
        f"1. Exported heartbeat memory bodies: `{output_dir / 'heartbleed_leaks'}` ({len(heartbeat_rows)} files)",
        f"2. Reconstructed RSA private keys: `{output_dir / 'reconstructed_rsa_keys'}` ({len(key_rows)} valid keys)",
        f"3. MAC-verified plaintext TLS records: `{output_dir / 'decrypted_tls'}` ({len(tls_rows)} sessions)",
        f"4. Decrypted checkout envelopes/artifacts: `{output_dir / 'vault_checkout_envelopes'}` ({len(envelope_rows)} envelopes)",
        f"5. Dangling git evidence: `{output_dir / 'git_dangling_objects'}` ({len(git_rows)} repositories)",
        "",
        "## Manual continuation",
        "- Inspect heartbeat `.bin` files for overlapping base64/PEM/config fragments; the RSA key was assembled only after DER parsing and RSA consistency validation.",
        "- Verify TLS plaintext by checking records with `mac_verified=true`; client/server files are separated by direction and record index.",
        "- Validate envelope artifacts against their embedded SHA256 before trusting archive contents.",
        "- Use `git fsck --full --no-reflogs --unreachable` inside the extracted repository, then `git show <commit>`; exported fsck output and patch files are already preserved.",
        "",
        "## Key artifacts",
    ]
    for row in key_rows:
        lines.append(f"- RSA key `{row.get('file')}` sha256 `{row.get('sha256')}` from {row.get('fragment_count')} fragments: {', '.join(row.get('fragment_sources') or [])}")
    for row in tls_rows:
        lines.append(f"- TLS session `{row.get('plaintext_dir')}` {row.get('client')}:{row.get('sport')} -> {row.get('server')}:{row.get('dport')}, MAC-verified {row.get('mac_verified_records')}/{row.get('record_count')}")
    for row in envelope_rows:
        lines.append(f"- envelope artifact `{row.get('artifact_file')}` sha256 `{row.get('artifact_sha256')}` matches `{row.get('artifact_sha256_matches')}`")
    for row in git_rows:
        lines.append(f"- git repository `{row.get('repo_path')}`, commits `{', '.join(row.get('unreachable_commits') or [])}`, flags `{', '.join(row.get('flag_candidates') or [])}`")
    handoff_path.write_text("\n".join(lines) + "\n")
    summary = {"kind": "heartbleed_tls_recovery_summary", "heartbeat_leaks": len(heartbeat_rows), "certificate_moduli": len(moduli), "rsa_keys_reconstructed": len(key_rows), "tls_sessions_decrypted": len(tls_rows), "tls_http_messages": len(http_rows), "checkout_envelopes_decrypted": len(envelope_rows), "git_dangling_repos": len(git_rows), "handoff_file": str(handoff_path)}
    rows = [summary] + heartbeat_rows + key_rows + tls_rows + envelope_rows + git_rows
    sources: list[dict[str, Any]] = []
    indicators: list[dict[str, Any]] = []
    for row in key_rows:
        indicators.append({"type": "heartbleed_rsa_key_reconstructed", "severity": "critical", "answer_candidate": row.get("modulus_sha256", ""), "exported_file": row.get("file", ""), "evidence": f"RSA private key reconstructed from {row.get('fragment_count')} fragmented PEM memory windows and cryptographically validated"})
    for row in tls_rows:
        indicators.append({"type": "tls_rsa_session_decrypted", "severity": "critical", "src": row.get("client", ""), "dst": row.get("server", ""), "answer_candidate": f"{row.get('mac_verified_records')}/{row.get('record_count')} records MAC-verified", "exported_file": row.get("plaintext_dir", ""), "evidence": "RSA-encrypted pre-master secret decrypted; TLS key block derived and CBC records verified"})
        for rec in row.get("records", []):
            payload = b""
            try:
                payload = Path(str(rec.get("file") or "")).read_bytes()
            except OSError:
                pass
            if payload:
                sources.append({"kind": "decrypted_tls_record", "protocol": "TLS", "src": row.get("client", ""), "dst": row.get("server", ""), "payload": payload, "transforms": "heartbleed-pem-reconstruction/rsa-private-key/tls-rsa-prf/aes-cbc+hmac-verify", "exported_path": rec.get("file", "")})
    for row in envelope_rows:
        indicators.append({"type": "vault_checkout_envelope_decrypted", "severity": "critical", "host": row.get("host", ""), "answer_candidate": row.get("artifact_sha256", ""), "exported_file": row.get("artifact_file", row.get("plaintext_file", "")), "evidence": "fragmented base64 app secret overlap-recovered; HKDF-Expand-SHA256 vault-checkout key and AES-256-GCM envelope verified"})
        artifact_file = str(row.get("artifact_file") or "")
        if artifact_file and Path(artifact_file).is_file():
            sources.append({"kind": "vault_checkout_artifact", "protocol": "TLS-HTTP", "host": row.get("host", ""), "payload": Path(artifact_file).read_bytes(), "transforms": "tls-rsa-decrypt/hkdf-expand/aes-256-gcm/json-artifact-b64", "exported_path": artifact_file})
    for row in git_rows:
        flags = row.get("flag_candidates") or []
        for commit in row.get("unreachable_commits", []):
            indicators.append({"type": "git_dangling_commit_recovered", "severity": "high", "answer_candidate": commit, "exported_file": row.get("repo_path", ""), "evidence": "unreachable commit recovered from extracted audit archive using git fsck"})
        for flag in flags:
            indicators.append({"type": "git_dangling_commit_flag", "severity": "critical", "answer_candidate": flag, "exported_file": (row.get("show_files") or [""])[0], "evidence": "flag recovered in dangling git commit patch"})
    return rows, sources, indicators
