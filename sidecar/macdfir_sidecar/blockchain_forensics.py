from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from .db import connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job

SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP256K1_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
SECP256K1_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8


def _rol(value: int, bits: int) -> int:
    return ((value << bits) | (value >> (32 - bits))) & 0xFFFFFFFF


def ripemd160_digest(data: bytes) -> bytes:
    """Pure-Python RIPEMD-160 fallback for OpenSSL builds that omit the legacy digest."""
    r1 = [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,7,4,13,1,10,6,15,3,12,0,9,5,2,14,11,8,3,10,14,4,9,15,8,1,2,7,0,6,13,11,5,12,1,9,11,10,0,8,12,4,13,3,7,15,14,5,6,2,4,0,5,9,7,12,2,10,14,1,3,8,11,6,15,13]
    r2 = [5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12,6,11,3,7,0,13,5,10,14,15,8,12,4,9,1,2,15,5,1,3,7,14,6,9,11,8,12,2,10,0,4,13,8,6,4,1,3,11,15,0,5,12,2,13,9,7,10,14,12,15,10,4,1,5,8,7,6,2,13,14,0,3,9,11]
    s1 = [11,14,15,12,5,8,7,9,11,13,14,15,6,7,9,8,7,6,8,13,11,9,7,15,7,12,15,9,11,7,13,12,11,13,6,7,14,9,13,15,14,8,13,6,5,12,7,5,11,12,14,15,14,15,9,8,9,14,5,6,8,6,5,12,9,15,5,11,6,8,13,12,5,12,13,14,11,8,5,6]
    s2 = [8,9,9,11,13,15,15,5,7,7,8,11,14,14,12,6,9,13,15,7,12,8,9,11,7,7,12,7,6,15,13,11,9,7,15,11,8,6,6,14,12,13,5,14,13,13,7,5,15,5,8,11,14,14,6,14,6,9,12,9,12,5,15,8,8,5,12,9,12,5,14,6,8,13,6,5,15,13,11,11]
    kl = [0x00000000,0x5A827999,0x6ED9EBA1,0x8F1BBCDC,0xA953FD4E]
    kr = [0x50A28BE6,0x5C4DD124,0x6D703EF3,0x7A6D76E9,0x00000000]
    h0,h1,h2,h3,h4 = 0x67452301,0xEFCDAB89,0x98BADCFE,0x10325476,0xC3D2E1F0
    padded = data + b"\x80"
    padded += b"\x00" * ((56 - len(padded) % 64) % 64)
    padded += (len(data) * 8).to_bytes(8,"little")
    for block_start in range(0,len(padded),64):
        words = [int.from_bytes(padded[block_start+i*4:block_start+i*4+4],"little") for i in range(16)]
        al,bl,cl,dl,el = h0,h1,h2,h3,h4
        ar,br,cr,dr,er = h0,h1,h2,h3,h4
        for j in range(80):
            rnd=j//16
            if rnd==0: fl=bl^cl^dl; fr=br^(cr|~dr)
            elif rnd==1: fl=(bl&cl)|(~bl&dl); fr=(br&dr)|(cr&~dr)
            elif rnd==2: fl=(bl|~cl)^dl; fr=(br|~cr)^dr
            elif rnd==3: fl=(bl&dl)|(cl&~dl); fr=(br&cr)|(~br&dr)
            else: fl=bl^(cl|~dl); fr=br^cr^dr
            temp=(_rol((al+fl+words[r1[j]]+kl[rnd])&0xffffffff,s1[j])+el)&0xffffffff
            al,el,dl,cl,bl=el,dl,_rol(cl,10),bl,temp
            temp=(_rol((ar+fr+words[r2[j]]+kr[rnd])&0xffffffff,s2[j])+er)&0xffffffff
            ar,er,dr,cr,br=er,dr,_rol(cr,10),br,temp
        temp=(h1+cl+dr)&0xffffffff
        h1=(h2+dl+er)&0xffffffff
        h2=(h3+el+ar)&0xffffffff
        h3=(h4+al+br)&0xffffffff
        h4=(h0+bl+cr)&0xffffffff
        h0=temp
    return b"".join(x.to_bytes(4,"little") for x in (h0,h1,h2,h3,h4))


def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def hash160(data: bytes) -> bytes:
    sha = hashlib.sha256(data).digest()
    try:
        return hashlib.new("ripemd160", sha).digest()
    except (ValueError, TypeError):
        return ripemd160_digest(sha)


def modinv(value: int, modulus: int) -> int:
    return pow(value % modulus, -1, modulus)


def point_add(a: tuple[int, int] | None, b: tuple[int, int] | None) -> tuple[int, int] | None:
    if a is None:
        return b
    if b is None:
        return a
    ax, ay = a
    bx, by = b
    if ax == bx and (ay + by) % SECP256K1_P == 0:
        return None
    if a == b:
        slope = (3 * ax * ax) * modinv(2 * ay, SECP256K1_P) % SECP256K1_P
    else:
        slope = (by - ay) * modinv(bx - ax, SECP256K1_P) % SECP256K1_P
    x = (slope * slope - ax - bx) % SECP256K1_P
    y = (slope * (ax - x) - ay) % SECP256K1_P
    return x, y


def scalar_mult(scalar: int, point: tuple[int, int] = (SECP256K1_GX, SECP256K1_GY)) -> tuple[int, int] | None:
    result = None
    addend: tuple[int, int] | None = point
    scalar %= SECP256K1_N
    while scalar:
        if scalar & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        scalar >>= 1
    return result


def encode_varint(value: int) -> bytes:
    if value < 0xFD:
        return bytes([value])
    if value <= 0xFFFF:
        return b"\xfd" + value.to_bytes(2, "little")
    if value <= 0xFFFFFFFF:
        return b"\xfe" + value.to_bytes(4, "little")
    return b"\xff" + value.to_bytes(8, "little")


class TxReader:
    def __init__(self, data: bytes):
        self.data = data
        self.offset = 0

    def read(self, size: int) -> bytes:
        if self.offset + size > len(self.data):
            raise ValueError("truncated transaction")
        output = self.data[self.offset:self.offset + size]
        self.offset += size
        return output

    def uint32(self) -> int:
        return int.from_bytes(self.read(4), "little")

    def uint64(self) -> int:
        return int.from_bytes(self.read(8), "little")

    def varint(self) -> int:
        marker = self.read(1)[0]
        if marker < 0xFD:
            return marker
        if marker == 0xFD:
            return int.from_bytes(self.read(2), "little")
        if marker == 0xFE:
            return int.from_bytes(self.read(4), "little")
        return int.from_bytes(self.read(8), "little")


def parse_der_signature(script_sig: bytes) -> tuple[int, int, int, bytes] | None:
    if len(script_sig) < 9:
        return None
    push_len = script_sig[0]
    if push_len < 8 or 1 + push_len > len(script_sig):
        return None
    der = script_sig[1:1 + push_len]
    if len(der) < 8 or der[0] != 0x30:
        return None
    try:
        sighash_type = der[-1]
        body = der[:-1]
        total_len = body[1]
        if len(body) != total_len + 2 or body[2] != 0x02:
            return None
        r_len = body[3]
        r_start = 4
        r = int.from_bytes(body[r_start:r_start + r_len], "big")
        s_marker = r_start + r_len
        if body[s_marker] != 0x02:
            return None
        s_len = body[s_marker + 1]
        s_start = s_marker + 2
        s = int.from_bytes(body[s_start:s_start + s_len], "big")
        pubkey = b""
        cursor = 1 + push_len
        if cursor < len(script_sig):
            pubkey_len = script_sig[cursor]
            if cursor + 1 + pubkey_len <= len(script_sig):
                pubkey = script_sig[cursor + 1:cursor + 1 + pubkey_len]
        return r, s, sighash_type, pubkey
    except (IndexError, ValueError):
        return None


def parse_legacy_transaction(raw: bytes) -> dict[str, Any]:
    reader = TxReader(raw)
    version = reader.read(4)
    input_count = reader.varint()
    inputs = []
    for index in range(input_count):
        txid = reader.read(32)
        vout = reader.uint32()
        script_len = reader.varint()
        script = reader.read(script_len)
        sequence = reader.read(4)
        inputs.append({
            "index": index,
            "txid_le": txid,
            "txid": txid[::-1].hex(),
            "vout": vout,
            "script": script,
            "sequence": sequence,
        })
    outputs = []
    output_start = reader.offset
    output_count = reader.varint()
    for index in range(output_count):
        value = reader.uint64()
        script_len = reader.varint()
        script = reader.read(script_len)
        outputs.append({"index": index, "value_sats": value, "script_hex": script.hex()})
    output_end = reader.offset
    locktime = reader.read(4)
    if reader.offset != len(raw):
        raise ValueError("trailing transaction bytes or witness/unsupported format")
    return {
        "version": version,
        "inputs": inputs,
        "outputs": outputs,
        "locktime": locktime,
        "outputs_blob": raw[output_start:output_end],
        "txid": sha256d(raw)[::-1].hex(),
    }


def p2pkh_script_for_pubkey(pubkey: bytes) -> bytes | None:
    if len(pubkey) not in {33, 65}:
        return None
    return b"\x76\xa9\x14" + hash160(pubkey) + b"\x88\xac"


def sighash_preimage(tx: dict[str, Any], input_index: int, script_pubkey: bytes, sighash_type: int) -> bytes:
    if sighash_type & 0x1F != 1:
        raise ValueError("only SIGHASH_ALL legacy signing is currently modeled")
    pieces = [tx["version"], encode_varint(len(tx["inputs"]))]
    for tx_input in tx["inputs"]:
        script = script_pubkey if tx_input["index"] == input_index else b""
        pieces.extend([
            tx_input["txid_le"],
            tx_input["vout"].to_bytes(4, "little"),
            encode_varint(len(script)),
            script,
            tx_input["sequence"],
        ])
    pieces.append(tx["outputs_blob"])
    pieces.append(tx["locktime"])
    pieces.append(sighash_type.to_bytes(4, "little"))
    return b"".join(pieces)


def pubkey_bytes_from_point(point: tuple[int, int] | None, template: bytes) -> bytes | None:
    if point is None:
        return None
    x, y = point
    if len(template) == 65:
        return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")
    prefix = b"\x02" if y % 2 == 0 else b"\x03"
    return prefix + x.to_bytes(32, "big")


def recovered_private_key_candidates(sig_a: dict[str, Any], sig_b: dict[str, Any]) -> list[int]:
    if sig_a["r"] != sig_b["r"] or sig_a["s"] == sig_b["s"]:
        return []
    candidates: list[int] = []
    # Bitcoin consensus signatures are commonly normalized to low-s.  The
    # original ECDSA equations may therefore have used either s or n-s for
    # each signature.  Trying all four sign combinations is still tiny and is
    # then constrained by exact public-key verification.
    for sign_a in (1, -1):
        for sign_b in (1, -1):
            s_a = sig_a["s"] if sign_a == 1 else SECP256K1_N - sig_a["s"]
            s_b = sig_b["s"] if sign_b == 1 else SECP256K1_N - sig_b["s"]
            denominator = (s_a - s_b) % SECP256K1_N
            if not denominator:
                continue
            numerator = (sig_a["z"] - sig_b["z"]) % SECP256K1_N
            k = numerator * modinv(denominator, SECP256K1_N) % SECP256K1_N
            if not k:
                continue
            key = (s_a * k - sig_a["z"]) * modinv(sig_a["r"], SECP256K1_N) % SECP256K1_N
            for value in (key, SECP256K1_N - key):
                if value and value not in candidates:
                    candidates.append(value)
    return candidates


def analyze_bitcoin_transactions(lines: list[str], max_lines: int = 20000) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    signatures: list[dict[str, Any]] = []
    stats = {"lines_seen": 0, "transactions_parsed": 0, "parse_errors": 0, "signatures": 0, "unsupported_scripts": 0}
    for line_number, line in enumerate(lines[:max_lines], 1):
        line = line.strip()
        if not line:
            continue
        stats["lines_seen"] += 1
        try:
            raw = bytes.fromhex(line)
            tx = parse_legacy_transaction(raw)
        except Exception as exc:
            stats["parse_errors"] += 1
            rows.append({"kind": "bitcoin_transaction_parse_error", "line": line_number, "error": str(exc)[:200], "manual_next_step": "Inspect whether this line is segwit, truncated, or a non-Bitcoin encoding; this parser currently models legacy non-witness transactions."})
            continue
        stats["transactions_parsed"] += 1
        input_sigs = []
        for tx_input in tx["inputs"]:
            parsed = parse_der_signature(tx_input["script"])
            if not parsed:
                stats["unsupported_scripts"] += 1
                continue
            r, s, sighash_type, pubkey = parsed
            script_pubkey = p2pkh_script_for_pubkey(pubkey)
            if script_pubkey is None:
                stats["unsupported_scripts"] += 1
                continue
            try:
                preimage = sighash_preimage(tx, tx_input["index"], script_pubkey, sighash_type)
                z = int.from_bytes(sha256d(preimage), "big")
            except ValueError:
                stats["unsupported_scripts"] += 1
                continue
            item = {
                "line": line_number,
                "txid": tx["txid"],
                "input_index": tx_input["index"],
                "prev_txid": tx_input["txid"],
                "vout": tx_input["vout"],
                "r": r,
                "s": s,
                "z": z,
                "sighash_type": sighash_type,
                "pubkey": pubkey.hex(),
                "pubkey_sha256": hashlib.sha256(pubkey).hexdigest(),
            }
            signatures.append(item)
            input_sigs.append({"input_index": tx_input["index"], "r_hex": f"{r:x}", "sighash_type": sighash_type, "pubkey_sha256": item["pubkey_sha256"]})
        rows.append({
            "kind": "bitcoin_transaction",
            "line": line_number,
            "txid": tx["txid"],
            "size_bytes": len(raw),
            "input_count": len(tx["inputs"]),
            "output_count": len(tx["outputs"]),
            "output_value_sats": sum(output["value_sats"] for output in tx["outputs"]),
            "signatures": input_sigs,
            "manual_next_step": "Legacy transaction parsed locally with exact line/input/txid provenance. Validate prevout script assumptions before attribution; nonce-reuse analysis below uses signatures and reconstructed SIGHASH_ALL preimages.",
        })
    stats["signatures"] = len(signatures)
    by_r: dict[int, list[dict[str, Any]]] = {}
    for sig in signatures:
        by_r.setdefault(sig["r"], []).append(sig)
    emitted = set()
    for r, group in sorted(by_r.items()):
        if len(group) < 2:
            continue
        for a_index in range(len(group)):
            for b_index in range(a_index + 1, len(group)):
                first = group[a_index]
                second = group[b_index]
                pair_key = (first["line"], first["input_index"], second["line"], second["input_index"])
                if pair_key in emitted:
                    continue
                emitted.add(pair_key)
                row: dict[str, Any] = {
                    "kind": "bitcoin_ecdsa_nonce_reuse",
                    "severity": "critical",
                    "r_hex": f"{r:x}",
                    "first_line": first["line"],
                    "first_txid": first["txid"],
                    "first_input_index": first["input_index"],
                    "second_line": second["line"],
                    "second_txid": second["txid"],
                    "second_input_index": second["input_index"],
                    "same_pubkey": first["pubkey"] == second["pubkey"],
                    "manual_next_step": "Two ECDSA signatures share the same r value. Independently recompute the SIGHASH preimages and verify any recovered key against the public key/address before treating it as provenance or a challenge answer.",
                }
                verified = []
                candidates = recovered_private_key_candidates(first, second)
                for candidate in candidates:
                    derived = scalar_mult(candidate)
                    for template_hex in {first["pubkey"], second["pubkey"]}:
                        template = bytes.fromhex(template_hex)
                        if pubkey_bytes_from_point(derived, template) == template and candidate not in verified:
                            verified.append(candidate)
                if len(verified) == 1:
                    key_hex = f"{verified[0]:064x}"
                    row.update({
                        "private_key_recovered": True,
                        "private_key_hex": key_hex,
                        "private_key_sha256": hashlib.sha256(bytes.fromhex(key_hex)).hexdigest(),
                        "verification": "recovered key scalar multiplication exactly matches the scriptSig public key",
                        "answer_candidate": f"0x{key_hex}",
                    })
                elif verified:
                    row.update({"private_key_recovered": False, "verified_candidate_count": len(verified), "verification": "multiple algebraic candidates unexpectedly matched"})
                else:
                    row.update({"private_key_recovered": False, "candidate_count": len(candidates), "verification": "algebraic candidates did not match scriptSig public key; inspect low-s normalization or script assumptions"})
                rows.append(row)
    return rows, stats


def looks_like_bitcoin_transaction_export(path: Path) -> bool:
    try:
        with path.open("r", encoding="ascii", errors="strict") as handle:
            checked = 0
            parsed = 0
            for raw in handle:
                line = raw.strip()
                if not line:
                    continue
                checked += 1
                if len(line) < 120 or len(line) % 2 or any(character not in "0123456789abcdefABCDEF" for character in line):
                    return False
                try:
                    tx = parse_legacy_transaction(bytes.fromhex(line))
                except Exception:
                    return False
                if len(tx["inputs"]) < 1 or len(tx["outputs"]) < 1:
                    return False
                parsed += 1
                if checked >= 3:
                    break
            return parsed > 0 and parsed == checked
    except (OSError, UnicodeError):
        return False


def scan_bitcoin_transaction_file(path: Path, output_dir: Path, max_lines: int = 20000) -> dict[str, Any]:
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    rows, stats = analyze_bitcoin_transactions(lines, max_lines=max_lines)
    output_dir.mkdir(parents=True, exist_ok=True)
    rows_path = output_dir / "bitcoin_transaction_analysis.jsonl"
    with rows_path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    reuse_rows = [row for row in rows if row.get("kind") == "bitcoin_ecdsa_nonce_reuse"]
    recovered_rows = [row for row in reuse_rows if row.get("private_key_recovered")]
    handoff = {
        "source_file": str(path),
        "source_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "rows_file": str(rows_path),
        "statistics": stats,
        "nonce_reuse_pairs": len(reuse_rows),
        "verified_private_key_recoveries": len(recovered_rows),
        "manual_next_steps": [
            "Open bitcoin_transaction_analysis.jsonl and inspect bitcoin_ecdsa_nonce_reuse rows for exact line/input/txid provenance.",
            "Recovered private keys are evidence-derived key material and may itself be the CTF answer; do not publish real victim keys.",
            "For non-P2PKH or segwit transactions, use the txid/input provenance rows and reconstruct scripts externally.",
        ],
    }
    handoff_path = output_dir / "bitcoin_analyst_handoff.json"
    handoff_path.write_text(json.dumps(handoff, ensure_ascii=False, indent=2), encoding="utf-8")
    md = [
        "# Bitcoin transaction analyst handoff",
        "",
        f"- Source: `{path}`",
        f"- SHA256: `{handoff['source_sha256']}`",
        f"- Rows: `{rows_path}`",
        f"- Parsed transactions: `{stats['transactions_parsed']}`",
        f"- Signatures: `{stats['signatures']}`",
        f"- Nonce-reuse pairs: `{len(reuse_rows)}`",
        f"- Verified private-key recoveries: `{len(recovered_rows)}`",
        "",
        "Start with rows whose kind is `bitcoin_ecdsa_nonce_reuse`; they carry exact transaction line/input provenance and algebraic verification status.",
    ]
    (output_dir / "bitcoin_analyst_handoff.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    return {"status": "completed", **stats, "rows": len(rows), "nonce_reuse_pairs": len(reuse_rows), "verified_private_key_recoveries": len(recovered_rows)}


def run_blockchain_scan(case_path: str, evidence_id: int) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    path = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "blockchain:scan", evidence_id)
    root = Path(case_path).expanduser().resolve()
    output_dir = root / "artifacts" / f"job_{job_id}"
    update_job(conn, job_id, status="running", progress=20, message="解析 Bitcoin 交易并检测 ECDSA nonce 重用")
    try:
        summary = scan_bitcoin_transaction_file(path, output_dir)
        rows_path = output_dir / "bitcoin_transaction_analysis.jsonl"
        row_count = int(summary.get("rows") or 0)
        cur = conn.execute(
            """
            INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (case_id, evidence_id, job_id, "blockchain_analysis", "bitcoin-ecdsa", "Bitcoin Transaction/Nonce Analysis", row_count, str(rows_path), utc_now(), json.dumps(summary, ensure_ascii=False)),
        )
        handoff_path = output_dir / "bitcoin_analyst_handoff.md"
        conn.execute(
            """
            INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """,
            (case_id, evidence_id, job_id, "analyst_handoff", "bitcoin-ecdsa", "Bitcoin Analyst Handoff", 1, str(handoff_path), utc_now(), json.dumps({"intermediate": True}, ensure_ascii=False)),
        )
        conn.commit()
        final = {"output_dir": str(output_dir), "artifact_id": int(cur.lastrowid), "handoff_path": str(handoff_path), **summary}
        update_job(conn, job_id, status="completed", progress=100, message=f"完成，{row_count} 行，{summary.get('verified_private_key_recoveries', 0)} 个已验证密钥恢复", result=final)
        return {"job_id": job_id, "status": "completed", **final}
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="区块链交易分析失败", error=str(exc)[-4000:])
        return {"job_id": job_id, "status": "failed", "error": str(exc)[-4000:]}
