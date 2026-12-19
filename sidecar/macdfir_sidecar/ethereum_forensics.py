from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

from .db import connect, get_case_id, utc_now
from .evidence import get_evidence
from .jobs import create_job, update_job

KNOWN_SELECTORS = {
    "1688f0b9": "CREATE2 factory/deployer selector (challenge-specific common pattern)",
    "fa461e33": "Uniswap V3 swap callback",
    "128acb08": "Uniswap V3 swap",
    "ab9c4b5d": "AAVE flashLoan",
    "a9059cbb": "ERC20 transfer",
    "23b872dd": "ERC20 transferFrom",
    "095ea7b3": "ERC20 approve",
}


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")


def hex_quantity_int(value: Any) -> int | None:
    try:
        if isinstance(value, int):
            return value
        return int(str(value), 16 if str(value).startswith("0x") else 10)
    except (TypeError, ValueError):
        return None


def selector(input_hex: str) -> str:
    value = input_hex[2:] if input_hex.startswith("0x") else input_hex
    return value[:8].lower() if len(value) >= 8 else ""


def abi_words(input_hex: str) -> list[str]:
    value = input_hex[2:] if input_hex.startswith("0x") else input_hex
    body = value[8:] if len(value) >= 8 else ""
    return [body[index:index + 64] for index in range(0, min(len(body), 64 * 12), 64) if len(body[index:index + 64]) == 64]


def addresses_in_words(words: list[str]) -> list[str]:
    output = []
    for index, word in enumerate(words):
        if word[:24] == "0" * 24 and int(word[24:], 16):
            output.append(f"0x{word[24:].lower()}|word{index}")
    return output


def flatten_calls(call: dict[str, Any], depth: int, rows: list[dict[str, Any]], parent: dict[str, Any]) -> None:
    input_value = str(call.get("input") or "")
    words = abi_words(input_value)
    sel = selector(input_value)
    row = {
        "kind": "ethereum_trace_call",
        "depth": depth,
        "type": call.get("type") or "CALL",
        "from": str(call.get("from") or "").lower(),
        "to": str(call.get("to") or "").lower(),
        "value_wei": hex_quantity_int(call.get("value")),
        "gas_used": hex_quantity_int(call.get("gasUsed") or call.get("gas_used")),
        "selector": sel,
        "selector_meaning": KNOWN_SELECTORS.get(sel, ""),
        "input_bytes": max(0, (len(input_value) - 2) // 2) if input_value.startswith("0x") else 0,
        "input_word_count": len(words),
        "address_words": [item.split("|", 1)[0] for item in addresses_in_words(words)],
        "output_bytes": max(0, (len(str(call.get("output") or "")) - 2) // 2) if str(call.get("output") or "").startswith("0x") else 0,
    }
    row.update({key: parent[key] for key in ("trace_source", "block_number", "tx_hash", "tx_index") if key in parent})
    rows.append(row)
    for child in call.get("calls") or []:
        if isinstance(child, dict):
            flatten_calls(child, depth + 1, rows, parent)


def decompress_zst_tree(root: Path, output_dir: Path, max_files: int = 100) -> list[dict[str, Any]]:
    binary = shutil.which("zstd") or shutil.which("unzstd")
    rows = []
    if not binary:
        return [{"kind": "ethereum_zst_error", "error": "zstd binary unavailable"}]
    export = output_dir / "decompressed_zst"
    for source in sorted(root.rglob("*.zst"))[:max_files]:
        relative = source.relative_to(root).as_posix()[:-4]
        target = export / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        proc = subprocess.run([binary, "-q", "-d", "-f", "-c", str(source)], capture_output=True, timeout=30)
        if proc.returncode == 0:
            target.write_bytes(proc.stdout)
            rows.append({"kind": "ethereum_zst_decompressed", "source": str(source), "export_path": str(target), "size_bytes": len(proc.stdout), "sha256": hashlib.sha256(proc.stdout).hexdigest()})
        else:
            rows.append({"kind": "ethereum_zst_error", "source": str(source), "error": proc.stderr.decode("utf-8", "replace")[:300]})
    return rows


def scan_ethereum_dataset(root: Path, output_dir: Path) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, Any]] = []
    rows.extend(decompress_zst_tree(root, output_dir))
    json_files = sorted(set(root.rglob("*.json")) | set((output_dir / "decompressed_zst").rglob("*.json")))
    mempool_count = trace_count = call_count = 0
    selectors: dict[str, int] = {}
    addresses: dict[str, int] = {}
    for path in json_files[:100]:
        try:
            data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        relative = path.relative_to(root).as_posix() if str(path).startswith(str(root)) else path.name
        if isinstance(data, dict) and isinstance(data.get("pending_transactions"), dict):
            snapshot = path.stem
            for sender, nonce_map in data["pending_transactions"].items():
                if not isinstance(nonce_map, dict):
                    continue
                for nonce, tx in nonce_map.items():
                    if not isinstance(tx, dict):
                        continue
                    input_value = str(tx.get("input") or "0x")
                    sel = selector(input_value)
                    words = abi_words(input_value)
                    row = {
                        "kind": "ethereum_mempool_transaction",
                        "snapshot": snapshot,
                        "source_file": relative,
                        "captured_at_block": data.get("captured_at_block"),
                        "target_bundle_block": data.get("target_bundle_block"),
                        "hash": str(tx.get("hash") or "").lower(),
                        "from": str(tx.get("from") or sender).lower(),
                        "to": str(tx.get("to") or "").lower(),
                        "nonce": hex_quantity_int(tx.get("nonce") or nonce),
                        "value_wei": hex_quantity_int(tx.get("value")),
                        "gas_limit": hex_quantity_int(tx.get("gasLimit")),
                        "max_fee_per_gas_wei": hex_quantity_int(tx.get("maxFeePerGas")),
                        "max_priority_fee_wei": hex_quantity_int(tx.get("maxPriorityFeePerGas")),
                        "selector": sel,
                        "selector_meaning": KNOWN_SELECTORS.get(sel, ""),
                        "input_bytes": max(0, (len(input_value) - 2) // 2),
                        "input_word_count": len(words),
                        "address_words": [item.split("|", 1)[0] for item in addresses_in_words(words)],
                        "manual_next_step": "Pending transaction row with raw sender/nonce/gas/value provenance. Decode unknown selectors against the 32-byte input words and correlate hash with traces/blocks before claiming MEV ordering.",
                    }
                    rows.append(row)
                    mempool_count += 1
                    if sel:
                        selectors[sel] = selectors.get(sel, 0) + 1
                    for key in ("from", "to"):
                        if row[key]:
                            addresses[row[key]] = addresses.get(row[key], 0) + 1
        elif isinstance(data, list) and data and isinstance(data[0], dict) and "tx_hash" in data[0]:
            for trace in data:
                parent = {"trace_source": relative, "block_number": trace.get("block_number"), "tx_hash": str(trace.get("tx_hash") or "").lower(), "tx_index": trace.get("tx_index")}
                top = dict(trace)
                children = top.pop("calls", []) or []
                flatten_calls(top, 0, rows, parent)
                call_count += 1
                trace_count += 1
                for child in children:
                    if isinstance(child, dict):
                        before = len(rows)
                        flatten_calls(child, 1, rows, parent)
                        call_count += len(rows) - before
            for row in rows[-call_count:] if call_count else []:
                if row.get("selector"):
                    selectors[row["selector"]] = selectors.get(row["selector"], 0) + 1
                for key in ("from", "to"):
                    if row.get(key):
                        addresses[row[key]] = addresses.get(row[key], 0) + 1
        elif isinstance(data, dict) and all(str(key).isdigit() for key in list(data)[:5]):
            rows.append({"kind": "ethereum_block_index", "source_file": relative, "block_count": len(data), "first_block": min(map(int, data)) if data else None, "last_block": max(map(int, data)) if data else None, "manual_next_step": "Block index maps block numbers to offsets in the RLP stream; use bundled rlp_block_reader.py or manual RLP decoding for exact transactions."})
    rows_path = output_dir / "ethereum_forensics.jsonl"
    write_jsonl(rows_path, rows)
    address_rows = [{"kind": "ethereum_address_summary", "address": address, "observations": count, "manual_next_step": "Address frequency is a lead only; correlate CREATE2 outputs, transfer recipients and mempool ordering before identifying cold wallets or attacker infrastructure."} for address, count in sorted(addresses.items(), key=lambda item: item[1], reverse=True)[:500]]
    write_jsonl(output_dir / "ethereum_address_summary.jsonl", address_rows)
    handoff = {
        "evidence_root": str(root),
        "rows_file": str(rows_path),
        "address_summary_file": str(output_dir / "ethereum_address_summary.jsonl"),
        "mempool_transactions": mempool_count,
        "traces": trace_count,
        "trace_calls": call_count,
        "top_selectors": sorted(selectors.items(), key=lambda item: item[1], reverse=True)[:30],
        "manual_next_steps": [
            "Use selector and 32-byte ABI word rows to infer unknown contract interfaces; the parser deliberately does not claim semantic ABI decoding.",
            "Correlate mempool hash ordering with trace block_number/tx_index before deciding sandwich/bundle ordering.",
            "Trace CREATE2 output bytes manually: deployed contract addresses are often embedded as the final 20 bytes of a 32-byte output word.",
        ],
    }
    (output_dir / "ethereum_analyst_handoff.json").write_text(json.dumps(handoff, ensure_ascii=False, indent=2), encoding="utf-8")
    md = ["# Ethereum forensic analyst handoff", "", f"- Rows: `{rows_path}`", f"- Address summary: `{output_dir / 'ethereum_address_summary.jsonl'}`", f"- Mempool transactions: `{mempool_count}`", f"- Traces/calls: `{trace_count}` / `{call_count}`", "", "Start with high-frequency selectors/addresses, then manually decode ABI words and CREATE2 outputs. Frequency is a lead, not attribution."]
    (output_dir / "ethereum_analyst_handoff.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    return {"status": "completed", "rows": len(rows), "mempool_transactions": mempool_count, "traces": trace_count, "trace_calls": call_count, "addresses": len(addresses), "selectors": len(selectors)}


def looks_like_ethereum_dataset(path: Path) -> bool:
    if not path.is_dir():
        return False
    names = {child.name.lower() for child in path.iterdir() if child.is_dir()}
    files = {child.name.lower() for child in path.iterdir() if child.is_file()}
    return bool({"mempool", "traces"} & names) and bool(({"blocks", "known", "tools"} & names) or "challenge.txt" in files)


def run_ethereum_scan(case_path: str, evidence_id: int) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    path = Path(evidence["path"]).expanduser().resolve()
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, "ethereum:scan", evidence_id)
    output_dir = Path(case_path).expanduser().resolve() / "artifacts" / f"job_{job_id}"
    update_job(conn, job_id, status="running", progress=20, message="解析 Ethereum mempool/traces/ABI 中间证据")
    try:
        if path.is_dir() and not looks_like_ethereum_dataset(path):
            for child in [item for item in path.iterdir() if item.is_dir()][:8]:
                if looks_like_ethereum_dataset(child):
                    path = child
                    break
        summary = scan_ethereum_dataset(path, output_dir)
        rows_path = output_dir / "ethereum_forensics.jsonl"
        cur = conn.execute("INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json) VALUES(?,?,?,?,?,?,?,?,?,?)", (case_id, evidence_id, job_id, "ethereum_analysis", "ethereum-forensics", "Ethereum Mempool/Trace Analysis", int(summary["rows"]), str(rows_path), utc_now(), json.dumps(summary, ensure_ascii=False)))
        conn.execute("INSERT INTO artifacts(case_id,evidence_id,job_id,artifact_type,parser,name,row_count,storage_path,created_at,metadata_json) VALUES(?,?,?,?,?,?,?,?,?,?)", (case_id, evidence_id, job_id, "analyst_handoff", "ethereum-forensics", "Ethereum Analyst Handoff", 1, str(output_dir / "ethereum_analyst_handoff.md"), utc_now(), "{}"))
        conn.commit()
        final = {"output_dir": str(output_dir), "artifact_id": int(cur.lastrowid), **summary}
        update_job(conn, job_id, status="completed", progress=100, message=f"完成，{summary['rows']} 行", result=final)
        return {"job_id": job_id, "status": "completed", **final}
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="Ethereum 数据分析失败", error=str(exc)[-4000:])
        return {"job_id": job_id, "status": "failed", "error": str(exc)[-4000:]}
