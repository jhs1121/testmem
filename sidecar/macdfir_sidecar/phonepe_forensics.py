from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any


def flatten_phonepe_rows(extractor: str, data: Any, output_path: str, max_rows: int = 800) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if not isinstance(data, dict):
        return rows
    for section, value in data.items():
        if len(rows) >= max_rows:
            break
        if not isinstance(value, list):
            continue
        for index, item in enumerate(value[:max_rows], 1):
            if len(rows) >= max_rows:
                break
            if not isinstance(item, dict):
                item = {"value": item}
            projection = {
                "record_type": f"phonepe_{extractor}_{section}",
                "extractor": extractor,
                "section": section,
                "record_index": index,
                "normalized_json": output_path,
                "record": item,
                "manual_next_step": "PhonePe normalized extractor output is preserved in the referenced JSON. Validate actor/direction, currency scaling, masked-identity recovery, timestamps and source-table provenance before treating values as financial facts.",
            }
            for key in ("when_iso", "timestamp", "timestamp_iso", "amount_inr", "direction", "state", "counterparty_name", "counterparty_phone", "counterparty_vpa", "utr", "transaction_id", "sender_name", "sender_phone_masked", "body", "text"):
                if key in item:
                    projection[key] = item[key]
            rows.append(projection)
    return rows


def run_phonepe_deep_parse(root_path: Path, output_dir: Path, timeout: int = 180) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    # Cheap layout gate: phonepe_core is the canonical marker used by the vendored parser.
    candidates=[]
    if root_path.is_dir():
        direct = root_path / "databases" / "phonepe_core"
        if direct.exists():
            candidates.append(root_path)
        else:
            try:
                candidates.extend(path.parent.parent for path in root_path.rglob("phonepe_core") if path.is_file() and path.parent.name == "databases")
            except OSError:
                pass
    if not candidates:
        return [], {"detected": False}
    target = output_dir / "phonepe_deep_parse"
    target.mkdir(parents=True, exist_ok=True)
    result_path = target / "phonepe_worker_result.json"
    worker = Path(__file__).with_name("phonepe_worker.py")
    try:
        completed=subprocess.run([sys.executable,str(worker),str(candidates[0]),str(target),str(result_path)],capture_output=True,text=True,timeout=timeout)
        (target/"stdout.txt").write_text(completed.stdout or "",encoding="utf-8",errors="replace")
        (target/"stderr.txt").write_text(completed.stderr or "",encoding="utf-8",errors="replace")
    except Exception as exc:
        return [], {"detected": True, "error": str(exc)[:500]}
    meta={"detected": True, "returncode": completed.returncode, "app_root": str(candidates[0])}
    rows=[]
    if result_path.exists():
        try:
            result=json.loads(result_path.read_text(encoding="utf-8",errors="replace"))
            meta.update({key:result.get(key) for key in ("valid","layout","extractors","handoff")})
            for name,info in (result.get("extractors") or {}).items():
                json_path=Path(str(info.get("path") or ""))
                if not json_path.exists():
                    continue
                try:
                    data=json.loads(json_path.read_text(encoding="utf-8",errors="replace"))
                except Exception:
                    continue
                rows.extend(flatten_phonepe_rows(name,data,str(json_path)))
            if result.get("handoff"):
                rows.append({"record_type":"phonepe_analyst_handoff","handoff_file":result.get("handoff"),"manual_next_step":"Open normalized extractor JSON files in phonepe_deep_parse and validate actor/direction/currency scaling/masked identity before reporting financial facts."})
        except Exception as exc:
            meta["parse_error"]=str(exc)[:500]
    if completed.stderr:
        meta["stderr_tail"]=(completed.stderr or "")[-1000:]
    return rows,meta
